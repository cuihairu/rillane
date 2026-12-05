//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// DNS upstream group (mirrors the engine's `UpstreamGroup`): domestic =
/// geographically close group, trusted = deployer-trusted surface (trust is
/// guaranteed by the deployer, dns-partition.md §10-R-dns1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DnsGroup {
    #[default]
    Domestic,
    Trusted,
}

/// Anti-poison mode (mirrors the engine's `AntiPoison`, D-3 two states; no
/// TrustedOnly -- §9-3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DnsAntiPoisonMode {
    /// Pure partitioning: single query to the selected group, direct reply
    #[default]
    Off,
    /// Concurrently double-query the domestic selection; disjoint answer sets
    /// mean divergence -> take trusted + increment `pollution_suspected`
    CrossCheck,
}

/// Partition rule (D-2): leading dot in pattern = suffix match (`.cn` matches
/// `x.cn` but not `cn`), everything else = exact; first match wins on
/// normalized (lowercased + trailing dot removed) domains, config order is
/// priority
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    pub pattern: String,
    pub group: DnsGroup,
}

/// Cache block (D-4: TTL clamped per reply to [min_ttl, max_ttl], ttl=0 not
/// cached, NXDOMAIN negative caching, evict oldest when full)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCacheBlockConfig {
    /// Evict-when-full threshold
    #[serde(default = "default_dns_cache_entries")]
    pub max_entries: usize,
    #[serde(default = "default_dns_min_ttl")]
    pub min_ttl: u32,
    #[serde(default = "default_dns_max_ttl")]
    pub max_ttl: u32,
    /// NXDOMAIN negative-cache switch
    #[serde(default = "default_true")]
    pub enable_negative_cache: bool,
    #[serde(default = "default_dns_negative_ttl")]
    pub negative_ttl: u32,
}

const fn default_dns_cache_entries() -> usize {
    10_000
}
const fn default_dns_min_ttl() -> u32 {
    60
}
const fn default_dns_max_ttl() -> u32 {
    86_400
}
const fn default_dns_negative_ttl() -> u32 {
    300
}
const fn default_dns_timeout_ms() -> u64 {
    5_000
}
const fn default_dns_retries() -> u32 {
    2
}
fn default_dns_listen_address() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}
const fn default_dns_listen_port() -> u16 {
    15_353
}

/// fake-ip block (G1-10): None = off (no change to existing config). When
/// enabled, the local DNS surface replies to client A queries with stable fake
/// addresses from the pool; the egress surface reverse-maps the fake address
/// to the original domain to fill routing.
///
/// Reply mode (RIL-142 criterion): block present = **virtual reply (fake-ip)**;
/// block absent = **real reply (redir-host semantics)** -- A/AAAA are resolved
/// for real as usual and routing follows address semantics (the domain surface
/// is filled in by RIL-143 sniffing). No separate mode field: the block's
/// on/off is the mode switch (switching = config generation renewal; existing
/// sessions stay pinned to their original generation per RIL-020).
///
/// Dual stack (RIL-142): `range6` absent = AAAA resolved for real as usual (no
/// change to existing config); present = AAAA queries also get stable fake
/// addresses from the pool (IPv6 pool allocated independently, A/AAAA each
/// reverse-mapped in their own family). `exceptions` = exception domain suffix
/// list (full-label suffix match, lowercased normalization): queries matching
/// an exception skip pool allocation and are resolved for real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    /// Enabled by default when the block is present
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// fake-ip pool range (IPv4 CIDR; RFC 2544 benchmark range 198.18.0.0/15)
    #[serde(default = "default_fake_ip_range")]
    pub range: String,
    /// IPv6 pool range (optional; absent = AAAA resolved for real as usual --
    /// no change to existing config). A ULA range is recommended (pick a
    /// subnet within fc00::/7): loopback/link-local ranges are rejected during
    /// validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range6: Option<String>,
    /// Exception domain suffix list (optional; full-label suffix match --
    /// `example.com` matches `example.com` and `a.example.com`, but not
    /// `notexample.com`): A/AAAA queries matching an exception skip pool
    /// allocation and are resolved for real (virtual replies do not override
    /// the explicit exception surface).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<String>,
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/15".to_string()
}

impl FakeIpConfig {
    /// Value-domain build-time interception: the range must be a valid IPv4
    /// CIDR with prefix 1..=30 (pool >= 4 addresses). Deep checks (invalid
    /// prefix / invalid address / host bits not cleared) are reported here;
    /// build failures surface at the config load surface.
    pub fn validate(&self) -> Result<()> {
        let (ip_part, prefix_part) = self.range.split_once('/').ok_or_else(|| {
            anyhow::anyhow!(
                "network.dns.fake_ip.range missing prefix length: {:?}",
                self.range
            )
        })?;
        let ip: std::net::Ipv4Addr = ip_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range address must be IPv4: {ip_part:?}")
        })?;
        let prefix: u32 = prefix_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range prefix must be numeric: {prefix_part:?}")
        })?;
        anyhow::ensure!(
            (1..=30).contains(&prefix),
            "network.dns.fake_ip.range prefix must be in 1..=30 (pool has at least 4 addresses): {:?}",
            self.range
        );
        let host_bits = 32 - prefix;
        let mask = u32::MAX << host_bits;
        anyhow::ensure!(
            u32::from(ip) & mask == u32::from(ip),
            "network.dns.fake_ip.range address has host bits set (write a network address): {:?}",
            self.range
        );
        self.ensure_no_v4_segment_conflict(ip, prefix)?;
        if let Some(range6) = &self.range6 {
            Self::validate_range6(range6)?;
        }
        for e in &self.exceptions {
            let t = e.trim();
            anyhow::ensure!(
                !t.is_empty(),
                "network.dns.fake_ip.exceptions contains an empty entry (an exception must be a non-empty domain suffix)"
            );
            anyhow::ensure!(
                !t.starts_with('.') && !t.ends_with('.'),
                "network.dns.fake_ip.exceptions entries must be bare domain suffixes (no leading or trailing dot): {t:?}"
            );
        }
        Ok(())
    }

    /// Reject v4 pool ranges conflicting with reserved network segments
    /// (RIL-142 acceptance "reserved segment conflict rejected"): the pool
    /// range must not cover loopback (127/8), link-local/APIPA (169.254/16),
    /// RFC 1918 private ranges (10/8, 172.16/12, 192.168/16), RFC 5737
    /// documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24), or the
    /// RFC 2544 benchmark range outside this range itself -- any hit is
    /// rejected at validation (if a fake address fell inside a really reachable
    /// segment, traffic would be sent into the real network when the reverse
    /// mapping is missing, breaking the "lost mapping never reaches the public
    /// internet" defense-line premise). `range` itself allows the RFC 2544
    /// range (canonical fake-ip space); every other reserved range is
    /// rejected.
    fn ensure_no_v4_segment_conflict(&self, ip: std::net::Ipv4Addr, prefix: u32) -> Result<()> {
        const RESERVED: &[(&str, u32, u8)] = &[
            // (segment name, network address u32, prefix)
            ("loopback 127.0.0.0/8", 0x7F00_0000, 8),
            ("link-local/APIPA 169.254.0.0/16", 0xA9FE_0000, 16),
            ("private 10.0.0.0/8", 0x0A00_0000, 8),
            ("private 172.16.0.0/12", 0xAC10_0000, 12),
            ("private 192.168.0.0/16", 0xC0A8_0000, 16),
            ("documentation 192.0.2.0/24", 0xC000_0200, 24),
            ("documentation 198.51.100.0/24", 0xC633_6400, 24),
            ("documentation 203.0.113.0/24", 0xCB00_7100, 24),
        ];
        let pool_base = u32::from(ip);
        let pool_mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(u32::MAX);
        for (name, net, net_prefix) in RESERVED {
            let net_mask = u32::MAX
                .checked_shl(32 - u32::from(*net_prefix))
                .unwrap_or(u32::MAX);
            // Overlap detection: compare the "base address" of each network --
            // pool base inside the network or network base inside the pool
            // means overlap
            let pool_in_net = pool_base & net_mask == *net & net_mask;
            let net_in_pool = (*net & pool_mask) == pool_base & pool_mask;
            anyhow::ensure!(
                !(pool_in_net || net_in_pool),
                "network.dns.fake_ip.range conflicts with reserved network segment ({name}) -- the fake-address pool must not fall in a real reachable segment: {:?}",
                self.range
            );
        }
        Ok(())
    }

    /// v6 pool deep checks (RIL-142): valid IPv6 CIDR, prefix 1..=126 (pool
    /// of at least 4 addresses), host bits cleared; reserved-segment conflict
    /// rejected (loopback ::1/128, link-local fe80::/10, documentation
    /// 2001:db8::/32). ULA (fc00::/7) is allowed (canonical fake-v6 space;
    /// the docs recommend choosing a subnet that is not a home-internal one).
    fn validate_range6(range6: &str) -> Result<()> {
        let (ip_part, prefix_part) = range6.split_once('/').ok_or_else(|| {
            anyhow::anyhow!("network.dns.fake_ip.range6 missing prefix length: {range6:?}")
        })?;
        let ip: std::net::Ipv6Addr = ip_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range6 address must be IPv6: {ip_part:?}")
        })?;
        let prefix: u32 = prefix_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range6 prefix must be numeric: {prefix_part:?}")
        })?;
        anyhow::ensure!(
            (1..=126).contains(&prefix),
            "network.dns.fake_ip.range6 prefix must be in 1..=126 (pool has at least 4 addresses): {range6:?}"
        );
        let host_bits = 128 - prefix;
        let mask = if host_bits >= 128 {
            u128::MAX
        } else {
            u128::MAX << host_bits
        };
        anyhow::ensure!(
            u128::from(ip) & mask == u128::from(ip),
            "network.dns.fake_ip.range6 address has host bits set (write a network address): {range6:?}"
        );
        let base = u128::from(ip);
        let pool_mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(u128::MAX);
        // Reserved segments (segment name, network base (high bits aligned),
        // prefix): loopback ::1/128, link-local fe80::/10, documentation
        // 2001:db8::/32
        const RESERVED6: &[(&str, u128, u32)] = &[
            ("loopback ::1/128", 1, 128),
            (
                "link-local fe80::/10",
                0x3FAu128 << 118, // top 10 bits 1111111010
                10,
            ),
            ("documentation 2001:db8::/32", 0x2001_0DB8u128 << 96, 32),
        ];
        for (name, rbase, rprefix) in RESERVED6 {
            let rmask = u128::MAX.checked_shl(128 - rprefix).unwrap_or(u128::MAX);
            let pool_in_net = base & rmask == rbase & rmask;
            let net_in_pool = (rbase & pool_mask) == base & pool_mask;
            anyhow::ensure!(
                !(pool_in_net || net_in_pool),
                "network.dns.fake_ip.range6 conflicts with reserved network segment ({name}) -- the fake-address pool must not fall in a real reachable segment: {range6:?}"
            );
        }
        Ok(())
    }

    /// Exception hit (RIL-142): full-label suffix match (lowercased
    /// normalization) -- `example.com` matches `example.com` / `a.example.com`
    /// but not `notexample.com`. Called by the engine before pool allocation;
    /// always false when the exception list is empty.
    pub fn is_exception(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.exceptions.iter().any(|e| {
            let e = e.trim().to_ascii_lowercase();
            d == e || d.ends_with(&format!(".{e}"))
        })
    }
}

/// network.dns block: two upstream groups + partition rules + anti-poison +
/// cache + local listen. Enabled by default when present (opposite of
/// obfuscation's enabled=false default -- DNS listening is an explicit opt-in
/// config block, presence is intent; false allows temporary shutdown and
/// tolerates half-config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsBlockConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// domestic group upstream list; empty by default falls back to
    /// `network.tun.dns_servers` with port 53 added (fallback happens at
    /// conversion -- validate only sees this block, dns-partition.md §4-4).
    /// Forms (G1-8): `ip:port` (UDP) / `tls://host[:port]` (DoT, default 853) /
    /// `https://url` (DoH)
    #[serde(default)]
    pub domestic: Vec<String>,
    /// trusted group upstreams (same forms as domestic); trust is guaranteed
    /// by the deployer (§10-R-dns1), no fallback
    #[serde(default)]
    pub trusted: Vec<String>,
    /// DoT/DoH upstream certificate verification switch; false by default
    /// means verify (webpki roots). Only set true for explicit intranet/loopback
    /// tests -- setting true in production is the deployer's own risk.
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Partition rules (config order is priority, first match wins)
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// Fallback group for non-matches; domestic by default (web-acceleration
    /// scenario: unlisted domains go to the geographically close one)
    #[serde(default)]
    pub default_group: DnsGroup,
    /// Anti-poison setting; off by default
    #[serde(default)]
    pub anti_poison: DnsAntiPoisonMode,
    /// Per-upstream-query timeout (milliseconds)
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
    /// Retry count per server
    #[serde(default = "default_dns_retries")]
    pub retries: u32,
    /// Cache block; None = no caching
    #[serde(default)]
    pub cache: Option<DnsCacheBlockConfig>,
    /// Local listen address (LocalDnsServer delivery form §2-D-7; TUN hijack
    /// integration comes after P1-2 lands, §9-4 -- the listener is an
    /// independently usable surface)
    #[serde(default = "default_dns_listen_address")]
    pub listen_address: IpAddr,
    /// Local listen port; 0 is rejected at build time (same as the M0 factory criterion)
    #[serde(default = "default_dns_listen_port")]
    pub listen_port: u16,
    /// fake-ip block (G1-10); None = off (no change to existing config)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<FakeIpConfig>,
    /// Static hosts mapping (G2-15): domain -> IPv4/IPv6 literal; A/AAAA
    /// queries hitting the local DNS surface are answered directly (the real
    /// mapped address, no upstream, no fake-ip). Keys match exactly (lowercased,
    /// no wildcards); None/empty = off (no change to existing config)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<std::collections::BTreeMap<String, String>>,
    /// Bootstrap upstreams (RIL-144): IPs used exclusively to resolve the
    /// host of domain-form DoT upstreams -- only IP literals accepted (UDP
    /// `ip:port` / `tls://ip:port`); domain-form bootstrap entries would need
    /// resolution themselves (loopback vector) and are named-rejected at
    /// validation. Once declared, bootstrap is an exclusive surface (DoT
    /// domain hosts go only through this group; resolution failure = query
    /// failure, no silent fallback to the system resolver); absent = existing
    /// criterion (domain hosts are resolved via the system resolver at connect
    /// time, with a build-time warn naming the leak/loopback risk). DoH is not
    /// in this surface (reqwest has no socket-level hook, URL hosts still go
    /// through the system stack -- documented as is).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<String>,
}

impl DnsBlockConfig {
    /// dns-partition.md §5-E1 build-time validation. Whether the empty-domestic
    /// fallback to tun.dns_servers is satisfiable is not judged here (validate
    /// only sees this block) -- blocking when it is still empty after fallback
    /// and referenced happens at rillane-runtime conversion; enabled=false
    /// short-circuits first to tolerate half-config (§2.5 criterion).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        for (group, servers) in [("domestic", &self.domestic), ("trusted", &self.trusted)] {
            for s in servers {
                // Three forms (G1-8): `ip:port` (UDP) / `tls://host[:port]` (DoT) /
                // `https://url` (DoH); only shape validation here, real parsing
                // belongs to the engine conversion layer
                let s_trim = s.trim();
                if let Some(rest) = s_trim.strip_prefix("https://") {
                    anyhow::ensure!(
                        !rest.trim().is_empty() && rest.trim() != "/",
                        "network.dns.{group} DoH upstream URL missing host: {s:?}"
                    );
                    continue;
                }
                if let Some(rest) = s_trim
                    .strip_prefix("tls://")
                    .or_else(|| s_trim.strip_prefix("dot://"))
                {
                    let host = rest
                        .rsplit_once(':')
                        .filter(|(_, p)| p.parse::<u16>().is_ok())
                        .map_or(rest, |(h, _)| h);
                    anyhow::ensure!(
                        !host.is_empty(),
                        "network.dns.{group} DoT upstream missing host: {s:?}"
                    );
                    if let Some((_, p)) = rest.rsplit_once(':') {
                        anyhow::ensure!(
                            p.parse::<u16>().map(|p| p != 0).unwrap_or(false),
                            "network.dns.{group} DoT upstream port invalid: {s:?}"
                        );
                    }
                    continue;
                }
                let addr: std::net::SocketAddr = s
                    .parse()
                    .with_context(|| {
                        format!("network.dns.{group} upstream must be in ip:port / tls://host:port / https://url form: {s:?}")
                    })?;
                anyhow::ensure!(
                    addr.port() != 0,
                    "network.dns.{group} upstream port must not be 0: {s:?}"
                );
            }
        }
        for rule in &self.rules {
            anyhow::ensure!(
                !rule.pattern.trim().is_empty(),
                "network.dns.rules[].pattern must not be empty"
            );
            if let Some(suffix) = rule.pattern.strip_prefix('.') {
                anyhow::ensure!(
                    !suffix.is_empty(),
                    "network.dns.rules[].pattern bare \".\" does not form a suffix rule: {:?}",
                    rule.pattern
                );
            }
        }
        // Duplicate pattern = config error: under first-match-wins semantics the
        // later one never takes effect (silent override is untestable)
        for (i, a) in self.rules.iter().enumerate() {
            for b in &self.rules[i + 1..] {
                anyhow::ensure!(
                    a.pattern != b.pattern,
                    "network.dns.rules pattern duplicated: {:?}",
                    a.pattern
                );
            }
        }
        if self.anti_poison == DnsAntiPoisonMode::CrossCheck {
            anyhow::ensure!(
                !self.trusted.is_empty(),
                "network.dns.anti_poison = cross_check requires a non-empty trusted group (E1, dns-partition.md §5)"
            );
        }
        if let Some(cache) = &self.cache {
            anyhow::ensure!(
                cache.min_ttl <= cache.max_ttl,
                "network.dns.cache.min_ttl ({}) should not exceed max_ttl ({})",
                cache.min_ttl,
                cache.max_ttl
            );
            anyhow::ensure!(
                cache.max_entries >= 1,
                "network.dns.cache.max_entries must be >= 1"
            );
            anyhow::ensure!(
                cache.negative_ttl >= 1,
                "network.dns.cache.negative_ttl must be >= 1"
            );
        }
        anyhow::ensure!(self.timeout_ms >= 1, "network.dns.timeout_ms must be >= 1");
        anyhow::ensure!(
            self.listen_port != 0,
            "network.dns.listen_port must not be 0"
        );
        if let Some(fake) = &self.fake_ip {
            if fake.enabled {
                fake.validate()?;
            }
        }
        // Bootstrap upstreams (RIL-144): only IP literals accepted (UDP
        // `ip:port` / DoT `tls://ip[:port]`) -- a bootstrap that itself needs
        // resolution is a loop vector; domain-form / DoH entries are
        // named-rejected (loop prevention is this surface's reason for being,
        // relaxing the shape defeats it).
        for b in &self.bootstrap {
            let t = b.trim();
            if let Some(rest) = t
                .strip_prefix("tls://")
                .or_else(|| t.strip_prefix("dot://"))
            {
                let (host, has_port, port) = match rest.rsplit_once(':') {
                    Some((h, ps)) => match ps.parse::<u16>() {
                        Ok(p) => (h, true, p),
                        Err(_) => (rest, false, 0),
                    },
                    None => (rest, false, 0),
                };
                anyhow::ensure!(
                    !host.is_empty() && host.parse::<std::net::IpAddr>().is_ok(),
                    "network.dns.bootstrap DoT entry host must be an IP literal (a domain bootstrap needs resolution itself, i.e. a loop vector): {b:?}"
                );
                anyhow::ensure!(
                    !has_port || port != 0,
                    "network.dns.bootstrap upstream port must not be 0: {b:?}"
                );
                continue;
            }
            anyhow::ensure!(
                t.parse::<std::net::SocketAddr>().is_ok(),
                "network.dns.bootstrap entry must be ip:port or tls://ip:port (domain/DoH bootstrap is named-rejected -- bootstrap must not depend on resolution): {b:?}"
            );
            anyhow::ensure!(
                !t.ends_with(":0"),
                "network.dns.bootstrap upstream port must not be 0: {b:?}"
            );
        }
        if let Some(hosts) = &self.hosts {
            for (k, v) in hosts {
                anyhow::ensure!(
                    !k.trim().is_empty(),
                    "network.dns.hosts key must not be empty"
                );
                anyhow::ensure!(
                    k.trim().parse::<std::net::IpAddr>().is_err(),
                    "network.dns.hosts key must be a domain, not an IP address: {k:?}"
                );
                anyhow::ensure!(
                    v.trim().parse::<std::net::IpAddr>().is_ok(),
                    "network.dns.hosts value must be an IPv4/IPv6 literal: {k:?} -> {v:?}"
                );
            }
        }
        Ok(())
    }
}
