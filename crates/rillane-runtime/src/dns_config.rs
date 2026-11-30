//! network.dns config block → engine type conversion + DNS service lifecycle (dns-partition.md
//! §4-4).
//!
//! Decision: rillane-config mirrors serde types (zero platform dependency); conversion
//! lands in this crate (`NetworkBlockConfig` → `NetworkConfig`, same precedent).
//! Listening is independent of the TUN / network-virtualization switches (§9-4: local
//! listening is a standalone usable surface; TUN hijack integration lands after P1-2).

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use rillane_config::{DnsAntiPoisonMode, DnsBlockConfig, DnsGroup};
use rillane_platform::network::{
    dns::DnsCacheConfig,
    dns_engine::{
        AntiPoison, DnsResolver, DnsResolverSnapshot, DnsStatsSnapshot, DnsUpstream,
        LocalDnsServer, PartitionPattern, ResolverConfig, UpstreamGroup,
    },
};
use tokio::{
    sync::{oneshot, Mutex},
    task::JoinHandle,
};
use tracing::warn;

/// `DnsBlockConfig` → engine `ResolverConfig` (dns-partition.md §4-4 mapping).
///
/// - an empty domestic list falls back to `tun_dns_servers` with port 53 (E5
///   satisfiability is settled here — validate only sees this block); still empty
///   after fallback and referenced by default/rules → Err;
/// - trusted has no fallback (trust is the deployer's responsibility, §10-R-dns1);
///   empty and referenced → Err;
/// - a leading dot in a rule = suffix, otherwise exact (D-2 criterion);
///   normalization happens at engine `DnsPartition` construction (verified in M0);
/// - direct-call defense when validate did not run: report each bad upstream
///   with the original string.
pub fn dns_block_to_resolver_config(
    cfg: &DnsBlockConfig,
    tun_dns_servers: &[IpAddr],
) -> Result<ResolverConfig> {
    let parse_group = |group: &str, servers: &[String]| -> Result<Vec<DnsUpstream>> {
        servers
            .iter()
            .map(|s| {
                DnsUpstream::parse(s).with_context(|| {
                    format!("network.dns.{group} upstream parse failed: {s:?} (ip:port / tls://host:port / https://url)")
                })
            })
            .collect()
    };
    let mut domestic = parse_group("domestic", &cfg.domestic)?;
    if domestic.is_empty() && !tun_dns_servers.is_empty() {
        warn!(
            target: "rillane::network",
            count = tun_dns_servers.len(),
            "network.dns.domestic is empty, falling back to network.tun.dns_servers:53"
        );
        domestic = tun_dns_servers
            .iter()
            .map(|ip| DnsUpstream::Udp(SocketAddr::new(*ip, 53)))
            .collect();
    }
    let trusted = parse_group("trusted", &cfg.trusted)?;
    // Bootstrap group (RIL-144): the config layer already restricts this to IP literals;
    // convert each entry here, reporting the original string on error.
    // Once declared, domain-name DoT hosts go exclusively through bootstrap (failure
    // to reach it fails the query; no silent fallback to the system resolver);
    // empty = legacy behavior.
    let bootstrap = parse_group("bootstrap", &cfg.bootstrap)?;

    let map_group = |g: DnsGroup| match g {
        DnsGroup::Domestic => UpstreamGroup::Domestic,
        DnsGroup::Trusted => UpstreamGroup::Trusted,
    };
    let rules = cfg
        .rules
        .iter()
        .map(|r| {
            let pattern = if r.pattern.starts_with('.') {
                PartitionPattern::Suffix(r.pattern.clone())
            } else {
                PartitionPattern::Exact(r.pattern.clone())
            };
            (pattern, map_group(r.group))
        })
        .collect::<Vec<_>>();
    let default_group = map_group(cfg.default_group);

    let domestic_referenced = matches!(default_group, UpstreamGroup::Domestic)
        || rules
            .iter()
            .any(|(_, g)| matches!(g, UpstreamGroup::Domestic));
    let trusted_referenced = matches!(default_group, UpstreamGroup::Trusted)
        || rules
            .iter()
            .any(|(_, g)| matches!(g, UpstreamGroup::Trusted));
    anyhow::ensure!(
        !(domestic.is_empty() && domestic_referenced),
        "network.dns.domestic is empty and tun.dns_servers is not configured, but the domestic group is referenced by default/rules (E1) — configure network.dns.domestic or network.tun.dns_servers"
    );
    anyhow::ensure!(
        !(trusted.is_empty() && trusted_referenced),
        "network.dns.trusted is empty but referenced by default/rules (E1) — the trusted group must be configured explicitly (dns-partition.md §10-R-dns1)"
    );

    let cache = cfg.cache.as_ref().map(|c| DnsCacheConfig {
        max_entries: c.max_entries,
        min_ttl: u64::from(c.min_ttl),
        max_ttl: u64::from(c.max_ttl),
        enable_negative_cache: c.enable_negative_cache,
        negative_ttl: u64::from(c.negative_ttl),
        ..DnsCacheConfig::default()
    });

    warn_bootstrap_gaps(&domestic, &trusted, &bootstrap);
    Ok(ResolverConfig {
        domestic,
        trusted,
        bootstrap,
        rules,
        default_group,
        anti_poison: match cfg.anti_poison {
            DnsAntiPoisonMode::Off => AntiPoison::Off,
            DnsAntiPoisonMode::CrossCheck => AntiPoison::CrossCheck,
        },
        timeout: Duration::from_millis(cfg.timeout_ms),
        retries: cfg.retries,
        cache,
        tls_skip_verify: cfg.tls_skip_verify,
        egress_mark: rillane_core::net_mark::egress_fwmark(),
    })
}

/// Bootstrap build-time hints (RIL-144 "no false claim of zero leakage"): name
/// two residual risks per group: (1) a domain-form DoT upstream exists while no
/// bootstrap group is declared — connection goes through the system resolver
/// (possible loop/leak under TUN include); (2) DoH upstreams (URL host always
/// uses the system stack; bootstrap does not cover reqwest transport in this
/// version). At most one of each per build (process-level dedup).
fn warn_bootstrap_gaps(
    domestic: &[DnsUpstream],
    trusted: &[DnsUpstream],
    bootstrap: &[DnsUpstream],
) {
    static DOT_WARNED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    static DOH_WARNED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    let has_domain_dot = domestic.iter().chain(trusted).any(
        |u| matches!(u, DnsUpstream::Dot { host, .. } if host.parse::<std::net::IpAddr>().is_err()),
    );
    let has_doh = domestic
        .iter()
        .chain(trusted)
        .any(|u| matches!(u, DnsUpstream::Doh { .. }));
    if has_domain_dot && bootstrap.is_empty() && DOT_WARNED.set(()).is_ok() {
        warn!(
            target: "rillane::network",
            "DoT upstream has a domain-form host and network.dns.bootstrap is not declared — connections will go through the system resolver (possible loop/leak under TUN include); declare a bootstrap group (IP-literal upstreams) or switch to IP-form upstreams"
        );
    }
    if has_doh && DOH_WARNED.set(()).is_ok() {
        warn!(
            target: "rillane::network",
            "DoH upstream URL hosts always go through the system stack in this version (bootstrap does not cover reqwest transport; no socket-level hook) — no false claim of zero leakage; use UDP/DoT upstreams if bootstrap routing is required"
        );
    }
}

/// DNS service (P2-8 M1 observation seam): `DnsResolver` singleton + local UDP
/// listener lifecycle. start/stop semantics align with `EngineDnsHandler` (oneshot
/// shutdown bridge + JoinHandle retained; take-then-await avoids MutexGuard across
/// await boundaries — same fix precedent as rollback_all).
pub struct DnsService {
    resolver: Arc<DnsResolver>,
    listen: SocketAddr,
    /// fake-ip pool (G1-10): Some = the local listener answers client A queries
    /// with stable fake addresses from the pool; None = disabled (no behavior
    /// change from before). Since RIL-142, the v6 pool is assembled with the table.
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    /// exception domain table (RIL-142): Some = A/AAAA queries matching an exception
    /// skip pool allocation and resolve normally; None = no exceptions (no behavior
    /// change from before).
    fake_ip_exceptions: Option<Arc<rillane_core::fake_ip::FakeIpExceptions>>,
    /// static hosts table (G2-15): Some = the local listener answers A/AAAA queries
    /// with the mapped real address directly (takes precedence over fake-ip);
    /// None = no table (no behavior change from before).
    hosts: Option<Arc<rillane_core::hosts::DnsHosts>>,
    /// generation source (RIL-020 resolution context): Some = fake-ip allocation
    /// writes the current config generation into the binding; None = empty
    /// generation (explicitly absent). Once the publish coordinator (RIL-019)
    /// is wired up, runtime assembly supplies the real generation reading.
    generation_source: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    run: Mutex<Option<DnsServiceRun>>,
}

struct DnsServiceRun {
    /// Sender is retained with the handle; drop also closes the bridge (stop
    /// uses an explicit send for clear semantics).
    _shutdown: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl fmt::Debug for DnsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsService")
            .field("listen", &self.listen)
            .finish()
    }
}

impl DnsService {
    pub fn new(
        resolver: Arc<DnsResolver>,
        listen: SocketAddr,
        fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
        hosts: Option<Arc<rillane_core::hosts::DnsHosts>>,
    ) -> Self {
        Self {
            resolver,
            listen,
            fake_ip,
            fake_ip_exceptions: None,
            hosts,
            generation_source: None,
            run: Mutex::new(None),
        }
    }

    /// Inject the exception domain table (RIL-142): A/AAAA queries matching an
    /// exception skip pool allocation and resolve normally. Not injected = no
    /// exceptions.
    pub fn with_fake_ip_exceptions(
        mut self,
        exceptions: Arc<rillane_core::fake_ip::FakeIpExceptions>,
    ) -> Self {
        self.fake_ip_exceptions = Some(exceptions);
        self
    }

    /// Inject the generation source (RIL-020 resolution context): when the local
    /// listener allocates a fake-ip, it writes the current config generation into
    /// the binding (readable via `FakeIpTable::reverse_with_context`; routing uses
    /// it to attach the correct generation when building plans). Not injected =
    /// empty generation.
    pub fn with_generation_source(mut self, source: Arc<dyn Fn() -> String + Send + Sync>) -> Self {
        self.generation_source = Some(source);
        self
    }

    /// fake-ip pool handle (None = disabled) — runtime assembly hands it to the
    /// entry plane for outbound target-domain backfill (G1-10).
    pub fn fake_ip(&self) -> Option<Arc<rillane_core::fake_ip::FakeIpTable>> {
        self.fake_ip.clone()
    }

    /// Static hosts table handle (None = not configured) — observation/acceptance surface.
    pub fn hosts(&self) -> Option<Arc<rillane_core::hosts::DnsHosts>> {
        self.hosts.clone()
    }

    /// Resolver singleton (direct-use surface beyond control-plane flush/metrics).
    pub fn resolver(&self) -> &Arc<DnsResolver> {
        &self.resolver
    }

    /// Configured listen address (bind failures surface inside the task; this
    /// getter does not confirm the actual bound address).
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Stats snapshot (control plane /dns/stats data source; satisfies the
    /// "hit rate has a metric" acceptance criterion).
    pub fn stats_snapshot(&self) -> DnsStatsSnapshot {
        self.resolver.stats_snapshot()
    }

    /// Resolver shape snapshot (control plane /dns/resolvers data source;
    /// RIL-144 diagnostics "show the actual resolver/query egress").
    pub fn resolver_snapshot(&self) -> DnsResolverSnapshot {
        self.resolver.resolver_snapshot()
    }

    /// Clear the cache (pass-through for control-plane operations).
    pub fn clear_cache(&self) {
        self.resolver.clear_cache();
    }

    /// Start the local listener; a repeated start returns Err. Bind failures
    /// surface inside the task — presented through the same path as entry-endpoint
    /// "abnormal exit".
    pub async fn start(&self) -> Result<()> {
        let mut run = self.run.lock().await;
        if run.is_some() {
            anyhow::bail!("DNS service already running (listen {})", self.listen);
        }
        let (tx, rx) = oneshot::channel();
        let mut server = LocalDnsServer::new(
            Arc::clone(&self.resolver),
            self.listen.ip(),
            self.listen.port(),
            self.fake_ip.clone(),
            self.hosts.clone(),
        );
        if let Some(source) = self.generation_source.clone() {
            server = server.with_generation_source(source);
        }
        if let Some(exceptions) = self.fake_ip_exceptions.clone() {
            server = server.with_fake_ip_exceptions(exceptions);
        }
        let task = tokio::spawn(async move { server.serve(rx).await });
        *run = Some(DnsServiceRun {
            _shutdown: tx,
            task,
        });
        Ok(())
    }

    /// Close the bridge and wait for the listener task to exit; not running =
    /// no-op Ok.
    pub async fn stop(&self) -> Result<()> {
        let run = self.run.lock().await.take();
        if let Some(run) = run {
            let _ = run._shutdown.send(());
            return run
                .task
                .await
                .context("DNS listener task exited abnormally")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rillane_platform::network::{
        dns_engine::{decode_query, encode_query, encode_response, DnsAnswer, DnsAnswerData},
        DnsRecordType,
    };
    use tokio::net::UdpSocket;

    fn block(yaml: &str) -> DnsBlockConfig {
        serde_yaml::from_str(yaml).expect("block should parse")
    }

    /// §4-4 full-field mapping: both rule-mode criteria, group mapping,
    /// anti-poisoning, cache, and timeout.
    #[test]
    fn conversion_maps_all_fields() {
        let cfg = block(
            "domestic: ['223.5.5.5:53']\n\
             trusted: ['1.1.1.1:53', '[2001:db8::1]:53']\n\
             rules:\n  \
             - { pattern: '.cn', group: domestic }\n  \
             - { pattern: 'Example.COM.', group: trusted }\n\
             default_group: trusted\n\
             anti_poison: cross_check\n\
             timeout_ms: 2500\n\
             retries: 3\n\
             cache: { max_entries: 128, min_ttl: 30, max_ttl: 600, enable_negative_cache: false, negative_ttl: 60 }",
        );
        let out = dns_block_to_resolver_config(&cfg, &[]).expect("conversion should succeed");
        assert_eq!(
            out.domestic,
            vec![DnsUpstream::Udp(
                "223.5.5.5:53".parse::<SocketAddr>().unwrap()
            )]
        );
        assert_eq!(out.trusted.len(), 2);
        assert_eq!(
            out.trusted[1],
            DnsUpstream::Udp("[2001:db8::1]:53".parse::<SocketAddr>().unwrap()),
            "IPv6 upstream should parse"
        );
        assert_eq!(out.rules.len(), 2);
        assert_eq!(
            out.rules[0].0,
            PartitionPattern::Suffix(".cn".to_string()),
            "leading dot = suffix"
        );
        assert_eq!(
            out.rules[1].0,
            PartitionPattern::Exact("Example.COM.".to_string()),
            "no leading dot = exact (normalization belongs to engine construction)"
        );
        assert_eq!(out.rules[0].1, UpstreamGroup::Domestic);
        assert_eq!(out.rules[1].1, UpstreamGroup::Trusted);
        assert_eq!(out.default_group, UpstreamGroup::Trusted);
        assert_eq!(out.anti_poison, AntiPoison::CrossCheck);
        assert_eq!(out.timeout, Duration::from_millis(2_500));
        assert_eq!(out.retries, 3);
        let cache = out.cache.expect("cache block should be mapped");
        assert_eq!(cache.max_entries, 128);
        assert_eq!(cache.min_ttl, 30);
        assert_eq!(cache.max_ttl, 600);
        assert!(!cache.enable_negative_cache);
        assert_eq!(cache.negative_ttl, 60);
    }

    /// An empty domestic list falls back to tun.dns_servers:53; an explicit
    /// domestic list takes precedence and is not mixed with fallback entries.
    #[test]
    fn domestic_falls_back_to_tun_dns_servers() {
        let cfg = block("default_group: trusted\ntrusted: ['1.1.1.1:53']");
        let tun_dns = ["192.168.1.1".parse::<IpAddr>().unwrap()];
        let out = dns_block_to_resolver_config(&cfg, &tun_dns).expect("fallback should succeed");
        assert_eq!(
            out.domestic,
            vec![DnsUpstream::Udp(SocketAddr::from(([192, 168, 1, 1], 53)))],
            "fallback should derive port 53"
        );

        let cfg =
            block("domestic: ['223.5.5.5:53']\ndefault_group: trusted\ntrusted: ['1.1.1.1:53']");
        let out =
            dns_block_to_resolver_config(&cfg, &tun_dns).expect("explicit should take priority");
        assert_eq!(
            out.domestic,
            vec![DnsUpstream::Udp(
                "223.5.5.5:53".parse::<SocketAddr>().unwrap()
            )],
            "explicit domestic should not be mixed with fallback"
        );
    }

    /// G1-8: tls:// / dot:// / https:// upstream strings → three engine DnsUpstream
    /// variants.
    #[test]
    fn encrypted_upstream_forms_convert() {
        let cfg = block(
            "domestic: ['tls://dns.cn:8853']\n\
             trusted: ['dot://one-dot.example', 'https://dns.example/dns-query', '1.1.1.1:53']\n\
             default_group: trusted",
        );
        let out = dns_block_to_resolver_config(&cfg, &[]).expect("conversion should succeed");
        assert_eq!(
            out.domestic,
            vec![DnsUpstream::Dot {
                host: "dns.cn".into(),
                port: 8853,
                sni: "dns.cn".into()
            }]
        );
        assert_eq!(
            out.trusted[0],
            DnsUpstream::Dot {
                host: "one-dot.example".into(),
                port: 853,
                sni: "one-dot.example".into()
            },
            "dot:// alias + default port 853"
        );
        assert_eq!(
            out.trusted[1],
            DnsUpstream::Doh {
                url: "https://dns.example/dns-query".into()
            }
        );
        assert_eq!(
            out.trusted[2],
            DnsUpstream::Udp("1.1.1.1:53".parse().unwrap()),
            "bare ip:port still maps to UDP"
        );
        assert!(!out.tls_skip_verify, "certificates are verified by default");

        // tls_skip_verify config pass-through
        let cfg =
            block("trusted: ['tls://a.example']\ndefault_group: trusted\ntls_skip_verify: true");
        let out = dns_block_to_resolver_config(&cfg, &[]).expect("conversion should succeed");
        assert!(out.tls_skip_verify);

        // an invalid form is reported by name
        let cfg = block("trusted: ['ftp://x']\ndefault_group: trusted");
        let err = dns_block_to_resolver_config(&cfg, &[]).unwrap_err();
        assert!(err.to_string().contains("trusted"), "{err}");
    }

    /// Still empty after fallback and referenced → Err with guidance; unreferenced
    /// (default=trusted and no domestic rule) → Ok (engine validates as a backstop).
    /// An empty trusted group that is referenced is rejected likewise.
    #[test]
    fn empty_referenced_group_rejected() {
        let cfg = block("trusted: ['1.1.1.1:53']");
        let err = dns_block_to_resolver_config(&cfg, &[])
            .expect_err("default=domestic with both empty should be rejected");
        assert!(
            err.to_string().contains("tun.dns_servers"),
            "should point to the fallback surface: {err}"
        );

        let cfg = block("trusted: ['1.1.1.1:53']\nrules:\n  - { pattern: '.cn', group: domestic }");
        let err = dns_block_to_resolver_config(&cfg, &[])
            .expect_err("rule referencing empty domestic should be rejected");
        assert!(
            err.to_string().contains("domestic"),
            "should name domestic: {err}"
        );

        let cfg = block("default_group: trusted\ntrusted: ['1.1.1.1:53']");
        dns_block_to_resolver_config(&cfg, &[])
            .expect("unreferenced domestic should be allowed (engine validation backstop)");

        let cfg = block(
            "domestic: ['223.5.5.5:53']\nrules:\n  - { pattern: 'example.com', group: trusted }",
        );
        let err = dns_block_to_resolver_config(&cfg, &[])
            .expect_err("rule referencing empty trusted should be rejected");
        assert!(
            err.to_string().contains("trusted"),
            "should name trusted: {err}"
        );
    }

    /// Direct-call defense when validate did not run: a bad upstream string is
    /// propagated with the original value.
    #[test]
    fn invalid_upstream_propagates_with_original() {
        let cfg = block("domestic: ['223.5.5.5']\ndefault_group: trusted\ntrusted: ['1.1.1.1:53']");
        let err =
            dns_block_to_resolver_config(&cfg, &[]).expect_err("missing port should be rejected");
        assert!(
            err.to_string().contains("223.5.5.5"),
            "should include the original string: {err}"
        );
    }

    // ---- DnsService lifecycle + end-to-end (mock upstream on local UDP, no external network) ----

    async fn spawn_mock() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("mock should bind");
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(q) = decode_query(&buf[..n]) else {
                    continue;
                };
                let answers = vec![DnsAnswer {
                    domain: q.domain.clone(),
                    rtype: DnsRecordType::A,
                    ttl: 60,
                    data: DnsAnswerData::A(std::net::Ipv4Addr::new(9, 9, 9, 9)),
                }];
                let resp = encode_response(q.id, &q.domain, q.qtype, 0, &answers);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn free_udp_port() -> u16 {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe should bind");
        probe.local_addr().unwrap().port()
    }

    fn service(resolver_cfg: ResolverConfig, port: u16) -> DnsService {
        let resolver =
            Arc::new(DnsResolver::new(resolver_cfg).expect("engine assembly should succeed"));
        DnsService::new(
            resolver,
            SocketAddr::from(([127, 0, 0, 1], port)),
            None,
            None,
        )
    }

    /// Lifecycle: repeated start Err → end-to-end query + stats hit surface → stop →
    /// restart Ok → stop; stop while not running = no-op Ok.
    #[tokio::test]
    async fn dns_service_lifecycle_and_end_to_end() {
        let mock = spawn_mock().await;
        let base = block("default_group: trusted\ntrusted: ['127.0.0.1:53']");
        let mut resolver_cfg =
            dns_block_to_resolver_config(&base, &[]).expect("default conversion should succeed");
        resolver_cfg.trusted = vec![DnsUpstream::Udp(mock)];
        let port = free_udp_port();
        let svc = service(resolver_cfg, port);

        svc.start().await.expect("first start should succeed");
        let err = svc
            .start()
            .await
            .expect_err("repeated start should be rejected");
        assert!(
            err.to_string().contains("already running"),
            "should name the state: {err}"
        );

        // end-to-end: client query → local listener → mock upstream → response
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        let q = encode_query(0x0501, "example.com", DnsRecordType::A).expect("query should encode");
        let mut got = None;
        for _ in 0..100 {
            if cli.send(&q).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            let mut buf = [0u8; 512];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut buf)).await
            {
                got = Some(buf[..n].to_vec());
                break;
            }
        }
        let raw = got.expect("should receive a response");
        let resp = rillane_platform::network::dns_engine::decode_response(&raw)
            .expect("response should decode");
        assert_eq!(resp.id, 0x0501);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 1);

        let snap = svc.stats_snapshot();
        assert!(
            snap.total_queries >= 1,
            "total should count queries: {snap:?}"
        );
        assert_eq!(
            snap.trusted_queries, snap.total_queries,
            "default=trusted sends all queries to trusted"
        );

        svc.stop().await.expect("stop should succeed");
        svc.stop()
            .await
            .expect("stop while not running should be no-op Ok");
        svc.start()
            .await
            .expect("restart after stop should succeed");
        svc.stop().await.expect("final stop should succeed");
    }

    /// RIL-020: resolver config inherits the process egress fwmark (DNS upstream
    /// sockets are out of the proxy path, so upstream queries do not loop through
    /// the proxy under TUN include). The global mark is reset within the test.
    #[test]
    fn resolver_config_inherits_egress_fwmark() {
        rillane_core::net_mark::set_egress_fwmark(0x5E45);
        let base = block("default_group: trusted\ntrusted: ['223.5.5.5:53']");
        let out = dns_block_to_resolver_config(&base, &[]).expect("conversion should succeed");
        assert_eq!(
            out.egress_mark, 0x5E45,
            "conversion should inherit the process egress mark"
        );
        rillane_core::net_mark::set_egress_fwmark(0);
        let out = dns_block_to_resolver_config(&base, &[]).expect("conversion should succeed");
        assert_eq!(
            out.egress_mark, 0,
            "after reset, fallback should carry no mark"
        );
    }

    /// RIL-020 resolution-context end-to-end: DnsService injects a generation source
    /// → A query yields a fake address → pool reverse lookup carries the current
    /// generation (routing uses it to attach the correct generation when building plans).
    #[tokio::test]
    async fn dns_service_wires_generation_source_into_fake_ip() {
        let mock = spawn_mock().await;
        let base = block("default_group: trusted\ntrusted: ['127.0.0.1:53']");
        let mut resolver_cfg =
            dns_block_to_resolver_config(&base, &[]).expect("conversion should succeed");
        resolver_cfg.trusted = vec![DnsUpstream::Udp(mock)];
        let resolver =
            Arc::new(DnsResolver::new(resolver_cfg).expect("engine assembly should succeed"));
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
        let port = free_udp_port();
        let gen_src: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(|| "gen-svc-7".to_string());
        let svc = DnsService::new(
            resolver,
            SocketAddr::from(([127, 0, 0, 1], port)),
            Some(table.clone()),
            None,
        )
        .with_generation_source(gen_src);
        svc.start().await.expect("startup should succeed");
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        let q = encode_query(0x0601, "ctx.example", DnsRecordType::A).expect("query should encode");
        let mut raw = None;
        for _ in 0..100 {
            if cli.send(&q).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            let mut buf = [0u8; 512];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut buf)).await
            {
                raw = Some(buf[..n].to_vec());
                break;
            }
        }
        let resp = rillane_platform::network::dns_engine::decode_response(
            &raw.expect("should receive a response"),
        )
        .expect("response should decode");
        assert_eq!(resp.rcode, 0);
        let DnsAnswerData::A(ip) = resp.answers[0].data else {
            panic!("expected an A response");
        };
        let ctx = table
            .reverse_with_context(&ip)
            .expect("pool table should have a binding");
        assert_eq!(ctx.domain, "ctx.example");
        assert_eq!(
            ctx.generation_id, "gen-svc-7",
            "generation source should be written into the binding"
        );
        svc.stop().await.expect("final stop should succeed");
    }
    /// RIL-144: bootstrap group conversion — IP-literal upstreams (UDP and DoT
    /// forms) land in `ResolverConfig.bootstrap`; the conversion layer does not
    /// make shape decisions (the config layer already rejects domain/DoH
    /// bootstrap by name); this only pins mapping completeness.
    #[test]
    fn conversion_maps_bootstrap_group() {
        let cfg = block(
            "domestic: ['223.5.5.5:53']\n\
             default_group: domestic\n\
             bootstrap: ['223.5.5.5:53', 'tls://1.1.1.1:853']\n",
        );
        let out = dns_block_to_resolver_config(&cfg, &[]).expect("conversion should succeed");
        assert_eq!(out.bootstrap.len(), 2);
        assert!(
            matches!(
                out.bootstrap[0],
                rillane_platform::network::dns_engine::DnsUpstream::Udp(_)
            ),
            "UDP bootstrap should map to the Udp variant"
        );
        assert!(
            matches!(
                out.bootstrap[1],
                rillane_platform::network::dns_engine::DnsUpstream::Dot { ref host, .. }
                    if host == "1.1.1.1"
            ),
            "DoT bootstrap should map to the Dot variant (IP host)"
        );
        // Snapshot read surface: declared bootstrap = exclusive mode (presented by
        // the engine via resolver_snapshot; the conversion layer pins field mapping).
        let resolver =
            rillane_platform::network::dns_engine::DnsResolver::new(out).expect("should construct");
        let snap = resolver.resolver_snapshot();
        assert_eq!(snap.bootstrap_mode, "declared-exclusive");
        assert_eq!(snap.bootstrap.len(), 2);
        assert!(!snap.doh_egress_marked, "DoH gap is always named false");
        assert_eq!(snap.domestic.len(), 1);
        assert_eq!(snap.rules, 0);
    }
}
