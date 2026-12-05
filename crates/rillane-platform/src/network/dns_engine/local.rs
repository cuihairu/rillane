//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): local UDP listener (D-7) + DnsHandler bridge. Contents moved verbatim; no behavior or API change.

use super::resolver::*;
use super::upstream::*;
use super::wire::*;

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use anyhow::{anyhow, ensure, Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{debug, error, warn};

use crate::network::dns::{
    DnsConfig, DnsFilterRule, DnsHandler, DnsMonitor, DnsQuery, DnsRecord, DnsRecordData,
    DnsRecordType, DnsResponse, DnsResponseCode, DnsServer, DnsServerType, DnsStats,
};

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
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
