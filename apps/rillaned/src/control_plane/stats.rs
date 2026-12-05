// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use hyper::{Response, StatusCode};

use rillane_core::udp::UdpIngressMetrics;

use super::*;

impl ControlPlane {
    /// P0-5 §3.1/§9-1: UDP observability JSON. `table`/`ingress` are always present (all-zero
    /// when UDP is disabled, §6-2); `mesh` is an object only when that surface is enabled,
    /// otherwise null (two distinguishable states);
    /// `mesh_client` only appears when the chain+udp client bridge is assembled (§2.4
    /// subsumption ruling: omit the key).
    pub(crate) async fn handle_udp_stats(&self) -> Response<RespBody> {
        let (table, ingress) = match self.runtime.get_udp_service() {
            Some(svc) => (svc.table().snapshot(), svc.ingress_snapshot()),
            None => (
                udp_zero_table_snapshot(),
                UdpIngressMetrics::default().snapshot(),
            ),
        };
        let dto = UdpStatsDto {
            table,
            ingress,
            mesh: self.runtime.get_mesh_udp_snapshot(),
            mesh_client: self
                .runtime
                .get_udp_client_metrics()
                .map(|m| UdpClientDroppedDto {
                    dropped: m.dropped(),
                    replay_dropped: m.replay_dropped(),
                }),
        };
        json(StatusCode::OK, &dto)
    }

    /// P1-5 §6.2 `GET /egress/pool/stats`: pool snapshot + per-key idle + counter family.
    /// Block absent/disabled = enabled:false zero-valued response (stable shape, script-friendly).
    pub(crate) async fn handle_egress_pool_stats(&self) -> Response<RespBody> {
        let block = self.runtime.get_config().egress_pool;
        let (enabled, tls_resumption) = match &block {
            Some(b) => (b.enabled, b.tls_resumption()),
            None => (false, false),
        };
        let pool = self.runtime.get_transport_pool();
        let snap = pool.as_ref().map(|p| p.snapshot());
        let keys: Option<Vec<EgressPoolKeyDto>> = pool.as_ref().map(|p| {
            p.key_snapshots()
                .into_iter()
                .map(|k| EgressPoolKeyDto {
                    key: k.key,
                    idle: k.idle,
                })
                .collect()
        });
        let counters = match &snap {
            Some(s) => EgressPoolCountersDto {
                hit: s.acquires_hit,
                miss: s.acquires_miss,
                stale_redial: s.acquires_stale_redial,
                dials_ok: s.dials_foreground_ok + s.dials_warm_ok + s.dials_refill_ok,
                dials_err: s.dials_foreground_err + s.dials_warm_err + s.dials_refill_err,
            },
            None => EgressPoolCountersDto::default(),
        };
        let dto = EgressPoolStatsDto {
            enabled,
            tls_resumption,
            keys: keys.unwrap_or_default(),
            counters,
            reuse_ratio: snap.as_ref().map(|s| s.reuse_ratio()).unwrap_or(0.0),
        };
        json(StatusCode::OK, &dto)
    }

    /// P2-8 M1 dns-partition.md §6 `GET /dns/stats`: engine stats snapshot (acceptance:
    /// "cache hit rate has a metric"). Block absent/disabled = enabled:false zero-valued response
    /// (stable shape, script-friendly — same as the §4 observability precedent).
    pub(crate) async fn handle_dns_stats(&self) -> Response<RespBody> {
        let dto = match self.runtime.get_dns_service() {
            Some(svc) => {
                let s = svc.stats_snapshot();
                DnsStatsDto {
                    enabled: true,
                    listen: Some(svc.listen().to_string()),
                    total_queries: s.total_queries,
                    cache_hits: s.cache_hits,
                    cache_misses: s.cache_misses,
                    cache_hit_rate: s.cache_hit_rate,
                    upstream_failures: s.upstream_failures,
                    pollution_suspected: s.pollution_suspected,
                    domestic_queries: s.domestic_queries,
                    trusted_queries: s.trusted_queries,
                }
            }
            None => DnsStatsDto {
                enabled: false,
                listen: None,
                total_queries: 0,
                cache_hits: 0,
                cache_misses: 0,
                cache_hit_rate: 0.0,
                upstream_failures: 0,
                pollution_suspected: 0,
                domestic_queries: 0,
                trusted_queries: 0,
            },
        };
        json(StatusCode::OK, &dto)
    }

    /// RIL-144 `GET /dns/resolvers`: resolver shape snapshot (acceptance: "diagnostics show the
    /// actual resolver/query egress") — upstream group/bootstrap group/bootstrap mode (named
    /// distinction between exclusive and system fallback)/bypass status (DoH gap is named, not
    /// passed off as zero leakage). Block absent = stable empty-shape response (same as the
    /// /dns/stats precedent).
    pub(crate) async fn handle_dns_resolvers(&self) -> Response<RespBody> {
        let dto = match self.runtime.get_dns_service() {
            Some(svc) => {
                let snap = svc.resolver_snapshot();
                DnsResolversDto {
                    enabled: true,
                    listen: Some(svc.listen().to_string()),
                    domestic: snap.domestic,
                    trusted: snap.trusted,
                    bootstrap: snap.bootstrap,
                    bootstrap_mode: snap.bootstrap_mode.to_string(),
                    rules: snap.rules,
                    default_group: snap.default_group.to_string(),
                    anti_poison: snap.anti_poison.to_string(),
                    timeout_ms: snap.timeout_ms,
                    retries: snap.retries,
                    cache_enabled: snap.cache_enabled,
                    tls_skip_verify: snap.tls_skip_verify,
                    egress_mark: snap.egress_mark,
                    udp_egress_marked: snap.udp_egress_marked,
                    dot_egress_marked: snap.dot_egress_marked,
                    doh_egress_marked: snap.doh_egress_marked,
                }
            }
            None => DnsResolversDto {
                enabled: false,
                listen: None,
                domestic: Vec::new(),
                trusted: Vec::new(),
                bootstrap: Vec::new(),
                bootstrap_mode: String::new(),
                rules: 0,
                default_group: String::new(),
                anti_poison: String::new(),
                timeout_ms: 0,
                retries: 0,
                cache_enabled: false,
                tls_skip_verify: false,
                egress_mark: 0,
                udp_egress_marked: false,
                dot_egress_marked: false,
                doh_egress_marked: false,
            },
        };
        json(StatusCode::OK, &dto)
    }

    /// Observability round (plugin-loader.md §0 counter surface) `GET /plugins/stats`: per-plugin
    /// counter snapshot (calls/denied/traps/fuel_exhausted). Empty table = obfs not enabled or
    /// no plugins declared (stable shape, always 200 — same as the /dns/stats precedent; an
    /// absent plugin surface is not an error state). RIL-040: the small profile is always an
    /// empty table (no WASM plugin surface, route shape unchanged — same policy as TUN
    /// "always rendered, data-source gated").
    #[cfg(feature = "full")]
    pub(crate) async fn handle_plugins_stats(&self) -> Response<RespBody> {
        let plugins: Vec<PluginStatsDto> = self
            .runtime
            .get_plugin_stats()
            .into_iter()
            .map(|(name, s)| PluginStatsDto {
                name,
                calls: s.calls,
                denied: s.denied,
                traps: s.traps,
                fuel_exhausted: s.fuel_exhausted,
            })
            .collect();
        json(StatusCode::OK, &PluginsStatsDto { plugins })
    }

    /// RIL-040: small/mobile profiles (no plugin surface) — stable route shape, always 200
    /// with an empty table.
    #[cfg(not(feature = "full"))]
    pub(crate) async fn handle_plugins_stats(&self) -> Response<RespBody> {
        json(
            StatusCode::OK,
            &PluginsStatsDto {
                plugins: Vec::new(),
            },
        )
    }
}
