// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use serde::{Deserialize, Serialize};

use rillane_core::udp::{TableSnapshot, UdpIngressSnapshot};
use rillane_mesh::NodeCapability;
use rillane_runtime::{ChainConstraints, FlowStatItem};
use rillane_subscription::{Subscription, SubscriptionType};

/// P0-5 §9-1 `/udp/stats` response body
#[derive(Debug, Clone, Serialize)]
pub(crate) struct UdpStatsDto {
    pub(crate) table: TableSnapshot,
    pub(crate) ingress: UdpIngressSnapshot,
    /// None serializes as null — surface-not-enabled and zero-traffic are distinguishable (§9-1)
    pub(crate) mesh: Option<rillane_runtime::UdpFaceSnapshot>,
    /// Only present when the chain+udp client bridge is assembled (§2.4 subsumption ruling:
    /// omit the key when not assembled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mesh_client: Option<UdpClientDroppedDto>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct UdpClientDroppedDto {
    pub(crate) dropped: u64,
    /// P2-7 M1 §3.6: frames rejected by the downlink anti-replay window (E4, separate from
    /// dropped)
    pub(crate) replay_dropped: u64,
}

/// P2-8 M1 dns-partition.md §6 `/dns/stats` response body (per-field mirror of the engine
/// `DnsStatsSnapshot` + assembly state; listen None serializes as null — disabled and enabled
/// are distinguishable)
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DnsStatsDto {
    pub(crate) enabled: bool,
    pub(crate) listen: Option<String>,
    pub(crate) total_queries: u64,
    pub(crate) cache_hits: u64,
    pub(crate) cache_misses: u64,
    pub(crate) cache_hit_rate: f64,
    pub(crate) upstream_failures: u64,
    pub(crate) pollution_suspected: u64,
    pub(crate) domestic_queries: u64,
    pub(crate) trusted_queries: u64,
}

/// RIL-144 `/dns/resolvers` response body (per-field mirror of the engine
/// `DnsResolverSnapshot` + assembly state; block absent = enabled:false empty shape, same as
/// /dns/stats).
/// `bootstrap_mode` has two states: `declared-exclusive` (exclusive bootstrap — a DoT hostname
/// resolution failure fails the query) | `system-fallback` (no bootstrap declared — the system
/// resolver is reached during connect, a named loopback/leak risk). `doh_egress_marked` is always
/// false: reqwest has no socket-level marking hook, so DoH is not bypassed when mark != 0 — a
/// named gap.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DnsResolversDto {
    pub(crate) enabled: bool,
    pub(crate) listen: Option<String>,
    pub(crate) domestic: Vec<String>,
    pub(crate) trusted: Vec<String>,
    pub(crate) bootstrap: Vec<String>,
    pub(crate) bootstrap_mode: String,
    pub(crate) rules: usize,
    pub(crate) default_group: String,
    pub(crate) anti_poison: String,
    pub(crate) timeout_ms: u64,
    pub(crate) retries: u32,
    pub(crate) cache_enabled: bool,
    pub(crate) tls_skip_verify: bool,
    pub(crate) egress_mark: u32,
    pub(crate) udp_egress_marked: bool,
    pub(crate) dot_egress_marked: bool,
    pub(crate) doh_egress_marked: bool,
}

/// Observability round (plugin-loader.md §0 counter surface) `/plugins/stats` response body.
/// Empty plugins = obfs not enabled/no plugins declared (clients judge the shape by an empty
/// array).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PluginsStatsDto {
    pub(crate) plugins: Vec<PluginStatsDto>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PluginStatsDto {
    pub(crate) name: String,
    pub(crate) calls: u64,
    pub(crate) denied: u64,
    pub(crate) traps: u64,
    pub(crate) fuel_exhausted: u64,
}

/// P1-5 §6.2 response body (keys = per-key idle snapshot; the leased global gauge is not
/// accounted per key)
#[derive(Debug, Clone, Serialize)]
pub(crate) struct EgressPoolStatsDto {
    pub(crate) enabled: bool,
    pub(crate) tls_resumption: bool,
    pub(crate) keys: Vec<EgressPoolKeyDto>,
    pub(crate) counters: EgressPoolCountersDto,
    pub(crate) reuse_ratio: f64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EgressPoolKeyDto {
    pub(crate) key: String,
    pub(crate) idle: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct EgressPoolCountersDto {
    pub(crate) hit: u64,
    pub(crate) miss: u64,
    pub(crate) stale_redial: u64,
    pub(crate) dials_ok: u64,
    pub(crate) dials_err: u64,
}

/// P0-5 §2.2 closed reason enum (same source as the `TableSnapshot` dropped/expired map keys;
/// statically enumerable for rendering, always rendered regardless of the runtime Map key set)
pub(crate) const UDP_DROP_REASONS: [&str; 6] = [
    "session_limit",
    "mapping_limit",
    "no_binding",
    "shutting_down",
    "send_failed",
    "downlink_full",
];
pub(crate) const UDP_EXPIRE_REASONS: [&str; 3] = ["idle", "lifetime", "revoked"];

/// P0-5 §6-2 always rendered: all-zero table snapshot when UDP is disabled (all reason keys
/// present)
pub(crate) fn udp_zero_table_snapshot() -> TableSnapshot {
    TableSnapshot {
        sessions_active: 0,
        sessions_total: 0,
        mappings_active: 0,
        reroutes: 0,
        bytes_up: 0,
        bytes_down: 0,
        dropped: UDP_DROP_REASONS
            .iter()
            .map(|r| (r.to_string(), 0))
            .collect(),
        expired: UDP_EXPIRE_REASONS
            .iter()
            .map(|r| (r.to_string(), 0))
            .collect(),
        sessions: Vec::new(),
    }
}

/// P2-1 §5: `GET /mesh/switches` response body (event shape = chain.rs SwitchEvent
/// serialization)
#[derive(Debug, Serialize)]
pub(crate) struct MeshSwitchesDto {
    pub(crate) events: Vec<rillane_runtime::SwitchEvent>,
}

/// P2-7 M0 §2.2: `GET /mtls/revoked` response body (RevokedSnapshot serialization shape)
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MtlsRevokedDto {
    pub(crate) static_count: usize,
    pub(crate) file: Option<MtlsRevokedFileDto>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MtlsRevokedFileDto {
    pub(crate) path: String,
    pub(crate) loaded: bool,
    pub(crate) error: Option<String>,
    pub(crate) mtime_secs: u64,
    pub(crate) count: usize,
    pub(crate) entries: Vec<String>,
}

impl From<rillane_runtime::mesh_transport::RevokedSnapshot> for MtlsRevokedDto {
    fn from(s: rillane_runtime::mesh_transport::RevokedSnapshot) -> Self {
        Self {
            static_count: s.static_entries.len(),
            file: s.file.map(|f| MtlsRevokedFileDto {
                path: f.path,
                loaded: f.loaded,
                error: f.error,
                mtime_secs: f.mtime_secs,
                count: f.entries.len(),
                entries: f.entries,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MeshNodeDto {
    pub(crate) id: String,
    pub(crate) role: String,
    pub(crate) addr: String,
    pub(crate) capability: NodeCapability,
    pub(crate) online: bool,
    pub(crate) last_seen_seconds: u64,
}

/// Clash-compatible `/proxies` single proxy object (read-only subset).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashProxyDto {
    pub(crate) r#type: String,
    pub(crate) now: String,
    pub(crate) udp: bool,
    pub(crate) history: Vec<ClashProxyHistory>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashProxyHistory {
    pub(crate) time: u64,
    pub(crate) delay_ms: u32,
}

/// Clash-compatible `/connections` single connection (read-only subset).
/// Clash-compatible `/connections` view mapping (RIL-056, pure function for contract tests):
/// each item is an (ingress, egress) traffic stat pair, **not a per-connection record**. The only
/// real fields are byte counts and the aggregate key; missing facts (start time/domain/rule/chains)
/// are always null/empty, never fabricated; the top-level `rillane` block explicitly declares
/// aggregation semantics and availability boundaries; totals are the sum of items visible in the
/// table (no inflated global numbers). Real per-connection traces live in the kernel query service
/// (RIL-055), semantically separate from this aggregate view (`/flows` is also an aggregate
/// surface).
/// Clash-compatible `/connections` body. `total` keys are camelCase to match
/// the Clash API the dashboard expects; `rillane` declares the aggregation
/// semantics so a reader cannot mistake this for per-flow data.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashConnectionsDto {
    #[serde(rename = "downloadTotal")]
    pub(crate) download_total: u64,
    #[serde(rename = "uploadTotal")]
    pub(crate) upload_total: u64,
    pub(crate) connections: Vec<ClashConnectionDto>,
    pub(crate) rillane: ClashAggregateNotice,
}

/// The explicit "this is an aggregate, not a per-flow view" declaration.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashAggregateNotice {
    pub(crate) view: &'static str,
    pub(crate) id_semantics: &'static str,
    pub(crate) note: &'static str,
}

pub(crate) fn clash_connections_view(flows: Vec<FlowStatItem>) -> ClashConnectionsDto {
    let upload_total: u64 = flows.iter().map(|f| f.upstream).sum();
    let download_total: u64 = flows.iter().map(|f| f.downstream).sum();
    let items: Vec<ClashConnectionDto> = flows
        .into_iter()
        .map(|f| ClashConnectionDto {
            id: format!("{}-{}", f.ingress, f.egress),
            metadata: ClashConnMeta { host: None },
            rule: None,
            rule_payload: None,
            chains: Vec::new(),
            start: None,
            upload: f.upstream,
            download: f.downstream,
            upload_total: f.upstream,
            download_total: f.downstream,
        })
        .collect();
    ClashConnectionsDto {
        download_total,
        upload_total,
        connections: items,
        rillane: ClashAggregateNotice {
            view: "aggregate",
            id_semantics: "ingress-egress pair key, not a per-flow id",
            note: "missing time/domain/rule/chains are null, not fabricated; per-flow traces live in the kernel query service",
        },
    }
}

/// Clash-compatible `/connections` entry (RIL-056): aggregation semantics are explicit — missing facts
/// serialize as null/empty (the dashboard can distinguish "no record" from "zero value").
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashConnectionDto {
    /// Aggregate key (`<ingress>-<egress>`) — not a per-connection flow ID
    pub(crate) id: String,
    pub(crate) metadata: ClashConnMeta,
    /// Aggregate stats carry no rule fact — null = no record, not fabricated
    pub(crate) rule: Option<String>,
    /// Aggregate stats carry no rule payload — null = no record, not fabricated
    pub(crate) rule_payload: Option<String>,
    /// Aggregate stats carry no chains fact — empty = no record, not fabricated
    pub(crate) chains: Vec<String>,
    /// Aggregate stats carry no start time — null = no record, not fabricated
    pub(crate) start: Option<u64>,
    /// Up/down bytes within the observation window (real counts)
    pub(crate) upload: u64,
    pub(crate) download: u64,
    pub(crate) upload_total: u64,
    pub(crate) download_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashConnMeta {
    /// Aggregate stats carry no domain fact — null = no record, not fabricated
    pub(crate) host: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RuntimeStatsDto {
    pub(crate) uptime_seconds: u64,
    pub(crate) total_connections: u64,
    pub(crate) active_connections: u64,
    pub(crate) total_bytes_transferred: u64,
    pub(crate) bytes_uploaded: u64,
    pub(crate) bytes_downloaded: u64,
    pub(crate) mesh_nodes: usize,
    pub(crate) mesh_sessions: usize,
    pub(crate) network_interfaces: usize,
    pub(crate) subscription_nodes: usize,
    pub(crate) error_count: u64,
    pub(crate) last_updated_ago_seconds: f64,
}

/// O-slo1 observability surface `/routing/stats` response body (per-field mirror of
/// rillane-routing `GroupQuality`/`MemberQuality`)
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RoutingStatsDto {
    pub(crate) groups: Vec<RoutingGroupQualityDto>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RoutingGroupQualityDto {
    pub(crate) name: String,
    pub(crate) strategy: String,
    pub(crate) selected: Option<String>,
    pub(crate) members: Vec<RoutingMemberQualityDto>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RoutingMemberQualityDto {
    pub(crate) name: String,
    pub(crate) healthy: bool,
    pub(crate) source: String,
    pub(crate) p95_ms: Option<u64>,
    pub(crate) loss_ratio: Option<f64>,
    pub(crate) score: Option<f64>,
    pub(crate) gate_pass: Option<bool>,
}

impl From<rillane_runtime::GroupQuality> for RoutingGroupQualityDto {
    fn from(g: rillane_runtime::GroupQuality) -> Self {
        Self {
            name: g.name,
            strategy: g.strategy,
            selected: g.selected,
            members: g.members.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<rillane_runtime::MemberQuality> for RoutingMemberQualityDto {
    fn from(m: rillane_runtime::MemberQuality) -> Self {
        Self {
            name: m.name,
            healthy: m.healthy,
            source: m.source.to_string(),
            p95_ms: m.p95_ms,
            loss_ratio: m.loss_ratio,
            score: m.score,
            gate_pass: m.gate_pass,
        }
    }
}

impl From<rillane_runtime::RuntimeStats> for RuntimeStatsDto {
    fn from(s: rillane_runtime::RuntimeStats) -> Self {
        Self {
            uptime_seconds: s.uptime_seconds,
            total_connections: s.total_connections,
            active_connections: s.active_connections,
            total_bytes_transferred: s.total_bytes_transferred,
            bytes_uploaded: s.bytes_uploaded,
            bytes_downloaded: s.bytes_downloaded,
            mesh_nodes: s.mesh_nodes,
            mesh_sessions: s.mesh_sessions,
            network_interfaces: s.network_interfaces,
            subscription_nodes: s.subscription_nodes,
            error_count: s.error_count,
            last_updated_ago_seconds: s.last_updated.elapsed().as_secs_f64(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionDto {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) r#type: Option<SubscriptionType>,
    pub(crate) enabled: bool,
    pub(crate) refresh_interval: u64,
    pub(crate) timeout: u64,
    pub(crate) last_error: Option<String>,
    pub(crate) last_updated: Option<String>,
}

impl From<Subscription> for SubscriptionDto {
    fn from(s: Subscription) -> Self {
        Self {
            name: s.name,
            url: s.url,
            r#type: s.r#type,
            enabled: s.enabled,
            refresh_interval: s.refresh_interval,
            timeout: s.timeout,
            last_error: s.last_error,
            last_updated: s.last_updated.map(|t| t.to_rfc3339()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct AddSubscriptionRequest {
    pub(crate) name: String,
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) r#type: Option<SubscriptionType>,
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    #[serde(default)]
    pub(crate) refresh_interval: Option<u64>,
    #[serde(default)]
    pub(crate) timeout: Option<u64>,
    #[serde(default)]
    pub(crate) headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    pub(crate) user_agent: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterNodeRequest {
    pub(crate) id: String,
    pub(crate) role: String,
    pub(crate) addr: String,
    #[serde(default)]
    pub(crate) capability: Option<NodeCapability>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct LinkStateUpdateRequest {
    pub(crate) source: String,
    pub(crate) target: String,
    pub(crate) latency_ms: u32,
    pub(crate) bandwidth_mbps: u32,
    #[serde(default)]
    pub(crate) packet_loss_rate: f32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChainDryRunRequest {
    pub(crate) source: String,
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) constraints: Option<ChainConstraintsDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChainCreateRequest {
    #[serde(default)]
    pub(crate) session_id: Option<String>,
    pub(crate) source: String,
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) constraints: Option<ChainConstraintsDto>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub(crate) struct ChainConstraintsDto {
    #[serde(default)]
    pub(crate) max_hops: Option<usize>,
    #[serde(default)]
    pub(crate) max_latency_ms: Option<u32>,
    #[serde(default)]
    pub(crate) min_bandwidth_mbps: Option<u32>,
    #[serde(default)]
    pub(crate) required_nodes: Vec<String>,
    #[serde(default)]
    pub(crate) forbidden_nodes: Vec<String>,
    #[serde(default)]
    pub(crate) required_countries: Vec<String>,
    #[serde(default)]
    pub(crate) forbidden_countries: Vec<String>,
}

impl From<ChainConstraintsDto> for ChainConstraints {
    fn from(v: ChainConstraintsDto) -> Self {
        Self {
            max_hops: v.max_hops,
            max_latency_ms: v.max_latency_ms,
            min_bandwidth_mbps: v.min_bandwidth_mbps,
            required_nodes: v.required_nodes,
            forbidden_nodes: v.forbidden_nodes,
            required_countries: v.required_countries,
            forbidden_countries: v.forbidden_countries,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChainContextDto {
    pub(crate) chain_id: String,
    pub(crate) source_node: String,
    pub(crate) target_node: String,
    pub(crate) current_path: Vec<String>,
    pub(crate) hop_count: usize,
    pub(crate) hop_latencies: Vec<u32>,
    pub(crate) hop_bandwidths: Vec<u32>,
    pub(crate) reliability_score: f32,
    pub(crate) status: String,
    pub(crate) fallback_paths: Vec<Vec<String>>,
    pub(crate) current_fallback_index: usize,
    pub(crate) created_at_seconds: u64,
    pub(crate) last_updated_seconds: u64,
}

impl From<rillane_core::ChainContext> for ChainContextDto {
    fn from(v: rillane_core::ChainContext) -> Self {
        Self {
            chain_id: v.chain_id,
            source_node: v.source_node,
            target_node: v.target_node,
            current_path: v.current_path,
            hop_count: v.hop_count,
            hop_latencies: v.hop_latencies,
            hop_bandwidths: v.hop_bandwidths,
            reliability_score: v.reliability_score,
            status: format!("{:?}", v.status),
            fallback_paths: v.fallback_paths,
            current_fallback_index: v.current_fallback_index,
            created_at_seconds: v.created_at.elapsed().as_secs(),
            last_updated_seconds: v.last_updated.elapsed().as_secs(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared response envelopes.
//
// These were previously built inline with `serde_json::json!` at each call site
// (the `{"ok": true}` ack appeared five times, the `{schema_version, error:
// {code, context}}` envelope twice with byte-identical bodies). Naming them
// makes the wire shape reviewable in one place and lets the compiler catch a
// renamed or retyped field. Field order is irrelevant on the wire; the field
// *sets* below are exactly what the inline literals produced.
// ---------------------------------------------------------------------------

/// `{"ok": true}` ack for mutating endpoints that have no payload to return.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct OkAck {
    pub(crate) ok: bool,
}

impl OkAck {
    pub(crate) fn new() -> Self {
        Self { ok: true }
    }
}

/// Stable-code error envelope shared by the trace and probe surfaces:
/// `{"schema_version": 1, "error": {"code": ..., "context": ...}}`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct StableErrorEnvelope<'a> {
    pub(crate) schema_version: u32,
    pub(crate) error: StableErrorBody<'a>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StableErrorBody<'a> {
    pub(crate) code: &'a str,
    pub(crate) context: &'a str,
}

impl<'a> StableErrorEnvelope<'a> {
    pub(crate) fn new(code: &'a str, context: &'a str) -> Self {
        Self {
            schema_version: 1,
            error: StableErrorBody { code, context },
        }
    }
}

/// A single applied/planned/rolled-back route step: `{"argv": [...], "at": <unix secs>}`.
/// The route handlers built this literal four times.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RouteStepDto {
    pub(crate) argv: Vec<String>,
    /// Unix seconds when the step was recorded
    pub(crate) at: u64,
}

/// `POST /network/route/apply` success body.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RouteApplyDto {
    pub(crate) planned: Vec<RouteStepDto>,
    pub(crate) executed: Vec<RouteStepDto>,
    pub(crate) rolled_back: Vec<RouteStepDto>,
}

/// `POST /network/route/apply` failure body (500): the error text plus whatever
/// was rolled back before the failure.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RouteApplyFailureDto {
    pub(crate) error: String,
    pub(crate) rolled_back: Vec<RouteStepDto>,
}

/// `POST /network/route/clear` success body.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RouteClearDto {
    pub(crate) undone: Vec<RouteStepDto>,
}

/// `GET /network/route/status` body.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RouteStatusDto {
    pub(crate) mode: &'static str,
    /// None when the device is not up yet — serializes as null, same as before
    pub(crate) device: Option<String>,
    pub(crate) mtu: Option<u16>,
    pub(crate) up: bool,
    pub(crate) applied: Vec<RouteStepDto>,
}

/// `DELETE /trace/history` body: how many closed traces the purge removed.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TracePurgeDto {
    pub(crate) schema_version: u32,
    pub(crate) purged: usize,
}

/// `POST /probe` accepted body: the id of the job just created.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeSubmitDto {
    pub(crate) schema_version: u32,
    pub(crate) job_id: u64,
}

/// `POST /probe/cancel` body: the job id plus the verdict the service returned
/// (cancelled / probe.cancel.requested / the already-terminal state).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeCancelDto<'a> {
    pub(crate) schema_version: u32,
    pub(crate) id: u64,
    pub(crate) verdict: &'a str,
}

// ---------------------------------------------------------------------------
// Subscription refresh surface.
//
// The single-subscription and refresh-all handlers share one result shape:
// `{name?, ok, changed?, error?}` + the conversion/merge detail when the
// refresh actually applied something. Encoding the shape as one struct with
// `Option` fields avoids the `json!` literal drifting per branch.
// ---------------------------------------------------------------------------

/// `POST /subscriptions/{name}/refresh` body when the content hash is unchanged
/// (nothing to apply).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionUnchangedDto<'a> {
    pub(crate) ok: bool,
    pub(crate) subscription: &'a str,
    pub(crate) changed: bool,
}

/// What a subscription payload converted into — counts only, no payload echo.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionConvertedDto {
    pub(crate) nodes: usize,
    pub(crate) groups: usize,
    pub(crate) rules: usize,
    pub(crate) warnings: Vec<String>,
}

/// `POST /subscriptions/{name}/refresh` body when the refresh applied changes.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionRefreshedDto<'a> {
    pub(crate) ok: bool,
    pub(crate) subscription: &'a str,
    pub(crate) changed: bool,
    pub(crate) converted: SubscriptionConvertedDto,
    pub(crate) merged: rillane_runtime::SourceMergeStats,
}

/// One entry of `POST /subscriptions/refresh` (refresh-all). `ok:false` carries
/// the failure text; the success arms fill in `changed` and the merge counts.
/// `skip_serializing_if` keeps the success body free of an `error: null` and the
/// failure body free of zeroed counters — the same field set the inline
/// literals produced per branch.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionRefreshItemDto {
    pub(crate) name: String,
    pub(crate) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) converted_nodes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) merged: Option<rillane_runtime::SourceMergeStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) warnings: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

// `POST /subscriptions/refresh` answers a bare JSON array of
// `SubscriptionRefreshItemDto` (no wrapper object) — the handler serializes
// the Vec directly.

// ---------------------------------------------------------------------------
// Active-probe surface (RIL-061).
//
// `probe_outcome_json` was a `match` over `ProbeOutcome` returning `json!`
// literals; the `measurement` tag is a real discriminator, so the wire shape is
// an internally-tagged enum rather than a bag of optional fields. The loss
// ratio is computed here (sent=0 → null) exactly as before — it is a derived
// field, not a measurement the executor reported.
// ---------------------------------------------------------------------------

/// One measurement, tagged by `measurement`. Field presence differs per
/// variant, which is the point: a `dns` reply has no `sent`/`replies`, and the
/// type says so.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "measurement", rename_all = "snake_case")]
pub(crate) enum ProbeOutcomeDto {
    Dns {
        resolved: Vec<std::net::IpAddr>,
        rtt_ms: Option<u64>,
    },
    Connect {
        rtt_ms: u64,
    },
    ProxyHandshake {
        rtt_ms: u64,
    },
    UdpEcho {
        sent: u32,
        replies: u32,
        payload_len: usize,
        /// Derived from sent/replies, rounded to 4 decimals; null when nothing
        /// was sent (no fabricated number).
        loss_ratio: Option<f64>,
        rtt_ms: Option<u64>,
    },
}

impl ProbeOutcomeDto {
    pub(crate) fn from_outcome(o: &rillane_core::probe::ProbeOutcome) -> Self {
        use rillane_core::probe::ProbeOutcome as O;
        match o {
            O::Dns { resolved, rtt_ms } => Self::Dns {
                resolved: resolved.clone(),
                rtt_ms: *rtt_ms,
            },
            O::Connect { rtt_ms } => Self::Connect { rtt_ms: *rtt_ms },
            O::ProxyHandshake { rtt_ms } => Self::ProxyHandshake { rtt_ms: *rtt_ms },
            O::UdpEcho {
                sent,
                replies,
                payload_len,
                rtt_ms,
            } => Self::UdpEcho {
                sent: *sent,
                replies: *replies,
                payload_len: *payload_len,
                loss_ratio: if *sent > 0 {
                    let raw = (*sent - *replies) as f64 / *sent as f64;
                    Some((raw * 10_000.0).round() / 10_000.0)
                } else {
                    None
                },
                rtt_ms: *rtt_ms,
            },
        }
    }
}

/// Why a probe job failed (stable code + human detail).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeFailureDto {
    pub(crate) code: &'static str,
    pub(crate) detail: Option<String>,
}

/// A probe job snapshot. `outcome` and `failure` are mutually exclusive in
/// practice but both are `Option` on the wire (a running job has neither).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeJobDto {
    pub(crate) id: u64,
    pub(crate) target: String,
    pub(crate) state: String,
    pub(crate) submitted_unix_ms: u64,
    pub(crate) finished_unix_ms: Option<u64>,
    pub(crate) outcome: Option<ProbeOutcomeDto>,
    pub(crate) failure: Option<ProbeFailureDto>,
}

/// Probe quotas as reported by the service (mirrored verbatim).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeLimitsDto {
    pub(crate) max_active: usize,
    pub(crate) job_timeout_ms: u64,
    pub(crate) udp_payload_max_bytes: usize,
    pub(crate) byte_budget: u64,
}

/// `GET /probe` body: quotas plus the visible job snapshots.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeListDto {
    pub(crate) schema_version: u32,
    pub(crate) limits: ProbeLimitsDto,
    pub(crate) jobs: Vec<ProbeJobDto>,
}

/// Why a probe job is absent (stable code + note).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeAbsenceDto<'a> {
    pub(crate) code: &'a str,
    pub(crate) note: &'a str,
}

/// `GET /probe/result` body. `found` discriminates: a hit carries `job` and a
/// null `absence`, a miss the reverse. Both fields stay present (null on the
/// unused side) — that is the frozen shape, so this is a struct rather than an
/// untagged enum.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProbeResultDto<'a> {
    pub(crate) schema_version: u32,
    pub(crate) found: bool,
    pub(crate) job: Option<ProbeJobDto>,
    pub(crate) absence: Option<ProbeAbsenceDto<'a>>,
}

// ---------------------------------------------------------------------------
// Trace surface (RIL-055/060).
//
// The trace payload itself is already a typed struct in `rillane-traffic`
// (`TracePayload` / `TraceEventJson` / `CollectorStatsJson`); these are the
// envelopes the control plane wraps them in.
// ---------------------------------------------------------------------------

/// One row of `GET /trace/flows` (a summary, not a full trace).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct FlowSummaryDto {
    pub(crate) flow: String,
    pub(crate) origin: String,
    pub(crate) generation: String,
    /// `active` | `closed`
    pub(crate) state: &'static str,
    pub(crate) events: usize,
    pub(crate) first_wall_ms: u64,
    pub(crate) last_code: Option<&'static str>,
}

/// `GET /trace/flows` body.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct FlowListDto {
    pub(crate) schema_version: u32,
    pub(crate) total_matching: usize,
    pub(crate) offset: usize,
    pub(crate) limit: usize,
    pub(crate) items: Vec<FlowSummaryDto>,
}

/// `GET /trace/flow` body: a hit carries the full trace, a miss an explicit
/// absence. Both keys are always present (null on the unused side).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TraceFlowDto {
    pub(crate) schema_version: u32,
    pub(crate) found: bool,
    pub(crate) trace: Option<rillane_core::trace_json::TracePayload>,
    pub(crate) absence: Option<rillane_core::trace_json::TraceAbsence>,
}

/// `GET /trace/events` body: the flow id, the cursor the page started from,
/// and the events themselves.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TraceEventsDto {
    pub(crate) schema_version: u32,
    pub(crate) flow: String,
    pub(crate) from_seq: u64,
    pub(crate) events: Vec<rillane_core::trace_json::TraceEventJson>,
}

/// Clash-compatible `/traffic` body: cumulative up/down byte counters.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClashTrafficDto {
    pub(crate) up: u64,
    pub(crate) down: u64,
}

/// Config-transaction failure body (`{error: {code, message}}`). Same envelope
/// family as `StableErrorEnvelope` but without `schema_version` — the config
/// surface predates that field and its shape is frozen, so it gets its own
/// type rather than being forced into the other one.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TxErrorDto<'a> {
    pub(crate) error: TxErrorBody<'a>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TxErrorBody<'a> {
    pub(crate) code: &'a str,
    pub(crate) message: &'a str,
}

impl<'a> TxErrorDto<'a> {
    pub(crate) fn new(code: &'a str, message: &'a str) -> Self {
        Self {
            error: TxErrorBody { code, message },
        }
    }
}

/// `POST /explain` success body: the evaluation result, verbatim.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ExplainResponseDto {
    pub(crate) schema_version: u32,
    pub(crate) explanation: rillane_routing::RouteExplanation,
}

// Err = error response body (early-return convention via handler ?), not boxed
