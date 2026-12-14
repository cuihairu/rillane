use std::collections::HashMap;
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use hyper::{Request, Response, StatusCode};

use super::*;

impl ControlPlane {
    /// Clash-compatible `/proxies`: read-only subset — each egress name maps to a Clash proxy
    /// object. `type` is direct/reject/otherwise from egress_kind; `now`/`udp`/`history` provide
    /// the minimal fields a dashboard needs. metacubexd/yacd can read it directly.
    pub(crate) async fn handle_clash_proxies(&self) -> Response<RespBody> {
        let connectors = self.runtime.get_egress_connectors();
        let mut map: HashMap<String, ClashProxyDto> = HashMap::new();
        for (name, connector) in connectors {
            map.insert(
                name,
                ClashProxyDto {
                    r#type: connector.name().to_string(),
                    now: String::new(),
                    udp: false,
                    history: Vec::new(),
                },
            );
        }
        json(StatusCode::OK, &map)
    }

    /// Clash-compatible `/connections`: read-only subset — derived from flow stats.
    /// Aggregation semantics are explicit (RIL-056): see [`clash_connections_view`] for mapping
    /// details.
    pub(crate) async fn handle_clash_connections(&self) -> Response<RespBody> {
        let flows = self.runtime.get_flow_stats();
        json(StatusCode::OK, &clash_connections_view(flows))
    }

    /// Clash-compatible `/traffic`: read-only subset — runtime global traffic (up/down).
    pub(crate) async fn handle_clash_traffic(&self) -> Response<RespBody> {
        let s = self.runtime.get_stats();
        json(
            StatusCode::OK,
            &ClashTrafficDto {
                up: s.bytes_uploaded,
                down: s.bytes_downloaded,
            },
        )
    }

    pub(crate) async fn handle_runtime_stats(&self) -> Response<RespBody> {
        let stats = self.runtime.get_stats();
        let dto = RuntimeStatsDto::from(stats);
        json(StatusCode::OK, &dto)
    }

    /// O-slo1 observability surface (slo-scoring.md §10): live group quality snapshot — member
    /// data sources (real/legacy/unknown), p95/packet loss, gate decisions and the latency group's
    /// current deterministic pick.
    pub(crate) async fn handle_routing_stats(&self) -> Response<RespBody> {
        let groups: Vec<RoutingGroupQualityDto> = self
            .runtime
            .get_routing_quality()
            .into_iter()
            .map(RoutingGroupQualityDto::from)
            .collect();
        json(StatusCode::OK, &RoutingStatsDto { groups })
    }

    pub(crate) async fn handle_runtime_config(&self) -> Response<RespBody> {
        let cfg = self.runtime.get_config();
        json(StatusCode::OK, &cfg)
    }

    pub(crate) async fn handle_events(&self) -> Response<RespBody> {
        let guard = self.event_log.lock().await;
        let mut out = String::new();
        for line in guard.iter() {
            out.push_str(line);
        }
        text(StatusCode::OK, &out)
    }

    pub(crate) async fn handle_logs(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let lines = req
            .uri()
            .query()
            .and_then(|q| {
                q.split('&').find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    if k == "lines" {
                        v.parse::<usize>().ok()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(500);
        let lines = lines.clamp(1, 5000);

        match rillane_telemetry::logs_text(lines) {
            Some(t) if !t.is_empty() => text(StatusCode::OK, &t),
            Some(_) => text(StatusCode::OK, ""),
            None => text(StatusCode::NOT_FOUND, "log capture disabled"),
        }
    }
}
