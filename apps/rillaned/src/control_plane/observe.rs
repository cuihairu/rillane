// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps
use std::time::SystemTime;

use hyper::{Request, Response, StatusCode};

use rillane_core::trace_json::{collector_stats_json, trace_event_json, trace_json};

use super::*;

impl ControlPlane {
    /// P2-7 M0 §2.2: revocation effective-surface snapshot (static env entries + file carrier
    /// state). 503 means mesh not assembled / plaintext-only TCP surface (same layered policy
    /// as the /nodes precedent).
    pub(crate) async fn handle_mtls_revoked(&self) -> Response<RespBody> {
        let snap = match self.runtime.get_mesh_revoked_snapshot().await {
            Some(s) => s,
            None => return text(StatusCode::SERVICE_UNAVAILABLE, "mesh mTLS not enabled"),
        };
        json(StatusCode::OK, &MtlsRevokedDto::from(snap))
    }

    pub(crate) async fn handle_nodes(&self) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let snapshots = registry.get_all_node_snapshots();
        let nodes: Vec<MeshNodeDto> = snapshots
            .into_iter()
            .map(|s| MeshNodeDto {
                id: s.id,
                role: s.role.to_string(),
                addr: s.addr,
                capability: s.capability,
                online: s.online,
                last_seen_seconds: s.last_seen_seconds,
            })
            .collect();

        json(StatusCode::OK, &nodes)
    }

    pub(crate) async fn handle_flows(&self) -> Response<RespBody> {
        let stats = self.runtime.get_flow_stats();
        json(StatusCode::OK, &stats)
    }

    /// Trace query surface (RIL-060, schema_version=1 frozen): paginated list of active/recent
    /// connections (RIL-055 query service). Parameters offset/limit/origin (stream|association)/
    /// state (active|closed)/generation; limit=0 and invalid values return 400 + a stable code.
    pub(crate) async fn handle_trace_flows(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let mut offset = 0usize;
        let mut limit = 20usize;
        let mut filter = rillane_core::query::FlowQueryFilter::default();
        for kv in query.split('&') {
            let mut parts = kv.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            match key {
                "offset" => match value.parse::<usize>() {
                    Ok(v) => offset = v,
                    Err(_) => return trace_bad_param("offset must be a number"),
                },
                "limit" => match value.parse::<usize>() {
                    Ok(v) => limit = v,
                    Err(_) => return trace_bad_param("limit must be a number"),
                },
                "origin" => match value {
                    "stream" => filter.origin = Some(rillane_core::trace::FlowOrigin::Stream),
                    "association" => {
                        filter.origin = Some(rillane_core::trace::FlowOrigin::Association)
                    }
                    _ => return trace_bad_param("origin must be stream or association"),
                },
                "state" => match value {
                    "active" => filter.state = Some(rillane_core::query::FlowState::Active),
                    "closed" => filter.state = Some(rillane_core::query::FlowState::Closed),
                    _ => return trace_bad_param("state must be active or closed"),
                },
                "generation" if !value.is_empty() => {
                    filter.generation = Some(rillane_core::redact::sanitize_untrusted(value, 128));
                }
                _ => {}
            }
        }
        let page = match self.runtime.flow_query().list(&filter, offset, limit) {
            Ok(page) => page,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        let items: Vec<serde_json::Value> = page
            .items
            .iter()
            .map(|summary| {
                serde_json::json!({
                    "flow": summary.flow.as_str(),
                    "origin": summary.origin.as_str(),
                    "generation": summary.generation,
                    "state": match summary.state {
                        rillane_core::query::FlowState::Active => "active",
                        rillane_core::query::FlowState::Closed => "closed",
                    },
                    "events": summary.events,
                    "first_wall_ms": summary.first_wall_ms,
                    "last_code": summary.last_code,
                })
            })
            .collect();
        let out = serde_json::json!({
            "schema_version": 1u32,
            "total_matching": page.total_matching,
            "offset": page.offset,
            "limit": limit,
            "items": items,
        });
        json(StatusCode::OK, &out)
    }

    /// Single-flow detail (RIL-060): hit = full trace; absence = 200 + found:false + stable
    /// absence code and collector counts (explicit absence is not a 404 error — the CLI maps
    /// this to exit code 2).
    pub(crate) async fn handle_trace_flow(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let Some(id) = query.split('&').find_map(|kv| {
            let mut parts = kv.splitn(2, '=');
            if parts.next() == Some("id") {
                parts.next().map(|v| v.to_string())
            } else {
                None
            }
        }) else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::TraceFlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        let record = self.runtime.flow_query().flow(&flow);
        let out = match record {
            rillane_core::query::FlowRecord::Found(trace) => serde_json::json!({
                "schema_version": 1u32,
                "found": true,
                "trace": trace_json(&trace).into_inner(),
                "absence": null,
            }),
            rillane_core::query::FlowRecord::Absent(absent) => serde_json::json!({
                "schema_version": 1u32,
                "found": false,
                "trace": null,
                "absence": {
                    "code": absent.code,
                    "note": absent.note,
                    "collector": collector_stats_json(&absent.collector).into_inner(),
                },
            }),
        };
        json(StatusCode::OK, &out)
    }

    /// Flow trace SVG export (RIL-062): same query snapshot as `/trace/flow` — graph/JSON
    /// consistency is guaranteed constructively by "two renderings of one snapshot". Absence
    /// (including an unknown ID) → 404 stable-code envelope; do not pass off an empty graph as
    /// an answer.
    pub(crate) async fn handle_trace_flow_svg(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let Some(id) = query.split('&').find_map(|kv| {
            let mut parts = kv.splitn(2, '=');
            if parts.next() == Some("id") {
                parts.next().map(|v| v.to_string())
            } else {
                None
            }
        }) else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::TraceFlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        match self.runtime.flow_query().flow(&flow) {
            rillane_core::query::FlowRecord::Found(trace) => svg(
                StatusCode::OK,
                &rillane_core::trace_svg::render_flow_svg(&trace),
            ),
            rillane_core::query::FlowRecord::Absent(absent) => {
                trace_error(StatusCode::NOT_FOUND, absent.code, absent.note)
            }
        }
    }

    /// Explicit diagnostic history purge (RIL-064 retention surface): only closed traces are
    /// removed (active flows are not torn down), and absence responses now carry
    /// `collector.flow.purged`. TTL expiry is handled by a periodic sweeper (assembled at runtime
    /// start) — this endpoint is the operator's explicit "purge now".
    pub(crate) async fn handle_trace_history_delete(&self) -> Response<RespBody> {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let purged = self.runtime.trace_history_purge(now);
        json(
            StatusCode::OK,
            &serde_json::json!({
                "schema_version": 1u32,
                "purged": purged,
            }),
        )
    }

    /// Event incremental read (RIL-060): absence/unknown ID → 404 + stable code; limit=0 →
    /// 400 query.page.invalid.
    pub(crate) async fn handle_trace_events(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let mut id: Option<String> = None;
        let mut from_seq = 0u64;
        let mut limit = 200usize;
        for kv in query.split('&') {
            let mut parts = kv.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            match key {
                "id" if !value.is_empty() => id = Some(value.to_string()),
                "from_seq" => match value.parse::<u64>() {
                    Ok(v) => from_seq = v,
                    Err(_) => return trace_bad_param("from_seq must be a number"),
                },
                "limit" => match value.parse::<usize>() {
                    Ok(v) => limit = v,
                    Err(_) => return trace_bad_param("limit must be a number"),
                },
                _ => {}
            }
        }
        let Some(id) = id else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::TraceFlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        match self.runtime.flow_query().events(&flow, from_seq, limit) {
            Ok(events) => {
                let items: Vec<serde_json::Value> = events
                    .iter()
                    .map(|event| trace_event_json(event).into_inner())
                    .collect();
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "flow": flow.as_str(),
                    "from_seq": from_seq,
                    "events": items,
                });
                json(StatusCode::OK, &out)
            }
            Err(err) => match err.code() {
                rillane_core::query::CODE_QUERY_PAGE_INVALID => {
                    trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context)
                }
                // Absence (unknown/evicted/expired/sampled/taken/closed) = 404 + stable code
                _ => trace_error(StatusCode::NOT_FOUND, err.code(), &err.context),
            },
        }
    }

    /// Active probe job list (RIL-061): limits and job snapshots visible in one view — network
    /// side effects only occur via POST /probe; this endpoint is read-only.
    pub(crate) async fn handle_probe_list(&self) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let limits = service.limits();
        let jobs: Vec<serde_json::Value> = service.list().iter().map(probe_job_json).collect();
        let out = serde_json::json!({
            "schema_version": 1u32,
            "limits": {
                "max_active": limits.max_active,
                "job_timeout_ms": limits.job_timeout_ms,
                "udp_payload_max_bytes": limits.udp_payload_max_bytes,
                "byte_budget": limits.byte_budget,
            },
            "jobs": jobs,
        });
        json(StatusCode::OK, &out)
    }

    /// Active probe job result (RIL-061): the completed state carries explicit measurements (RTT
    /// / echo count / packet loss rate separately flagged — every field comes from the executor's
    /// report; no inference about the airport's internal paths); unknown ID → 404 + explicit
    /// absence envelope (`probe.job.unknown`).
    pub(crate) async fn handle_probe_result(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let Some(id) = probe_id_from_query(req.uri().query().unwrap_or("")) else {
            return probe_bad_param("id must be a number");
        };
        match service.result(id) {
            Ok(snap) => {
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "found": true,
                    "job": probe_job_json(&snap),
                    "absence": null,
                });
                json(StatusCode::OK, &out)
            }
            Err(err) => {
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "found": false,
                    "job": null,
                    "absence": {
                        "code": err.code,
                        "note": err.detail,
                    },
                });
                json(StatusCode::NOT_FOUND, &out)
            }
        }
    }

    /// Explicit probe submission (RIL-061): the target must already be registered in the assembled
    /// scope (`probe.target.out_of_scope`); budget exhaustion is rejected explicitly
    /// (`probe.limit.budget`) — a rejection creates no job (service-surface contract). Network
    /// side effects only occur via this endpoint.
    pub(crate) async fn handle_probe_submit(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let body: ProbeSubmitBody = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let target = match probe_target_from_body(body) {
            Ok(t) => t,
            Err(context) => return probe_bad_param(&context),
        };
        match service.submit(target) {
            Ok(id) => json(
                StatusCode::OK,
                &serde_json::json!({"schema_version": 1u32, "job_id": id}),
            ),
            Err(err) => {
                // Out-of-scope/budget exhausted = request semantics problem (400 + stable code —
                // the service surface's rejection creates no job; the error envelope carries the
                // service-surface stable code verbatim)
                json(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({
                        "schema_version": 1u32,
                        "error": {"code": err.code, "context": err.detail},
                    }),
                )
            }
        }
    }

    /// Probe job cancellation (RIL-061): canceling a queued job is immediately terminal (verdict
    /// = cancelled); canceling a running job sets a cooperative token (verdict =
    /// probe.cancel.requested; the terminal state is classified by the executor's cooperative
    /// exit); an already-terminal job returns its status as-is. Unknown ID → 404.
    pub(crate) async fn handle_probe_cancel(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let Some(id) = probe_id_from_query(req.uri().query().unwrap_or("")) else {
            return probe_bad_param("id must be a number");
        };
        match service.cancel(id) {
            Ok(verdict) => json(
                StatusCode::OK,
                &serde_json::json!({"schema_version": 1u32, "id": id, "verdict": verdict}),
            ),
            Err(err) => probe_error(StatusCode::NOT_FOUND, err.code, &err.detail),
        }
    }

    /// Pure route explanation (RIL-065 shared application service surface): production evaluator
    /// and frozen-at-call-time snapshot (RIL-054) — no DNS/dial/OS queries, zero side effects.
    /// Untrusted echo fields in the body (host/generation/ingress/process evidence/annotations)
    /// are sanitized field by field before entering the evaluation — the output is constructed
    /// from sanitized input, so the explanation surface is clean by construction. Input
    /// validation errors (invalid proto etc.) answer 400 + `explain.input.invalid` stable code.
    pub(crate) async fn handle_explain(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        // `proto` is a closed enum on the wire, so an unknown literal now fails
        // at deserialization rather than in the evaluator. Both paths must
        // still answer the documented 400 + `explain.input.invalid` (RIL-065),
        // otherwise a bad proto would leak out as a generic "invalid json".
        let input: rillane_routing::ExplainInput = match read_json(req).await {
            Ok(v) => v,
            Err(r) if r.status() == StatusCode::BAD_REQUEST => {
                return trace_error(
                    StatusCode::BAD_REQUEST,
                    "explain.input.invalid",
                    "request body does not match the explain input schema (proto must be tcp/udp/quic)",
                );
            }
            Err(r) => return r,
        };
        let input = sanitize_explain_input(input);
        match self.runtime.explain_route(&input) {
            Ok(explanation) => json(
                StatusCode::OK,
                &serde_json::json!({
                    "schema_version": 1u32,
                    "explanation": explanation,
                }),
            ),
            Err(err) => trace_error(
                StatusCode::BAD_REQUEST,
                "explain.input.invalid",
                &err.to_string(),
            ),
        }
    }
}
