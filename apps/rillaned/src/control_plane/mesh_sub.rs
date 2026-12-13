use std::{net::SocketAddr, time::Instant};
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use hyper::{Request, Response, StatusCode};

use rillane_mesh::{LinkState, NodeRecord, NodeRole};
use rillane_runtime::{ChainConstraints, SourceMergeStats};
use rillane_subscription::{Subscription, SubscriptionConverter};

use super::*;

impl ControlPlane {
    pub(crate) async fn handle_register_node(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: RegisterNodeRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let role = match dto.role.as_str() {
            "client" => NodeRole::Client,
            "relay" => NodeRole::Relay,
            "exit" => NodeRole::Exit,
            "hybrid" => NodeRole::Hybrid,
            _ => return text(StatusCode::BAD_REQUEST, "invalid role"),
        };

        let addr: SocketAddr = match dto.addr.parse() {
            Ok(v) => v,
            Err(_) => return text(StatusCode::BAD_REQUEST, "invalid addr"),
        };

        let mut record = NodeRecord::new(dto.id.clone(), role, addr);
        if let Some(cap) = dto.capability {
            record.capability = cap;
        }
        if let Err(e) = registry.register_node(record) {
            return text(StatusCode::BAD_REQUEST, &format!("register failed: {e}"));
        }

        json(StatusCode::OK, &OkAck::new())
    }

    pub(crate) async fn handle_update_link_state(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: LinkStateUpdateRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let link = LinkState {
            source: dto.source,
            target: dto.target,
            latency_ms: dto.latency_ms,
            bandwidth_mbps: dto.bandwidth_mbps,
            packet_loss_rate: dto.packet_loss_rate,
            last_updated: Instant::now(),
        };

        if let Err(e) = registry.update_link_state(link) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("update link state failed: {e}"),
            );
        }

        json(StatusCode::OK, &OkAck::new())
    }

    /// P2-1 §5: recent link change events (switch/termination recorded by cause, cap 100 newest
    /// retained). Gated by mesh capability presence (§5 disabled → 503, same as the /nodes
    /// precedent — the ledger-hosting link manager exists even in mesh-off builds; the mesh
    /// registry is the capability boundary).
    pub(crate) async fn handle_mesh_switches(&self) -> Response<RespBody> {
        if let Err(r) = self.mesh() {
            return r;
        }
        let events = match self.runtime.get_chain_manager() {
            Some(mgr) => mgr.get_recent_switches(usize::MAX),
            None => Vec::new(),
        };
        json(StatusCode::OK, &MeshSwitchesDto { events })
    }

    pub(crate) async fn handle_chain_dry_run(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let dto: ChainDryRunRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let constraints = dto.constraints.map(Into::into);
        let res = self
            .runtime
            .dry_run_chain(&dto.source, &dto.target, constraints)
            .await;

        match res {
            Ok(r) => json(StatusCode::OK, &r),
            Err(e) => text(StatusCode::BAD_REQUEST, &format!("dry-run failed: {e}")),
        }
    }

    pub(crate) async fn handle_chain_create(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: ChainCreateRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let session_id = dto
            .session_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let session_uuid = match uuid::Uuid::parse_str(&session_id) {
            Ok(v) => v,
            Err(_) => return text(StatusCode::BAD_REQUEST, "invalid session_id"),
        };

        let constraints: Option<ChainConstraints> = dto.constraints.map(Into::into);
        let chain = mgr
            .get_or_create_chain(session_uuid, &dto.source, &dto.target, constraints)
            .await;

        match chain {
            Ok(ctx) => json(StatusCode::OK, &ChainContextDto::from(ctx)),
            Err(e) => text(
                StatusCode::BAD_REQUEST,
                &format!("create chain failed: {e}"),
            ),
        }
    }

    pub(crate) async fn handle_chain_get(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let chain_id = path.trim_start_matches("/chains/").trim();
        if chain_id.is_empty() || chain_id == "stats" {
            return text(StatusCode::NOT_FOUND, "not found");
        }

        match mgr.get_chain(chain_id) {
            Some(ctx) => json(StatusCode::OK, &ChainContextDto::from(ctx)),
            None => text(StatusCode::NOT_FOUND, "chain not found"),
        }
    }

    pub(crate) async fn handle_chain_delete(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let chain_id = path.trim_start_matches("/chains/").trim();
        if chain_id.is_empty() || chain_id == "stats" {
            return text(StatusCode::NOT_FOUND, "not found");
        }

        match mgr.terminate_chain(chain_id).await {
            Ok(()) => json(StatusCode::OK, &OkAck::new()),
            Err(e) => text(StatusCode::BAD_REQUEST, &format!("terminate failed: {e}")),
        }
    }

    pub(crate) async fn handle_chain_stats(&self) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let stats = mgr.get_stats().await;
        json(StatusCode::OK, &stats)
    }

    pub(crate) async fn handle_subscriptions_list(&self) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let subs = mgr.list_subscriptions();
        let dtos: Vec<SubscriptionDto> = subs.into_iter().map(SubscriptionDto::from).collect();
        json(StatusCode::OK, &dtos)
    }

    pub(crate) async fn handle_subscription_add(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: AddSubscriptionRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let mut sub = Subscription::new(dto.name, dto.url);
        sub.r#type = dto.r#type;
        if let Some(enabled) = dto.enabled {
            sub.enabled = enabled;
        }
        if let Some(refresh_interval) = dto.refresh_interval {
            sub.refresh_interval = refresh_interval;
        }
        if let Some(timeout) = dto.timeout {
            sub.timeout = timeout;
        }
        if let Some(headers) = dto.headers {
            sub.headers = headers;
        }
        sub.user_agent = dto.user_agent;

        if let Err(e) = mgr.add_subscription(sub) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("add subscription failed: {e}"),
            );
        }

        json(StatusCode::OK, &OkAck::new())
    }

    pub(crate) async fn handle_subscription_remove(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let name = path.trim_start_matches("/subscriptions/").trim();
        if name.is_empty() {
            return text(StatusCode::BAD_REQUEST, "missing name");
        }

        if let Err(e) = mgr.remove_subscription(name) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("remove subscription failed: {e}"),
            );
        }
        json(StatusCode::OK, &OkAck::new())
    }

    pub(crate) async fn handle_subscription_refresh(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let trimmed = path
            .trim_start_matches("/subscriptions/")
            .trim_end_matches("/refresh")
            .trim_matches('/');
        if trimmed.is_empty() {
            return text(StatusCode::BAD_REQUEST, "missing name");
        }

        let subscription = match mgr.get_subscription(trimmed) {
            Some(s) => s,
            None => return text(StatusCode::NOT_FOUND, "subscription not found"),
        };

        let old_hash = subscription.content_hash.clone();

        let content = match mgr.refresh_subscription(trimmed).await {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("refresh failed: {e}")),
        };

        let new_hash = mgr
            .get_subscription(trimmed)
            .and_then(|s| s.content_hash.clone());
        let changed = new_hash != old_hash;

        if !changed {
            return json(
                StatusCode::OK,
                &SubscriptionUnchangedDto {
                    ok: true,
                    subscription: trimmed,
                    changed: false,
                },
            );
        }

        let subscription = match mgr.get_subscription(trimmed) {
            Some(s) => s,
            None => return text(StatusCode::NOT_FOUND, "subscription not found"),
        };

        let converter = SubscriptionConverter::new();
        let converted = match converter.auto_convert(&subscription, &content).await {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("convert failed: {e}")),
        };

        // RIL-016: the subscription name is the source namespace — refresh only touches objects
        // under its own name; the user's local configuration (routing rules/listen ports/system
        // routes/plugins/credentials) and other subscriptions' objects are never overwritten
        let merge_stats: SourceMergeStats = match self
            .runtime
            .merge_source_delta(trimmed, &converted.config)
            .await
        {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("apply failed: {e}")),
        };

        json(
            StatusCode::OK,
            &SubscriptionRefreshedDto {
                ok: true,
                subscription: trimmed,
                changed: true,
                converted: SubscriptionConvertedDto {
                    nodes: converted.config.egress.len(),
                    groups: converted.config.routing.groups.len(),
                    rules: converted.config.routing.rules.len(),
                    warnings: converted.warnings,
                },
                merged: merge_stats,
            },
        )
    }

    pub(crate) async fn handle_subscriptions_refresh_all(&self) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let converter = SubscriptionConverter::new();
        let mut out: Vec<SubscriptionRefreshItemDto> = Vec::new();
        let names: Vec<String> = mgr
            .list_subscriptions()
            .into_iter()
            .map(|s| s.name)
            .collect();
        for name in names {
            let old_hash = mgr
                .get_subscription(&name)
                .and_then(|s| s.content_hash.clone());

            let content = match mgr.refresh_subscription(&name).await {
                Ok(v) => v,
                Err(e) => {
                    out.push(SubscriptionRefreshItemDto {
                        name: name.clone(),
                        ok: false,
                        changed: None,
                        converted_nodes: None,
                        merged: None,
                        warnings: None,
                        error: Some(format!("refresh failed: {e}")),
                    });
                    continue;
                }
            };

            let new_hash = mgr
                .get_subscription(&name)
                .and_then(|s| s.content_hash.clone());
            let changed = new_hash != old_hash;
            if !changed {
                out.push(SubscriptionRefreshItemDto {
                    name: name.clone(),
                    ok: true,
                    changed: Some(false),
                    converted_nodes: None,
                    merged: None,
                    warnings: None,
                    error: None,
                });
                continue;
            }

            let Some(sub) = mgr.get_subscription(&name) else {
                out.push(SubscriptionRefreshItemDto {
                    name: name.clone(),
                    ok: false,
                    changed: None,
                    converted_nodes: None,
                    merged: None,
                    warnings: None,
                    error: Some("subscription missing".to_string()),
                });
                continue;
            };

            match converter.auto_convert(&sub, &content).await {
                // RIL-016: source-scoped merge (subscription name = namespace), as above
                Ok(converted) => match self
                    .runtime
                    .merge_source_delta(&name, &converted.config)
                    .await
                {
                    Ok(merge_stats) => out.push(SubscriptionRefreshItemDto {
                        name: name.clone(),
                        ok: true,
                        changed: Some(true),
                        converted_nodes: Some(converted.config.egress.len()),
                        merged: Some(merge_stats),
                        warnings: Some(converted.warnings),
                        error: None,
                    }),
                    Err(e) => out.push(SubscriptionRefreshItemDto {
                        name: name.clone(),
                        ok: false,
                        changed: None,
                        converted_nodes: None,
                        merged: None,
                        warnings: None,
                        error: Some(format!("apply failed: {e}")),
                    }),
                },
                Err(e) => out.push(SubscriptionRefreshItemDto {
                    name: name.clone(),
                    ok: false,
                    changed: None,
                    converted_nodes: None,
                    merged: None,
                    warnings: None,
                    error: Some(format!("convert failed: {e}")),
                }),
            }
        }

        json(StatusCode::OK, &out)
    }
}
