// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps
// The route handlers below are `#[cfg(target_os = "linux")]`, so on other
// platforms these imports would be unused.
#[cfg(target_os = "linux")]
use std::time::SystemTime;

use hyper::{Request, Response, StatusCode};
#[cfg(target_os = "linux")]
use serde::Deserialize;

use super::*;

/// Unix seconds for "now" — the route step record's `at` field.
#[cfg(target_os = "linux")]
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ControlPlane {
    /// network-route.md §3: POST /network/route/apply {dry_run?: bool}
    // The route surface belongs to the TUN data plane: Linux-gated (platform-packaging.md); on
    // non-Linux it is always 503 — same semantics as the TUN-not-assembled branch, the endpoint
    // shape does not vanish per-platform
    #[cfg(target_os = "linux")]
    pub(crate) async fn handle_route_apply(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct ApplyReq {
            #[serde(default)]
            dry_run: bool,
        }
        let ApplyReq { dry_run } = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;

        match rm_guard.apply_desired(dry_run).await {
            Ok(outcome) => {
                let planned = outcome
                    .planned
                    .iter()
                    .map(|step| RouteStepDto {
                        argv: step.argv(),
                        at: now_secs(),
                    })
                    .collect();
                let executed = outcome
                    .executed
                    .iter()
                    .map(|step| RouteStepDto {
                        argv: step.argv(),
                        at: now_secs(),
                    })
                    .collect();
                let rolled_back = outcome
                    .rolled_back
                    .iter()
                    .map(|step| RouteStepDto {
                        argv: step.undo_argv(),
                        at: now_secs(),
                    })
                    .collect();
                json(
                    StatusCode::OK,
                    &RouteApplyDto {
                        planned,
                        executed,
                        rolled_back,
                    },
                )
            }
            Err(apply_failure) => {
                let rolled_back = apply_failure
                    .rolled_back
                    .iter()
                    .map(|step| RouteStepDto {
                        argv: step.undo_argv(),
                        at: now_secs(),
                    })
                    .collect();
                json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &RouteApplyFailureDto {
                        error: apply_failure.error.to_string(),
                        rolled_back,
                    },
                )
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) async fn handle_route_apply(
        &self,
        _req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }

    /// network-route.md §3: POST /network/route/clear
    #[cfg(target_os = "linux")]
    pub(crate) async fn handle_route_clear(
        &self,
        _req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;

        match rm_guard.clear().await {
            Ok(undone) => {
                let steps = undone
                    .iter()
                    .map(|step| RouteStepDto {
                        argv: step.undo_argv(),
                        at: now_secs(),
                    })
                    .collect();
                json(StatusCode::OK, &RouteClearDto { undone: steps })
            }
            Err(e) => text(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("clear failed: {e}"),
            ),
        }
    }

    /// network-route.md §3: GET /network/route/status
    #[cfg(target_os = "linux")]
    pub(crate) async fn handle_route_status(&self) -> Response<RespBody> {
        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;
        let status = rm_guard.status();

        let applied: Vec<RouteStepDto> = status
            .applied
            .iter()
            .map(|record| RouteStepDto {
                argv: record.step.argv(),
                at: record
                    .at
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            })
            .collect();

        let mode = match self.runtime.get_network_mode() {
            Some(rillane_runtime::NetworkMode::Tun) => "tun",
            Some(rillane_runtime::NetworkMode::Transparent) => "transparent",
            Some(rillane_runtime::NetworkMode::Tap) => "tap",
            Some(rillane_runtime::NetworkMode::Hybrid) => "hybrid",
            None => "unknown",
        };

        json(
            StatusCode::OK,
            &RouteStatusDto {
                mode,
                device: status.device,
                mtu: status.mtu,
                up: status.up,
                applied,
            },
        )
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) async fn handle_route_clear(
        &self,
        _req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) async fn handle_route_status(&self) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }
}
