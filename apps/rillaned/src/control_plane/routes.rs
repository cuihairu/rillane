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
                let mut planned = Vec::new();
                for step in &outcome.planned {
                    planned.push(serde_json::json!({
                        "argv": step.argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                let mut executed = Vec::new();
                for step in &outcome.executed {
                    executed.push(serde_json::json!({
                        "argv": step.argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                let mut rolled_back = Vec::new();
                for step in &outcome.rolled_back {
                    rolled_back.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(
                    StatusCode::OK,
                    &serde_json::json!({
                        "planned": planned,
                        "executed": executed,
                        "rolled_back": rolled_back
                    }),
                )
            }
            Err(apply_failure) => {
                let mut rolled_back = Vec::new();
                for step in &apply_failure.rolled_back {
                    rolled_back.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({
                        "error": apply_failure.error.to_string(),
                        "rolled_back": rolled_back
                    }),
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
                let mut steps = Vec::new();
                for step in undone {
                    steps.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(StatusCode::OK, &serde_json::json!({ "undone": steps }))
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

        let mut applied = Vec::new();
        for record in &status.applied {
            let at_secs = record
                .at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            applied.push(serde_json::json!({
                "argv": record.step.argv(),
                "at": at_secs
            }));
        }

        let mode = match self.runtime.get_network_mode() {
            Some(rillane_runtime::NetworkMode::Tun) => "tun",
            Some(rillane_runtime::NetworkMode::Transparent) => "transparent",
            Some(rillane_runtime::NetworkMode::Tap) => "tap",
            Some(rillane_runtime::NetworkMode::Hybrid) => "hybrid",
            None => "unknown",
        };

        json(
            StatusCode::OK,
            &serde_json::json!({
                "mode": mode,
                "device": status.device,
                "mtu": status.mtu,
                "up": status.up,
                "applied": applied
            }),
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
