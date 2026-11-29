//! Direct egress implementation

use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use rillane_core::{EgressConnector, Flow, FlowReport};

use crate::pool::{TransportKey, TransportPool};

/// Direct egress connector
#[derive(Default)]
pub struct DirectConnector {
    /// Outbound connection pool (P1-5 §4.1: injected only when `pre_dial_direct`
    /// is enabled — speculative pre-dialing creates unsolicited connections to
    /// the target; off by default, and enabling it explicitly accepts R-pool2)
    pool: Option<Arc<TransportPool>>,
}

impl DirectConnector {
    pub fn new() -> Self {
        Self { pool: None }
    }

    /// Constructor with pool injection (gated by pre_dial_direct; §2.5 capability matrix, direct row)
    pub fn with_pool(pool: Arc<TransportPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

#[async_trait]
impl EgressConnector for DirectConnector {
    fn name(&self) -> &'static str {
        "direct"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let target = format!("{}:{}", flow.target.host, flow.target.port);

        tracing::debug!(
            target: "rillane::direct",
            id = %flow.id.as_uuid(),
            %target,
            "direct connection to target"
        );

        let mut outbound = match &self.pool {
            Some(pool) => {
                // direct has no protocol handshake phase (no bind) → no stale detection
                // (§4.2 bind semantics = first write/first read; dead idle connections
                // surface as stream errors, backstopped by idle_timeout)
                let key = TransportKey::plain(&flow.target.host, flow.target.port);
                let (io, _lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to target {target}"))?;
                io
            }
            None => Box::new(
                // net_mark unified dialing (default mark=0 is identical to
                // TcpStream::connect; with fwmark ≠ 0, SO_MARK escapes the include
                // route self-loop, networking.md §2)
                rillane_core::net_mark::connect_tcp(target.clone())
                    .await
                    .with_context(|| format!("failed to connect to target {}", target))?,
            ),
        };

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}
