//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{collections::BTreeMap, sync::Arc};

use anyhow::Result;

// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_mesh::MeshRegistry;

pub(crate) fn register_local_mesh_node(mesh_cfg: MeshConfig) -> Result<Arc<MeshRegistry>> {
    use rillane_mesh::{NodeRecord, NodeRole};

    let registry = Arc::new(MeshRegistry::new());
    let role = match mesh_cfg.role.as_str() {
        "client" => NodeRole::Client,
        "relay" => NodeRole::Relay,
        "exit" => NodeRole::Exit,
        "hybrid" => NodeRole::Hybrid,
        _ => NodeRole::Client,
    };

    registry.register_node(NodeRecord::new(
        mesh_cfg.node_id.clone(),
        role,
        mesh_cfg.listen_address,
    ))?;

    let health_interval = mesh_cfg.health_check_interval;
    let topo_interval = mesh_cfg.topology_update_interval;
    let registry_clone = registry.clone();
    tokio::spawn(async move {
        rillane_mesh::spawn_health_checker(registry_clone, health_interval).await;
    });
    let registry_clone = registry.clone();
    tokio::spawn(async move {
        rillane_mesh::spawn_topology_updater(registry_clone, topo_interval).await;
    });

    Ok(registry)
}

/// P2-2 §4: mesh->routing quality bridge aggregation -- node-view p95 = worst adjacent hop (max),
/// loss = sum of adjacent-link errors / sum of connections (zero connections recorded as 0.0, see design doc §9 deviation).
/// Only nodes with RTT samples are produced, ensuring downstream update_link_quality only receives real data (D-3 source priority).
pub fn aggregate_link_quality(registry: &MeshRegistry) -> Vec<(String, u32, f64)> {
    let mut p95: BTreeMap<String, u32> = BTreeMap::new();
    let mut traffic: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for r in registry.get_all_link_rtt() {
        let e = p95.entry(r.from.clone()).or_insert(r.p95_ms);
        if r.p95_ms > *e {
            *e = r.p95_ms;
        }
        let e = p95.entry(r.to.clone()).or_insert(r.p95_ms);
        if r.p95_ms > *e {
            *e = r.p95_ms;
        }
    }
    for t in registry.get_all_link_traffic() {
        let e = traffic.entry(t.from.clone()).or_insert((0, 0));
        e.0 += t.connections_total;
        e.1 += t.errors_total;
        let e = traffic.entry(t.to.clone()).or_insert((0, 0));
        e.0 += t.connections_total;
        e.1 += t.errors_total;
    }
    p95.into_iter()
        .map(|(node, worst)| {
            let (conns, errs) = traffic.get(&node).copied().unwrap_or((0, 0));
            let loss = if conns > 0 {
                errs as f64 / conns as f64
            } else {
                0.0
            };
            (node, worst, loss)
        })
        .collect()
}
