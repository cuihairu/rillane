use reqwest::blocking::Client;
use rillane_config::{IngressConfig, IngressDescriptor};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(crate) struct FlowStatItem {
    pub(crate) ingress: String,
    pub(crate) egress: String,
    pub(crate) flows: u64,
    pub(crate) upstream: u64,
    pub(crate) downstream: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MeshNode {
    pub(crate) id: String,
    pub(crate) role: String,
    pub(crate) addr: String,
    pub(crate) capability: CapabilityDto,
    pub(crate) online: bool,
    pub(crate) last_seen_seconds: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CapabilityDto {
    pub(crate) bandwidth_mbps: Option<u32>,
    pub(crate) country: Option<String>,
    pub(crate) isp: Option<String>,
    pub(crate) tags: Vec<String>,
}

pub(crate) fn build_ingress_from_clash(
    clash: &rillane_subscription::ClashConfig,
) -> IngressDescriptor {
    let port = clash.mixed_port.unwrap_or(7890);
    let bind_ip = if let Some(bind) = &clash.bind_address {
        bind.clone()
    } else if clash.allow_lan {
        "0.0.0.0".to_string()
    } else {
        "127.0.0.1".to_string()
    };

    IngressDescriptor {
        name: "mixed-in".into(),
        spec: IngressConfig::Mixed {
            bind: format!("{bind_ip}:{port}"),
            auth: None,
            udp_enabled: None,
            bearer_tokens: None,
        },
    }
}

// ---------- O-slo1: group live quality ----------

/// `/routing/stats` response (rillanectl-side deserialization view of rillaned `RoutingStatsDto`)
#[derive(Debug, Deserialize)]
pub(crate) struct RoutingStatsResponse {
    pub(crate) groups: Vec<RoutingGroupQuality>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RoutingGroupQuality {
    pub(crate) name: String,
    pub(crate) strategy: String,
    pub(crate) selected: Option<String>,
    pub(crate) members: Vec<RoutingMemberQuality>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RoutingMemberQuality {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) healthy: bool,
    pub(crate) source: String,
    #[serde(default)]
    pub(crate) p95_ms: Option<u64>,
    #[serde(default)]
    pub(crate) loss_ratio: Option<f64>,
    #[serde(default)]
    pub(crate) score: Option<f64>,
    #[serde(default)]
    pub(crate) gate_pass: Option<bool>,
}

// ---------- O-prof1: profile scenario skeleton ----------

/// `/egress/pool/stats` response (rillanectl-side deserialization view of rillaned `EgressPoolStatsDto`)
#[derive(Debug, Deserialize)]
pub(crate) struct EgressPoolStatsResponse {
    pub(crate) enabled: bool,
    pub(crate) tls_resumption: bool,
    pub(crate) keys: Vec<EgressPoolKeyDto>,
    pub(crate) counters: EgressPoolCountersDto,
    pub(crate) reuse_ratio: f64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EgressPoolKeyDto {
    pub(crate) key: String,
    pub(crate) idle: usize,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct EgressPoolCountersDto {
    pub(crate) hit: u64,
    pub(crate) miss: u64,
    pub(crate) stale_redial: u64,
    pub(crate) dials_ok: u64,
    pub(crate) dials_err: u64,
}

pub(crate) fn render_pool_status(s: &EgressPoolStatsResponse) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "egress connection pool: {} (TLS resumption: {})\n",
        if s.enabled { "enabled" } else { "disabled" },
        if s.tls_resumption { "on" } else { "off" },
    ));
    out.push_str(&format!(
        "counters: hit={} miss={} stale_redial={} dials_ok={} dials_err={}\n",
        s.counters.hit,
        s.counters.miss,
        s.counters.stale_redial,
        s.counters.dials_ok,
        s.counters.dials_err,
    ));
    out.push_str(&format!("reuse ratio: {:.3}\n", s.reuse_ratio));
    if s.keys.is_empty() {
        out.push_str("no pool keys\n");
    } else {
        out.push_str("pool keys (idle):\n");
        for k in &s.keys {
            out.push_str(&format!("  {} idle={}\n", k.key, k.idle));
        }
    }
    out
}

// ---------- O-link-obs2: switches link-change ledger ----------

/// `/mesh/switches` response (rillanectl-side deserialization view of rillaned `MeshSwitchesDto`)
#[derive(Debug, Deserialize)]
pub(crate) struct MeshSwitchesResponse {
    pub(crate) events: Vec<SwitchEventDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SwitchEventDto {
    pub(crate) chain_id: String,
    pub(crate) from_path: Vec<String>,
    pub(crate) to_path: Option<Vec<String>>,
    pub(crate) reason: String,
    pub(crate) detail: String,
    pub(crate) epoch_seconds: u64,
}

pub(crate) fn render_switches(events: &[SwitchEventDto]) -> String {
    if events.is_empty() {
        return "no link-switch records\n".to_string();
    }
    let mut out = String::new();
    for ev in events {
        let from = ev.from_path.join(" -> ");
        let to = ev
            .to_path
            .as_ref()
            .map(|p| p.join(" -> "))
            .unwrap_or_else(|| "(terminate)".into());
        out.push_str(&format!(
            "[{}] {} {} -> {} | {} | {}\n",
            ev.epoch_seconds, ev.chain_id, from, to, ev.reason, ev.detail
        ));
    }
    out
}

/// O-tfp1: TLS fingerprint shape preset table -- 4-dim shape_material export per preset
/// (version/suite/group/signature scheme); pairwise distinctness of presets is guaranteed by fingerprint.rs §7-3 construction.
pub(crate) fn render_tls_fingerprints() -> String {
    use rillane_protocols::TlsFingerprint;
    let presets = [
        TlsFingerprint::None,
        TlsFingerprint::Chrome,
        TlsFingerprint::Ios,
        TlsFingerprint::Safari,
    ];
    let mut out = String::from("TLS fingerprint shape preset table (shape_material)\n");
    out.push_str("preset      shape string (version|suite|group|signature scheme, hex)\n");
    out.push_str("----        -----------------------------------\n");
    for p in presets {
        out.push_str(&format!("{:<11} {}\n", p.as_str(), p.shape_material()));
    }
    out
}

pub(crate) fn render_routing_stats(groups: &[RoutingGroupQuality]) -> String {
    if groups.is_empty() {
        return "no routing groups\n".to_string();
    }
    let mut out = String::new();
    for g in groups {
        match &g.selected {
            Some(sel) => out.push_str(&format!(
                "group {} [{}] current selection: {sel}\n",
                g.name, g.strategy
            )),
            None => out.push_str(&format!("group {} [{}]\n", g.name, g.strategy)),
        }
        for m in &g.members {
            let p95 = m
                .p95_ms
                .map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "-".into());
            let loss = m
                .loss_ratio
                .map(|v| format!("{:.1}%", v * 100.0))
                .unwrap_or_else(|| "-".into());
            let score = m
                .score
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "-".into());
            let gate = match m.gate_pass {
                Some(true) => "pass",
                Some(false) => "FAIL",
                None => "-",
            };
            let healthy = if m.healthy { "ok" } else { "down" };
            let mark = match &g.selected {
                Some(sel) if sel == &m.name => " *",
                _ => "",
            };
            out.push_str(&format!(
                "  {}{} | {} | {} | p95={} loss={} score={} gate={}\n",
                m.name, mark, m.source, healthy, p95, loss, score, gate
            ));
        }
    }
    out
}

// ---------- P0-5 §3.2/§9-2: stats UDP section ----------

/// `/udp/stats` response (rillanectl-side deserialization view of the §9-1 structure; BTreeMap fixed order)
#[derive(Debug, Deserialize)]
pub(crate) struct UdpStatsDto {
    pub(crate) table: UdpTableDto,
    pub(crate) ingress: UdpIngressDto,
    pub(crate) mesh: Option<UdpMeshDto>,
    /// Older rillaned has no such key -> None (§3.6 cross-version tolerance)
    pub(crate) mesh_client: Option<UdpMeshClientDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UdpTableDto {
    pub(crate) sessions_active: u64,
    pub(crate) sessions_total: u64,
    pub(crate) mappings_active: i64,
    pub(crate) bytes_up: u64,
    pub(crate) bytes_down: u64,
    pub(crate) dropped: std::collections::BTreeMap<String, u64>,
    pub(crate) expired: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UdpIngressDto {
    pub(crate) associates_active: i64,
    pub(crate) associates_total: u64,
    pub(crate) associate_rejected: u64,
    pub(crate) uplink_packets: u64,
    pub(crate) downlink_packets: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UdpMeshDto {
    pub(crate) forwarded_up: u64,
    pub(crate) forwarded_down: u64,
    pub(crate) flows_active: i64,
    pub(crate) unknown_flow: u64,
    /// P2-7 M1 §3.6: frames rejected by anti-replay window; older rillaned has no key -> default 0
    #[serde(default)]
    pub(crate) replay_dropped: u64,
}

/// P2-7 M1 §3.6: client bridge counters (older rillaned has no key -> Option None; field default tolerance)
#[derive(Debug, Deserialize)]
pub(crate) struct UdpMeshClientDto {
    pub(crate) dropped: u64,
    #[serde(default)]
    pub(crate) replay_dropped: u64,
}

/// GET {base}/udp/stats; unreachable / non-2xx / parse failure all return None (§3.2:
/// compatible with older rillaned, print a placeholder line and do not treat it as a failure)
pub(crate) fn fetch_udp_stats(
    client: &Client,
    token: Option<&str>,
    base: &str,
) -> Option<UdpStatsDto> {
    let mut req = client.get(format!("{base}/udp/stats"));
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }
    let resp = req.send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<UdpStatsDto>().ok()
}

// App service boundary helpers (RIL-065): trace/probe/explain data access goes through the
// rillane-app operation set -- URL assembly/token injection/envelope decoding are cohesive in BlockingApp;
// only boundary answers projected to CLI form remain here (errors anyhow-ized, envelope extraction,
// enum argument parsing and explanation input construction -- all pure functions; network access and
// process exit only happen in the main dispatch arms).
