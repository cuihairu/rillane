use std::collections::HashSet;
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use bytes::Bytes;
use hyper::{header::CONTENT_TYPE, Response, StatusCode};

use rillane_core::udp::UdpIngressMetrics;
use rillane_mesh::NodeRole;
use rillane_runtime::SwitchReason;

use super::*;

impl ControlPlane {
    pub(crate) async fn handle_metrics(&self) -> Response<RespBody> {
        if !self.metrics_enabled {
            return text(StatusCode::NOT_FOUND, "metrics disabled");
        }

        let mut out = String::new();
        let uptime = self.started_at.elapsed().as_secs_f64();
        push_gauge(
            &mut out,
            "rillane_uptime_seconds",
            "Rillane daemon uptime in seconds.",
            uptime,
        );

        if let Some(mesh) = self.runtime.get_mesh_registry() {
            push_gauge(
                &mut out,
                "rillane_mesh_enabled",
                "Whether mesh is enabled (1/0).",
                1.0,
            );

            let stats = mesh.get_stats();
            let online_client = mesh.get_nodes_by_role(NodeRole::Client).len();
            let online_relay = mesh.get_nodes_by_role(NodeRole::Relay).len();
            let online_exit = mesh.get_nodes_by_role(NodeRole::Exit).len();
            let online_hybrid = mesh.get_nodes_by_role(NodeRole::Hybrid).len();
            let links = mesh.get_all_link_states().len();
            let traffic = mesh.get_all_link_traffic();

            push_gauge(
                &mut out,
                "rillane_mesh_nodes_total",
                "Total registered mesh nodes.",
                stats.total_nodes as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online",
                "Online mesh nodes.",
                stats.online_nodes as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_client",
                "Online mesh client nodes.",
                online_client as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_relay",
                "Online mesh relay nodes.",
                online_relay as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_exit",
                "Online mesh exit nodes.",
                online_exit as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_hybrid",
                "Online mesh hybrid nodes.",
                online_hybrid as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_sessions_active",
                "Active mesh sessions.",
                stats.active_sessions as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_links_total",
                "Total mesh link-state edges.",
                links as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_average_latency_ms",
                "Average mesh link latency in milliseconds.",
                stats.average_latency_ms as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_packet_loss_rate",
                "Average mesh link packet loss rate (0.0-1.0).",
                stats.packet_loss_rate as f64,
            );

            if !traffic.is_empty() {
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_bytes_total",
                    "Total bytes transferred over a directed mesh link.",
                    "counter",
                );
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_connections_total",
                    "Total connections observed on a directed mesh link.",
                    "counter",
                );
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_errors_total",
                    "Total errors observed on a directed mesh link.",
                    "counter",
                );

                for t in &traffic {
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_bytes_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.bytes_total as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_connections_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.connections_total as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_errors_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.errors_total as f64,
                    );
                }

                // P2-1 §5: observed-form loss derived (D-2 = errors/connections; no series when
                // denominator is 0, E4 — 0/0 is meaningless. The reported-form
                // rillane_mesh_packet_loss_rate has different semantics; left as-is, not merged)
                if traffic.iter().any(|t| t.connections_total > 0) {
                    push_metric_header(
                        &mut out,
                        "rillane_mesh_link_loss_ratio",
                        "Observed link loss ratio (errors/connections) on a directed mesh link.",
                        "gauge",
                    );
                    for t in traffic.iter().filter(|t| t.connections_total > 0) {
                        push_metric_labeled(
                            &mut out,
                            "rillane_mesh_link_loss_ratio",
                            &[("from", &t.from), ("to", &t.to)],
                            t.errors_total as f64 / t.connections_total as f64,
                        );
                    }
                }
            }

            // P2-1 §5: per-link RTT quantiles (D-1 reported stream feeds ring samples; links
            // with an empty ring emit no series, E3 — plotting 0ms without samples is misleading)
            let rtts = mesh.get_all_link_rtt();
            if !rtts.is_empty() {
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_rtt_ms",
                    "Mesh link RTT quantile in milliseconds (reported-stream samples).",
                    "gauge",
                );
                for r in rtts {
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_rtt_ms",
                        &[("from", &r.from), ("to", &r.to), ("quantile", "p50")],
                        r.p50_ms as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_rtt_ms",
                        &[("from", &r.from), ("to", &r.to), ("quantile", "p95")],
                        r.p95_ms as f64,
                    );
                }
            }
        } else {
            push_gauge(
                &mut out,
                "rillane_mesh_enabled",
                "Whether mesh is enabled (1/0).",
                0.0,
            );
        }

        if let Some(chain_mgr) = self.runtime.get_chain_manager() {
            push_gauge(
                &mut out,
                "rillane_chain_enabled",
                "Whether chain is enabled (1/0).",
                1.0,
            );

            let stats = chain_mgr.get_stats().await;
            push_metric_header(
                &mut out,
                "rillane_chain_total_created",
                "Total chains created.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_total_created {}\n",
                stats.total_chains_created
            ));
            push_gauge(
                &mut out,
                "rillane_chain_active",
                "Active chains.",
                stats.active_chains as f64,
            );
            push_metric_header(
                &mut out,
                "rillane_chain_failover_total",
                "Chain failover count.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_failover_total {}\n",
                stats.failover_count
            ));
            push_metric_header(
                &mut out,
                "rillane_chain_failed_total",
                "Failed chains count.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_failed_total {}\n",
                stats.failed_chains
            ));
            push_gauge(
                &mut out,
                "rillane_chain_average_hop_count",
                "Average chain hop count.",
                stats.average_hop_count as f64,
            );
            push_gauge(
                &mut out,
                "rillane_chain_average_lifetime_seconds",
                "Average chain lifetime in seconds.",
                stats.average_chain_lifetime_seconds as f64,
            );
            push_gauge(
                &mut out,
                "rillane_chain_last_failover_epoch_seconds",
                "Unix epoch seconds of the most recent chain failover (0 if never).",
                stats.last_failover_epoch_seconds.unwrap_or(0) as f64,
            );

            // P2-1 §5: switch/termination reason counter family (always rendered — all four
            // reasons present even at zero, for Grafana absent-alert semantics and
            // dimension-based queries)
            let counters = chain_mgr.switch_counters_snapshot();
            push_metric_header(
                &mut out,
                "rillane_mesh_switch_total",
                "Mesh chain switch/termination events by reason.",
                "counter",
            );
            for reason in SwitchReason::ALL {
                let n = counters.get(reason.as_str()).copied().unwrap_or(0);
                push_metric_labeled(
                    &mut out,
                    "rillane_mesh_switch_total",
                    &[("reason", reason.as_str())],
                    n as f64,
                );
            }
        } else {
            push_gauge(
                &mut out,
                "rillane_chain_enabled",
                "Whether chain is enabled (1/0).",
                0.0,
            );
        }

        let flow_stats = self.runtime.get_flow_stats();
        push_gauge(
            &mut out,
            "rillane_flow_pairs",
            "Number of (ingress, egress) flow stat pairs.",
            flow_stats.len() as f64,
        );

        push_metric_header(
            &mut out,
            "rillane_flow_connections_total",
            "Total flows forwarded.",
            "counter",
        );

        push_metric_header(
            &mut out,
            "rillane_flow_upstream_bytes_total",
            "Total upstream bytes forwarded.",
            "counter",
        );

        push_metric_header(
            &mut out,
            "rillane_flow_downstream_bytes_total",
            "Total downstream bytes forwarded.",
            "counter",
        );

        for item in flow_stats {
            push_metric_labeled(
                &mut out,
                "rillane_flow_connections_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.flows as f64,
            );
            push_metric_labeled(
                &mut out,
                "rillane_flow_upstream_bytes_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.upstream as f64,
            );
            push_metric_labeled(
                &mut out,
                "rillane_flow_downstream_bytes_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.downstream as f64,
            );
        }

        // ---- UDP data plane (P0-5 §2.2–2.4, always rendered: all zeros when udp_service is
        // None / mesh face not assembled; endpoints do not disappear with the toggle, §6-2) ----
        let (udp_table, udp_ingress) = match self.runtime.get_udp_service() {
            Some(svc) => (svc.table().snapshot(), svc.ingress_snapshot()),
            None => (
                udp_zero_table_snapshot(),
                UdpIngressMetrics::default().snapshot(),
            ),
        };

        // §2.2 session table series
        push_gauge(
            &mut out,
            "rillane_udp_sessions_active",
            "Active UDP sessions.",
            udp_table.sessions_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_sessions_total",
            "Total UDP sessions created (including reclaimed).",
            udp_table.sessions_total as f64,
        );
        push_gauge(
            &mut out,
            "rillane_udp_mappings_active",
            "Active UDP destination mappings.",
            udp_table.mappings_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_reroutes_total",
            "UDP sticky-decision rebuilds.",
            udp_table.reroutes as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_relay_bytes_total",
            "UDP relay bytes between client and egress.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_bytes_total",
            &[("direction", "up")],
            udp_table.bytes_up as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_bytes_total",
            &[("direction", "down")],
            udp_table.bytes_down as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_relay_packets_total",
            "UDP relay datagrams.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_packets_total",
            &[("direction", "up")],
            udp_ingress.uplink_packets as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_packets_total",
            &[("direction", "down")],
            udp_ingress.downlink_packets as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_dropped_total",
            "Dropped UDP datagrams.",
            "counter",
        );
        for reason in UDP_DROP_REASONS {
            push_metric_labeled(
                &mut out,
                "rillane_udp_dropped_total",
                &[("reason", reason)],
                udp_table.dropped.get(reason).copied().unwrap_or(0) as f64,
            );
        }
        push_metric_header(
            &mut out,
            "rillane_udp_expired_total",
            "Expired UDP sessions/mappings.",
            "counter",
        );
        for reason in UDP_EXPIRE_REASONS {
            push_metric_labeled(
                &mut out,
                "rillane_udp_expired_total",
                &[("reason", reason)],
                udp_table.expired.get(reason).copied().unwrap_or(0) as f64,
            );
        }

        // §2.3 ingress / ASSOCIATE series
        push_gauge(
            &mut out,
            "rillane_udp_associates_active",
            "Active SOCKS5 UDP ASSOCIATE control connections.",
            udp_ingress.associates_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associates_total",
            "Total accepted SOCKS5 UDP ASSOCIATE requests.",
            udp_ingress.associates_total as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associates_rejected_total",
            "Rejected SOCKS5 UDP ASSOCIATE requests.",
            udp_ingress.associate_rejected as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associate_errors_total",
            "SOCKS5 UDP ASSOCIATE slow-path errors.",
            udp_ingress.associate_errors as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_frag_dropped_total",
            "UDP datagrams dropped for FRAG != 0.",
            udp_ingress.frag_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_source_dropped_total",
            "UDP datagrams dropped for mismatched source address.",
            udp_ingress.source_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_malformed_dropped_total",
            "UDP datagrams dropped for malformed SOCKS5 header.",
            udp_ingress.malformed_dropped as f64,
        );

        // §2.4 mesh UDP face series (all zeros when face not enabled/started; client side is
        // separate and does not mix into the face family)
        let udp_mesh = self.runtime.get_mesh_udp_snapshot().unwrap_or_default();
        push_gauge(
            &mut out,
            "rillane_udp_mesh_flows_active",
            "Active mesh UDP flow cache entries.",
            udp_mesh.flows_active as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            "Mesh UDP datagrams forwarded between hops.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            &[("direction", "up")],
            udp_mesh.forwarded_up as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            &[("direction", "down")],
            udp_mesh.forwarded_down as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_unknown_flow_total",
            "Mesh UDP CACHED envelopes with no flow match.",
            udp_mesh.unknown_flow as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_malformed_total",
            "Mesh UDP envelopes failing to decode.",
            udp_mesh.malformed as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_evicted_total",
            "Mesh UDP flow cache evictions.",
            udp_mesh.evicted as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_replay_dropped_total",
            "Mesh UDP envelopes dropped by the anti-replay window (E4).",
            udp_mesh.replay_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_client_dropped_total",
            "Client-side mesh UDP downlink drops.",
            self.runtime
                .get_udp_client_metrics()
                .map(|m| m.dropped())
                .unwrap_or(0) as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_client_replay_dropped_total",
            "Client-side mesh UDP downlink envelopes dropped by the anti-replay window.",
            self.runtime
                .get_udp_client_metrics()
                .map(|m| m.replay_dropped())
                .unwrap_or(0) as f64,
        );

        // TUN data plane series (tun-dataplane.md §2.8, always rendered: all zeros when TUN is
        // not assembled — same convention as the UDP family; endpoints do not disappear with
        // the toggle). Direction semantics: up = read from tun (uplink), down = written to tun
        // (downlink); TUN traffic does not enter rillane_udp_* (§2.8 accounting boundary — the
        // two families differ; do not misread zero rillane_udp_* while TUN has traffic as a fault)
        // TUN metrics retrieval (RIL-044: Linux + Windows gates — both data planes wired;
        // always-zero surface on other platforms; TunIngressStats is platform-independent,
        // always-rendered convention from tun-dataplane.md §2.8 unchanged)
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let (tun_stats, tun_flows) = match self.runtime.get_tun_ingress() {
            Some(t) => (t.get_stats(), t.active_flows()),
            None => (rillane_runtime::TunIngressStats::default(), 0),
        };
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let (tun_stats, tun_flows) = (rillane_runtime::TunIngressStats::default(), 0);
        push_gauge(
            &mut out,
            "rillane_tun_flows_active",
            "Active TUN flows (UDP NAT entries + TCP stack).",
            tun_flows as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_tun_packets_total",
            "TUN packets by direction (up = read from tun, down = written to tun).",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_packets_total",
            &[("direction", "up")],
            tun_stats.packets_received as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_packets_total",
            &[("direction", "down")],
            tun_stats.packets_sent as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_tun_bytes_total",
            "TUN bytes by direction (up = read from tun, down = written to tun).",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_bytes_total",
            &[("direction", "up")],
            tun_stats.bytes_received as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_bytes_total",
            &[("direction", "down")],
            tun_stats.bytes_sent as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_bypass_dropped_total",
            "TUN uplink packets dropped by bypass rules.",
            tun_stats.bypass_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_parse_errors_total",
            "TUN packets failing IP/UDP/TCP parse.",
            tun_stats.parse_errors as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_unknown_flow_total",
            "TUN downlink packets with no live flow match.",
            tun_stats.unknown_flow as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_process_attr_miss_total",
            "TUN first-packet process attribution misses.",
            tun_stats.process_attr_miss as f64,
        );

        // P1-4 §5 obfs series (always rendered: all zeros when disabled = observable evidence
        // of zero-overhead bypass §2.5/E11; the {name} label on invocations = configured
        // middleware set, an empty chain yields no entries)
        let obfs = self.runtime.get_obfs_pad_snapshot();
        push_metric_header(
            &mut out,
            "rillane_obfs_padding_frames_total",
            "Chain envelope frames padded, by padding mode.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "fixed")],
            obfs.frames_fixed as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "bucket")],
            obfs.frames_bucket as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "range")],
            obfs.frames_range as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_bytes_total",
            &[("direction", "added")],
            obfs.bytes_added as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_obfs_padding_skipped_total",
            "Padding decisions skipped, by reason.",
            "counter",
        );
        for (reason, value) in [
            ("no_frame", obfs.skipped_no_frame),
            ("overhead_cap", obfs.skipped_overhead_cap),
            ("too_large", obfs.skipped_too_large),
            ("peer_version", obfs.skipped_peer_version),
            ("disabled", obfs.skipped_disabled),
        ] {
            push_metric_labeled(
                &mut out,
                "rillane_obfs_padding_skipped_total",
                &[("reason", reason)],
                value as f64,
            );
        }
        for (name, count) in rillane_core::middleware_invocations() {
            push_metric_labeled(
                &mut out,
                "rillane_obfs_middleware_invocations_total",
                &[("name", name)],
                count as f64,
            );
        }

        // P1-5 §6.1 pool/handshake series: only rendered when the pool is enabled (§8.2 closed
        // state = no rillane_pool_* series, not always rendered — differs from obfs E11
        // always-zero discipline)
        if let Some(pool) = self.runtime.get_transport_pool() {
            let s = pool.snapshot();
            push_metric_header(
                &mut out,
                "rillane_pool_acquires_total",
                "Pool lease outcomes, by result.",
                "counter",
            );
            for (result, value) in [
                ("hit", s.acquires_hit),
                ("miss", s.acquires_miss),
                ("stale_redial", s.acquires_stale_redial),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_acquires_total",
                    &[("result", result)],
                    value as f64,
                );
            }
            push_metric_header(
                &mut out,
                "rillane_pool_dials_total",
                "Transport dials, by origin and result.",
                "counter",
            );
            for (origin, ok, err) in [
                ("foreground", s.dials_foreground_ok, s.dials_foreground_err),
                ("warm", s.dials_warm_ok, s.dials_warm_err),
                ("refill", s.dials_refill_ok, s.dials_refill_err),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_dials_total",
                    &[("origin", origin), ("result", "ok")],
                    ok as f64,
                );
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_dials_total",
                    &[("origin", origin), ("result", "error")],
                    err as f64,
                );
            }
            push_gauge(
                &mut out,
                "rillane_pool_idle_connections",
                "Idle pooled connections.",
                s.idle as f64,
            );
            push_gauge(
                &mut out,
                "rillane_pool_leased_connections",
                "Leased (in-use) pooled connections.",
                s.leased as f64,
            );
            push_gauge(
                &mut out,
                "rillane_pool_reuse_ratio",
                "Lease hits over hits+misses, since start.",
                s.reuse_ratio(),
            );
            push_metric_header(
                &mut out,
                "rillane_pool_evicted_total",
                "Idle connection evictions, by reason.",
                "counter",
            );
            for (reason, value) in [
                ("idle_timeout", s.evicted_idle_timeout),
                ("capacity", s.evicted_capacity),
                ("shutdown", s.evicted_shutdown),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_evicted_total",
                    &[("reason", reason)],
                    value as f64,
                );
            }
        }
        if let Some(factory) = self.runtime.get_tls_factory() {
            let (full, full_hrr, resumed) = factory.handshake_snapshot();
            push_metric_header(
                &mut out,
                "rillane_tls_handshakes_total",
                "TLS handshakes through the shared config, by kind.",
                "counter",
            );
            for (kind, value) in [("full", full), ("resumed", resumed), ("full_hrr", full_hrr)] {
                push_metric_labeled(
                    &mut out,
                    "rillane_tls_handshakes_total",
                    &[("type", kind)],
                    value as f64,
                );
            }
        }

        if let Some(subs) = self.runtime.get_subscription_manager() {
            push_gauge(
                &mut out,
                "rillane_subscriptions_enabled",
                "Whether subscription manager is enabled (1/0).",
                1.0,
            );
            let count = subs.list_subscriptions().len();
            push_gauge(
                &mut out,
                "rillane_subscriptions_total",
                "Total subscriptions.",
                count as f64,
            );
        } else {
            push_gauge(
                &mut out,
                "rillane_subscriptions_enabled",
                "Whether subscription manager is enabled (1/0).",
                0.0,
            );
        }

        // RuntimeEvent::TelemetryEvent exports (best-effort, bounded, gauge-only).
        let export = self.telemetry_export.read().await;
        if !export.values.is_empty() {
            let mut wrote_header: HashSet<&str> = HashSet::new();
            for (series, value) in export.values.iter() {
                if wrote_header.insert(series.metric.as_str()) {
                    push_metric_header(
                        &mut out,
                        &series.metric,
                        "Telemetry gauge exported from RuntimeEvent::TelemetryEvent.",
                        "gauge",
                    );
                }
                let labels: Vec<(&str, &str)> = series
                    .labels
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                push_metric_labeled(&mut out, &series.metric, &labels, *value);
            }
        }

        // Event counters (best-effort, bounded, counter).
        let counters = self.event_counters.read().await;
        if !counters.values.is_empty() {
            let mut wrote_header: HashSet<&str> = HashSet::new();
            for (series, value) in counters.values.iter() {
                if wrote_header.insert(series.metric.as_str()) {
                    push_metric_header(
                        &mut out,
                        &series.metric,
                        "Event counter derived from RuntimeEvent stream.",
                        "counter",
                    );
                }
                let labels: Vec<(&str, &str)> = series
                    .labels
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                push_metric_labeled(&mut out, &series.metric, &labels, *value as f64);
            }
        }

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; version=0.0.4")
            .body(RespBody::new(Bytes::from(out)))
            .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
    }
}
