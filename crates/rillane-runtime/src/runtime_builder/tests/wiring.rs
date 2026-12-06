//! Split from the runtime_builder tests module (>2000-line redline batch
//! 2026-12-05); tests moved verbatim. Shared fixtures live in
//! tests/mod.rs and reach every sub-file through `use super::*`.

use super::*;
#[test]
fn parse_mesh_target_supports_mesh_prefix_variants() {
    assert_eq!(
        RuntimeFlowRouter::parse_mesh_target("mesh.exit1"),
        Some("exit1")
    );
    assert_eq!(
        RuntimeFlowRouter::parse_mesh_target("mesh:exit1"),
        Some("exit1")
    );
    assert_eq!(RuntimeFlowRouter::parse_mesh_target("direct"), None);
}

// ---------- P0-4 §9.1/S5 build() wiring acceptance (criteria 1-4) ----------

/// T3 assembly pin (tun-dataplane.md §2.6/§2.7): Tun mode + virtualization on ->
/// build() lands TunIngress (injected into the ingress table alongside socks5), NetworkManager yields
/// (prevent two devices), UDP block must be built (shared connector for the TUN NAT face), Process rules derive
/// has_process_rules, api_bind enters the auto-bypass literal set; not enabled -> all defaults.
#[test]
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn t3_tun_mode_build_wiring() {
    let tun_platform_cfg = rillane_platform::network::NetworkConfig {
        mode: NetworkMode::Tun,
        tun: Some(rillane_platform::network::TunConfig {
            name: Some("rillaneT3".into()),
            ipv4_addr: Some("10.77.0.1".parse().unwrap()),
            ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
            ..Default::default()
        }),
        routing: Some(rillane_platform::network::RoutingConfig {
            enabled: true,
            ..Default::default()
        }),
        filtering: None,
        dns: None,
    };
    let mut cfg = s5_udp_config(false);
    cfg.routing.rules.push(RouteRule {
        name: "game".into(),
        matches: vec![MatchCondition::Process {
            values: vec!["cs2".into()],
        }],
        target: "direct".into(),
    });
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(tun_platform_cfg),
        ..RuntimeConfig::default()
    };
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(rc)
        .build()
        .expect("Tun mode build should succeed (device I/O belongs to start())");

    let tun = runtime
        .get_tun_ingress()
        .expect("TunIngress should be assembled");
    assert!(
        runtime.network_manager.is_none(),
        "NetworkManager yields in Tun mode"
    );
    assert!(
        runtime.udp_service.is_some(),
        "tun_enabled -> UDP block must be built (connector shared)"
    );
    assert!(runtime.ingress_endpoints.contains_key("tun"));
    assert!(
        runtime.ingress_endpoints.contains_key("in1"),
        "socks5 ingress coexists alongside TUN"
    );
    assert!(
        tun.config().has_process_rules,
        "Process rules should derive the attribution switch"
    );
    // Direct has no remote server; the sole literal is control.api_bind (127.0.0.1:0)
    let literals = &tun.config().auto_bypass_literals;
    assert_eq!(
        literals.len(),
        1,
        "api_bind half enters the set: {literals:?}"
    );
    assert!(literals[0].matches("127.0.0.1".parse().unwrap()));
    assert!(tun.config().auto_bypass_hosts.is_empty());

    // Virtualization not enabled -> all defaults (no TUN/NetworkManager built, UDP block follows global off)
    let plain = RuntimeBuilder::new(s5_udp_config(false))
        .build()
        .expect("build");
    assert!(plain.get_tun_ingress().is_none());
    assert!(plain.network_manager.is_none());
    assert!(plain.udp_service.is_none());
}

/// TUN-only startup (tun-dataplane.md "TUN-only standalone startup" follow-up):
/// empty ingress + network.mode=tun -> validate allows, TUN is the sole ingress;
/// non-Tun mode with empty ingress remains rejected.
#[test]
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn tun_only_config_builds_with_tun_as_sole_ingress() {
    let tun_platform_cfg = rillane_platform::network::NetworkConfig {
        mode: NetworkMode::Tun,
        tun: Some(rillane_platform::network::TunConfig {
            name: Some("rillaneT3".into()),
            ipv4_addr: Some("10.77.0.1".parse().unwrap()),
            ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
            ..Default::default()
        }),
        routing: Some(rillane_platform::network::RoutingConfig {
            enabled: true,
            ..Default::default()
        }),
        filtering: None,
        dns: None,
    };
    let mut cfg = s5_udp_config(false);
    cfg.ingress.clear();
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(tun_platform_cfg),
        ..RuntimeConfig::default()
    };
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(rc)
        .build()
        .expect("TUN-only build should succeed (device I/O belongs to start())");
    assert!(runtime.get_tun_ingress().is_some());
    assert!(
        runtime.ingress_endpoints.keys().all(|k| k == "tun"),
        "TUN should be the sole ingress: {:?}",
        runtime.ingress_endpoints.keys().collect::<Vec<_>>()
    );

    // Empty ingress without a network block remains rejected (exemption only for Tun mode)
    let mut plain = s5_udp_config(false);
    plain.ingress.clear();
    let err = RuntimeBuilder::new(plain)
        .build()
        .err()
        .expect("empty ingress in non-Tun mode should be rejected");
    assert!(
        err.to_string()
            .contains("at least one ingress must be configured"),
        "{err:#}"
    );
}

/// Outbound fwmark config wiring (networking.md §2 direct egress loopback escape half (1)):
/// `network.egress_fwmark: Some(m)` -> `set_egress_fwmark` takes effect at build
/// (read back via net_mark); absent None does not touch it (zero difference for existing configs, and parallel builds
/// in one process do not collide).
#[test]
fn egress_fwmark_config_wires_net_mark() {
    let _lk = mark_lock();
    let mut cfg = s5_udp_config(false);
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        transparent: None,
        sniff: None,
        mode: rillane_config::NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        dns: None,
        egress_fwmark: Some(0x5E45),
    });
    let _rt = RuntimeBuilder::new(cfg).build().expect("build");
    assert_eq!(
        rillane_core::net_mark::egress_fwmark(),
        0x5E45,
        "outbound fwmark should be set at build"
    );
    // Process-level singleton reset (prevent leaking into later tests)
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// Transparent takeover assembly pin (RIL-139): transparent mode + empty ingress -> build succeeds
/// (exempt from "at least one ingress" -- the takeover listener counts), injects ingress_endpoints["transparent"],
/// NetworkManager yields (routing face = takeover rules, not the RouteManager face).
#[test]
#[cfg(target_os = "linux")]
fn transparent_mode_builds_ingress_and_exempts_gate() {
    let _lk = mark_lock();
    let mut cfg = s5_udp_config(false);
    // Empty ordinary ingress: verify transparent mode exempts the ingress gate
    cfg.ingress = Vec::new();
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        mode: rillane_config::NetworkBlockMode::Transparent,
        transparent: Some(rillane_config::TransparentBlockConfig {
            mode: rillane_config::TransparentMode::Redirect,
            listen: "127.0.0.1:39200".to_string(),
            target: "direct".to_string(),
            intercept_ports: vec![],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
            udp: false,
        }),
        ..Default::default()
    });
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(rillane_platform::network::NetworkConfig {
            mode: NetworkMode::Transparent,
            tun: None,
            routing: None,
            filtering: None,
            dns: None,
        }),
        ..RuntimeConfig::default()
    };
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(rc)
        .build()
        .expect("transparent mode build should succeed (takeover listener counts as ingress)");
    assert!(
        runtime.ingress_endpoints.contains_key("transparent"),
        "transparent ingress should be injected into the ingress table"
    );
    assert!(
        runtime.network_manager.is_none(),
        "NetworkManager yields in transparent mode"
    );
    assert!(
        runtime.get_transparent_ingress().is_some(),
        "transparent ingress singleton should be assembled"
    );
    // Redirect mode without egress_fwmark auto-wires the escape mark
    // (process-global): reset so parallel tests observe the default
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// RIL-041 follow-up: transparent redirect without `network.egress_fwmark`
/// auto-wires the redirect escape mark onto the process's own outbound
/// sockets (the OUTPUT face excludes exactly that mark — without the pair
/// the router self-loops on OUTPUT, iStoreOS 24.10 evidence). Tproxy has
/// no OUTPUT face: no mark is set without explicit configuration.
#[test]
#[cfg(target_os = "linux")]
fn transparent_redirect_autowires_escape_mark() {
    let _lk = mark_lock();
    fn transparent_cfg(
        mode: rillane_config::TransparentMode,
        fwmark: Option<u32>,
    ) -> rillane_config::RillaneConfig {
        let mut cfg = s5_udp_config(false);
        cfg.ingress = Vec::new();
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            mode: rillane_config::NetworkBlockMode::Transparent,
            transparent: Some(rillane_config::TransparentBlockConfig {
                mode,
                listen: "127.0.0.1:39201".to_string(),
                target: "direct".to_string(),
                intercept_ports: vec![],
                rule_table: 100,
                rule_backend: Default::default(),
                route_by_rules: false,
                udp: false,
            }),
            egress_fwmark: fwmark,
            ..Default::default()
        });
        cfg
    }
    fn rc() -> RuntimeConfig {
        RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(rillane_platform::network::NetworkConfig {
                mode: NetworkMode::Transparent,
                tun: None,
                routing: None,
                filtering: None,
                dns: None,
            }),
            ..RuntimeConfig::default()
        }
    }

    // (1) redirect + absent -> default escape mark auto-wired
    let default_escape = rillane_platform::network::transparent::DEFAULT_ESCAPE_MARK;
    RuntimeBuilder::new(transparent_cfg(
        rillane_config::TransparentMode::Redirect,
        None,
    ))
    .with_runtime_config(rc())
    .build()
    .expect("redirect build");
    assert_eq!(
        rillane_core::net_mark::egress_fwmark(),
        default_escape,
        "absent egress_fwmark should auto-wire the redirect escape mark"
    );
    rillane_core::net_mark::set_egress_fwmark(0);

    // (2) tproxy + absent -> untouched (no OUTPUT face, zero difference)
    RuntimeBuilder::new(transparent_cfg(
        rillane_config::TransparentMode::Tproxy,
        None,
    ))
    .with_runtime_config(rc())
    .build()
    .expect("tproxy build");
    assert_eq!(
        rillane_core::net_mark::egress_fwmark(),
        0,
        "tproxy without configuration must not set any mark"
    );

    // (3) redirect + configured -> configured value wins
    RuntimeBuilder::new(transparent_cfg(
        rillane_config::TransparentMode::Redirect,
        Some(24133),
    ))
    .with_runtime_config(rc())
    .build()
    .expect("redirect build with explicit mark");
    assert_eq!(
        rillane_core::net_mark::egress_fwmark(),
        24133,
        "configured egress_fwmark wins over the auto-wired default"
    );
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// Transparent takeover fixed target must be declared (RIL-139): config validate only checks block shape,
/// egress declaration existence belongs to build -- an undeclared target is named and rejected.
#[test]
#[cfg(target_os = "linux")]
fn transparent_target_must_be_declared_egress() {
    let mut cfg = s5_udp_config(false);
    cfg.ingress = Vec::new();
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        mode: rillane_config::NetworkBlockMode::Transparent,
        transparent: Some(rillane_config::TransparentBlockConfig {
            mode: rillane_config::TransparentMode::Redirect,
            listen: "127.0.0.1:39200".to_string(),
            target: "nonexistent".to_string(),
            intercept_ports: vec![],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
            udp: false,
        }),
        ..Default::default()
    });
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(rillane_platform::network::NetworkConfig {
            mode: NetworkMode::Transparent,
            tun: None,
            routing: None,
            filtering: None,
            dns: None,
        }),
        ..RuntimeConfig::default()
    };
    let err = RuntimeBuilder::new(cfg)
        .with_runtime_config(rc)
        .build()
        .err()
        .expect("undeclared target should be rejected at build");
    assert!(
        format!("{err:#}").contains("nonexistent"),
        "error should name the undeclared target: {err:#}"
    );
}

/// Criterion 1: chain+udp both enabled + explicit plaintext allowed -> build succeeds; mesh-chain assembly lands
/// (both the UDP gate folded value and the §8 failure event channel are present -- assembly evidence that chain-decided UDP is reachable,
/// end-to-end round trip belongs to §10 T2/S6).
#[tokio::test]
async fn s5_chain_udp_build_wires_mesh_bridge_and_event_channel() {
    let runtime = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(s5_runtime_config(true, true))
        .build()
        .expect("chain+udp+explicit plaintext should build");
    assert!(
        runtime.mesh_udp_gate.is_some(),
        "chain+udp both enabled should assemble the UDP gate folded value"
    );
    assert!(
        runtime.chain_failure_tx.is_some(),
        "chain+udp both enabled should assemble the §8 failure event channel"
    );
}

/// Criterion 4: chain+udp without tls and without explicit plaintext allowed -> rejected at build (client bridge construction point),
/// the message contains the switch name.
#[tokio::test]
async fn s5_chain_udp_plaintext_gate_rejects_at_build() {
    let err = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(s5_runtime_config(true, false))
        .build()
        .err()
        .expect("tls=None without plaintext allowed should be rejected at build");
    assert!(
        format!("{err:#}").contains("RILLANE_MESH_UDP_ALLOW_PLAINTEXT"),
        "error should contain the switch name: {err:#}"
    );
}

/// Criterion 2: no chain -> equivalent to P0-3 (UDP block built normally, zero mesh wiring).
#[tokio::test]
async fn s5_udp_without_chain_matches_p03_wiring() {
    let runtime = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(s5_runtime_config(false, false))
        .build()
        .expect("udp build without chain should be equivalent to P0-3");
    assert!(runtime.mesh_udp_gate.is_none());
    assert!(runtime.chain_failure_tx.is_none());
}

/// Criterion 3: udp off -> zero difference (chain is TCP-only, gate and event channel are not assembled).
#[tokio::test]
async fn s5_chain_without_udp_is_unchanged() {
    let runtime = RuntimeBuilder::new(s5_udp_config(false))
        .with_runtime_config(s5_runtime_config(true, false))
        .build()
        .expect("chain build with udp off should be zero difference");
    assert!(runtime.mesh_udp_gate.is_none());
    assert!(runtime.chain_failure_tx.is_none());
}

// ---------- P2-8 M1 dns-partition.md §4-4 DNS service assembly ----------

/// network.dns block present (enabled) -> `get_dns_service()` Some and listen address =
/// config form; block absent -> None zero difference. Start/stop lifecycle and end-to-end queries belong to
/// dns_config.rs unit tests (the builder layer only pins the assembly face).
#[tokio::test]
async fn dns_block_builds_service_and_absent_is_none() {
    let present = {
        let mut cfg = s5_udp_config(true);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: Some(
                serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                    "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nlisten_port: 15353",
                )
                .expect("dns block should parse"),
            ),
        });
        cfg
    };
    let runtime = RuntimeBuilder::new(present)
        .with_runtime_config(s5_runtime_config(false, false))
        .build()
        .expect("dns block present should build");
    let svc = runtime
        .get_dns_service()
        .expect("dns block present should assemble DnsService");
    assert_eq!(
        svc.listen().to_string(),
        "127.0.0.1:15353",
        "listen address should carry config"
    );
    assert!(
        svc.stats_snapshot().total_queries == 0,
        "zero queries at assembly (no upstream dial)"
    );

    let runtime = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(s5_runtime_config(false, false))
        .build()
        .expect("no dns block should build");
    assert!(
        runtime.get_dns_service().is_none(),
        "block absent should be None (zero difference)"
    );
}

/// An enabled=false dns block -> assembly None (temporary offline semantics, dns-partition.md
/// §2.5 convention aligned with obfuscation).
#[tokio::test]
async fn dns_block_disabled_builds_none() {
    let mut cfg = s5_udp_config(true);
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        transparent: None,
        sniff: None,
        egress_fwmark: None,
        mode: rillane_config::NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        dns: Some(
            serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                "enabled: false\ndomestic: ['not-an-addr']",
            )
            .expect("half config should parse"),
        ),
    });
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(s5_runtime_config(false, false))
        .build()
        .expect("disabled half config should build with zero difference");
    assert!(
        runtime.get_dns_service().is_none(),
        "disabled state should be None"
    );
}

/// G1-10 M2 boundary guard: fake_ip enabled + TUN mode -> build rejects (TUN ingress
/// backfill unwired; fake addresses without reverse-map rewriting make egress unreachable -- explicitly reject at build rather than silently
/// dropping traffic). With virtualization off the same config assembles normally (socks5 ingress already has backfill).
#[test]
#[cfg(target_os = "linux")]
fn fake_ip_with_tun_mode_build_rejected() {
    let mk_cfg = || {
        let mut cfg = s5_udp_config(false);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: Some(
                serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                    "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nfake_ip: {}",
                )
                .expect("dns block should parse"),
            ),
        });
        cfg
    };
    let tun_platform_cfg = rillane_platform::network::NetworkConfig {
        mode: NetworkMode::Tun,
        tun: Some(rillane_platform::network::TunConfig {
            name: Some("rillaneFakeIp".into()),
            ..Default::default()
        }),
        routing: Some(rillane_platform::network::RoutingConfig {
            enabled: true,
            ..Default::default()
        }),
        filtering: None,
        dns: None,
    };
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(tun_platform_cfg),
        ..RuntimeConfig::default()
    };
    let err = RuntimeBuilder::new(mk_cfg())
        .with_runtime_config(rc)
        .build()
        .err()
        .expect("fake_ip + TUN should be rejected at build");
    assert!(
        err.to_string().contains("fake_ip"),
        "error should name fake_ip: {err:#}"
    );

    // Non-TUN (virtualization off) -> fake_ip assembles normally (pool table to DNS service + ingress face)
    let rc_off = RuntimeConfig {
        enable_network_virtualization: false,
        network_config: None,
        ..RuntimeConfig::default()
    };
    let runtime = RuntimeBuilder::new(mk_cfg())
        .with_runtime_config(rc_off)
        .build()
        .expect("fake_ip should assemble when not TUN");
    let svc = runtime
        .get_dns_service()
        .expect("DNS service should be present");
    assert!(svc.fake_ip().is_some(), "fake-ip pool should be assembled");
}

/// G2-15 hosts mapping: non-empty network.dns.hosts -> DnsHosts table assembled into the DNS service
/// (svc.hosts() exact lowercase hit returns the mapped address); absent -> zero assembly None; invalid value
/// rejected at build.
#[test]
fn hosts_mapping_wired_into_dns_service() {
    let mk_cfg = |dns_yaml: &str| {
        let mut cfg = s5_udp_config(false);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: Some(
                serde_yaml::from_str::<rillane_config::DnsBlockConfig>(dns_yaml)
                    .expect("dns block should parse"),
            ),
        });
        cfg
    };
    let mk_rc = || RuntimeConfig {
        enable_network_virtualization: false,
        network_config: None,
        ..RuntimeConfig::default()
    };

    // Mapping present: assembled and hit semantics correct (key lowercase normalization visible)
    let runtime = RuntimeBuilder::new(mk_cfg(
            "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nhosts:\n  \"a.test\": \"10.0.0.7\"\n  \"V6.Test\": \"::1\"",
        ))
        .with_runtime_config(mk_rc())
        .build()
        .expect("hosts mapping should be assembled");
    let hosts = runtime
        .get_dns_service()
        .expect("DNS service should be present")
        .hosts()
        .expect("hosts table should be assembled");
    assert_eq!(hosts.len(), 2);
    assert_eq!(
        hosts.lookup("a.test", true),
        Some(vec![std::net::IpAddr::from([10, 0, 0, 7])])
    );
    assert_eq!(
        hosts.lookup("v6.test", false),
        Some(vec![std::net::IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])])
    );
    assert_eq!(hosts.lookup("other.test", true), None);

    // Invalid value: rejected at build (error names dns.hosts)
    let err = RuntimeBuilder::new(mk_cfg(
        "trusted: ['1.1.1.1:53']\nhosts:\n  \"a.test\": \"bad\"",
    ))
    .with_runtime_config(mk_rc())
    .build()
    .err()
    .expect("invalid hosts value should be rejected at build");
    assert!(
        format!("{err:#}").contains("dns.hosts"),
        "error should name dns.hosts: {err:#}"
    );

    // Absent (no hosts key): zero assembly None (zero difference for existing configs)
    let runtime = RuntimeBuilder::new(mk_cfg("trusted: ['1.1.1.1:53']\ndefault_group: trusted"))
        .with_runtime_config(mk_rc())
        .build()
        .expect("absent should assemble");
    assert!(
        runtime
            .get_dns_service()
            .expect("DNS service should be present")
            .hosts()
            .is_none(),
        "no hosts key should mean zero assembly"
    );
}

/// G1-9 audit finding (2026-11-10) fix verification: the url-test periodic health-check task is wired into
/// start() -- previously `RoutingEngine::start_health_check_task` (rillane-routing
/// lib.rs:437) had no call site in the start() task section; although the probe handle was injected (runtime_builder
/// :199) it never health-checked, health/latency tables were always empty. After start, the first tick (interval first beat
/// is immediate) health-checks: an egress-less member gets Err via the probe handle -> marked unhealthy (previously always default
/// healthy true), no real probe traffic generated.
#[tokio::test]
async fn urltest_health_task_wired_into_start() {
    let mut cfg = s5_udp_config(false);
    cfg.routing = rillane_config::RoutingConfig {
        default_node: "direct".to_string(),
        scenarios: Vec::new(),
        groups: vec![rillane_config::PolicyGroup {
            name: "auto".to_string(),
            strategy: rillane_config::Strategy::Latency,
            members: vec![rillane_config::GroupMember::Node {
                name: "no-such-node".to_string(),
            }],
            slo: None,
            url_test: Some(rillane_config::UrlTestConfig {
                probe: "127.0.0.1:80".to_string(),
                path: "/generate_204".to_string(),
                interval_secs: 300,
                timeout_ms: 500,
            }),
        }],
        rules: vec![],
        ..Default::default()
    };
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_network_virtualization: false,
            network_config: None,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("url_test group should be assembled");
    let tasks = runtime.start().await.expect("start should succeed");

    // First tick runs immediately: an egress-less member is health-checked and marked unhealthy (previous bug: health table always empty
    // -- get_health_stats always (0,0)). Probe Err -> unhealthy: (healthy, total)
    // = (0,1), meaning the table is non-empty and that member is unhealthy.
    let mut marked = false;
    for _ in 0..100 {
        if runtime.router.get_health_stats() == (0, 1) {
            marked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
            marked,
            "url_test periodic health check should mark egress-less member unhealthy (health table no longer always empty)"
        );
    for t in tasks {
        t.abort();
    }
}

/// Build-time rejection: enabled block + both domestic references empty (no tun fallback) -> Err
/// with guidance (E1 face prechecked in build(), no startup with a broken config).
#[tokio::test]
async fn dns_block_referenced_empty_group_rejected_at_build() {
    let mut cfg = s5_udp_config(true);
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        transparent: None,
        sniff: None,
        egress_fwmark: None,
        mode: rillane_config::NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        dns: Some(
            serde_yaml::from_str::<rillane_config::DnsBlockConfig>("trusted: ['1.1.1.1:53']")
                .expect("dns block should parse"),
        ),
    });
    let err = RuntimeBuilder::new(cfg)
        .with_runtime_config(s5_runtime_config(false, false))
        .build()
        .err()
        .expect("default=domestic both empty should be rejected at build");
    assert!(
        format!("{err:#}").contains("tun.dns_servers"),
        "error should point to the fallback face: {err:#}"
    );
}

// ---------- P0-5 §10-S3 mesh face observation assembly ----------

/// Test 3: start() fills mesh_plane after spawn_udp (relay role + chain+udp+
/// explicit plaintext, listen 127.0.0.1:0) -> `get_mesh_udp_snapshot()` Some and all zero-traffic
/// fields zero; a client-only build (no face path, reusing the s5 helper) stays None, pinned here.
#[tokio::test]
async fn runtime_mesh_plane_backfilled_after_start() {
    // -- non-client role: data-plane listener + UDP face brought up -> OnceLock filled --
    let relay_rc = RuntimeConfig {
        enable_mesh: true,
        enable_chain: true,
        enable_hot_reload: false,
        mesh_config: Some(MeshConfig {
            node_id: "s3-relay".into(),
            role: "relay".into(),
            listen_address: "127.0.0.1:0".parse().unwrap(),
            allow_plaintext_data_plane: true, // TCP-face gate bypass (this test only checks UDP face filling)
            udp_allow_plaintext_data_plane: true,
            ..MeshConfig::default()
        }),
        ..RuntimeConfig::default()
    };
    let runtime = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(relay_rc)
        .build()
        .expect("chain+udp+explicit plaintext should build");
    assert!(
        runtime.get_udp_client_metrics().is_some(),
        "chain+udp bridge build should extract the client count (observation seam (3))"
    );
    assert_eq!(
        runtime.get_mesh_udp_snapshot(),
        None,
        "OnceLock not filled before start()"
    );
    let tasks = runtime.start().await.expect("start should succeed");
    let snap = runtime
        .get_mesh_udp_snapshot()
        .expect("mesh_plane should be filled after spawn_udp (observation seam (2))");
    assert_eq!(
        snap,
        UdpFaceSnapshot::default(),
        "zero-traffic face snapshot all zeros"
    );

    // -- client-only (s5 helper: role=client): no data-plane listener path -> always None --
    let client = RuntimeBuilder::new(s5_udp_config(true))
        .with_runtime_config(s5_runtime_config(true, true))
        .build()
        .expect("client-only should build");
    let client_tasks = client.start().await.expect("start should succeed");
    assert_eq!(
        client.get_mesh_udp_snapshot(),
        None,
        "client has no data-plane face (topology: only outbound relay)"
    );

    for t in tasks.iter().chain(client_tasks.iter()) {
        t.abort();
    }
}

// ---------- P0-3 UDP capability scan ----------

#[test]
fn build_egress_outputs_carries_vless_flow_and_reality() {
    // G1-6 (2026-11-10 decision changed to M1 rejection policy): flow/reality no longer voted negative at build,
    // config is kept with the connector, rejected by name at dial time -- a node with flow+REALITY must assemble
    // successfully (node-level failure does not drag down the whole subscription; url-test health check just marks it unhealthy).
    let mut with_g6 = vless_spec();
    if let EgressConfig::Vless { flow, reality, .. } = &mut with_g6 {
        *flow = Some("xtls-rprx-vision".to_string());
        *reality = Some(rillane_config::RealityConfig {
            public_key: "pbk-test".to_string(),
            short_id: Some("ab12".to_string()),
        });
    }
    let egress = vec![node("vl-g6", with_g6)];
    let (outputs, connectors) = build_egress_outputs(&egress, None, None)
        .expect("flow+reality should assemble (retained face)");
    assert!(outputs.contains_key("vl-g6"));
    assert_eq!(connectors.get("vl-g6").expect("connector").name(), "vless");

    // flow/reality absent assembles normally
    let egress = vec![node("vl-ok", vless_spec())];
    let (outputs, connectors) =
        build_egress_outputs(&egress, None, None).expect("no flow should assemble");
    assert!(outputs.contains_key("vl-ok"));
    assert_eq!(connectors.get("vl-ok").expect("connector").name(), "vless");
}

#[test]
fn udp_capability_scan_passes_when_all_reachable_are_capable() {
    // G0-4: vmess/vless/trojan (network=tcp) enter the capability table
    let egress = vec![
        node("direct-out", EgressConfig::Direct),
        node("ss-out", ss_spec()),
        node("vm-out", vmess_spec()),
        node("vl-out", vless_spec()),
        node("tj-out", trojan_spec()),
    ];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    let routing = RoutingConfig {
        default_node: "direct-out".into(),
        scenarios: Vec::new(),
        groups: vec![group(
            "g",
            &[
                ("ss-out", 1),
                ("direct-out", 1),
                ("vm-out", 1),
                ("vl-out", 1),
            ],
        )],
        rules: vec![rule("r1", "g"), rule("r2", "tj-out")],
        ..Default::default()
    };
    assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
    assert_eq!(connectors.len(), 5);
}

/// G0-5 UDP face (audit finding 2026-11-04): the reject egress registers as a UDP connector
/// (RejectUdpConnector), so a reachable reject node is no longer voted negative by scan_udp_capability
/// — ad/blacklist targets + udp.enabled no longer fail the whole build.
#[test]
fn udp_capability_scan_passes_with_reject_reachable() {
    let egress = vec![
        node("block-ads", EgressConfig::Reject),
        node("direct-out", EgressConfig::Direct),
    ];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    assert!(
        connectors.contains_key("block-ads"),
        "reject should register a connector"
    );
    let routing = RoutingConfig {
        default_node: "direct-out".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![rule("ads", "block-ads")],
        ..Default::default()
    };
    assert!(
        scan_udp_capability(&routing, &egress, &connectors).is_ok(),
        "reject target should not fail the UDP capability scan"
    );
}

#[test]
fn udp_capability_scan_fails_listing_offending_nodes_and_sources() {
    // default_node=vmess-ws (network=ws has no UDP face) + rule target points at
    // hy2-obfs (RIL-133: obfs voted negative -- salamander swaps the entire QUIC payload)
    let mut vmess_ws = vmess_spec();
    if let EgressConfig::Vmess { network, .. } = &mut vmess_ws {
        *network = "ws".into();
    }
    let egress = vec![
        node("vmess-ws", vmess_ws),
        node(
            "hy2-out",
            EgressConfig::Hysteria2 {
                server: "127.0.0.1".into(),
                port: 443,
                password: "x".into(),
                mport: None,
                obfs: Some("salamander".into()),
                obfs_param: Some("ob".into()),
                server_name: None,
                skip_cert_verify: false,
                alpn: None,
            },
        ),
    ];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    assert!(
        connectors.is_empty(),
        "vmess-ws/hy2-obfs produce no UDP connectors"
    );
    let routing = RoutingConfig {
        default_node: "vmess-ws".into(),
        scenarios: Vec::new(),
        groups: vec![group("g", &[("hy2-out", 1)])],
        rules: vec![rule("r1", "g")],
        ..Default::default()
    };
    let err = scan_udp_capability(&routing, &egress, &connectors)
        .expect_err("UDP-unreachable node should fail the build");
    let msg = format!("{err:#}");
    assert!(msg.contains("vmess-ws"), "should name vmess-ws: {msg}");
    assert!(
        msg.contains("default_node"),
        "should label the source default_node: {msg}"
    );
    assert!(msg.contains("hy2-out"), "should name hy2-out: {msg}");
    assert!(
        msg.contains("rule:r1") || msg.contains("group:g"),
        "should label the source: {msg}"
    );
}

/// RIL-133: hy2 with the basic combo (no obfs) produces a UDP connector (self-written datagram face),
/// and passes the scan as default_node
#[test]
fn udp_capability_scan_admits_plain_hysteria2() {
    let egress = vec![node(
        "hy2-out",
        EgressConfig::Hysteria2 {
            server: "127.0.0.1".into(),
            port: 443,
            password: "x".into(),
            mport: None,
            obfs: None,
            obfs_param: None,
            server_name: None,
            skip_cert_verify: false,
            alpn: None,
        },
    )];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    assert_eq!(
        connectors.len(),
        1,
        "basic hy2 should produce a UDP connector"
    );
    let routing = RoutingConfig {
        default_node: "hy2-out".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![],
        ..Default::default()
    };
    assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
}

#[test]
fn udp_capability_scan_skips_non_egress_targets() {
    // Rule target points at a mesh node (not an outbound node in this config) -> no error
    let egress = vec![node("ss-out", ss_spec())];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    let routing = RoutingConfig {
        default_node: "ss-out".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![rule("r1", "mesh.exit1")],
        ..Default::default()
    };
    assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
}

/// Regression: on a group cycle (g1->g2->g1) the BFS queue never empties; the old implementation hung build forever.
/// The visited set skips a group seen a second time, so scan must terminate.
#[test]
fn udp_capability_scan_terminates_on_group_cycle() {
    let egress = vec![node("direct-out", EgressConfig::Direct)];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    let g1 = PolicyGroup {
        name: "g1".into(),
        strategy: Strategy::Weighted,
        members: vec![GroupMember::Group { name: "g2".into() }],
        slo: None,
        url_test: None,
    };
    let g2 = PolicyGroup {
        name: "g2".into(),
        strategy: Strategy::Weighted,
        members: vec![GroupMember::Group { name: "g1".into() }],
        slo: None,
        url_test: None,
    };
    let routing = RoutingConfig {
        default_node: "g1".into(),
        scenarios: Vec::new(),
        groups: vec![g1, g2],
        rules: vec![],
        ..Default::default()
    };
    // A synchronous function in an infinite loop would hang the test -- thread + timeout reclamation decides termination.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = scan_udp_capability(&routing, &egress, &connectors);
        let _ = tx.send(r);
    });
    rx.recv_timeout(std::time::Duration::from_secs(2))
        .expect("scan_udp_capability on a group cycle must terminate, not hang")
        .expect("group cycle should scan normally (direct-out has UDP capability)");
}

/// G0-4: vmess/vless/trojan register UDP connectors only for network=tcp; ws/grpc/h2
/// and hysteria2 are silently skipped (the capability scan backstops with an error).
#[test]
fn udp_build_connectors_skips_unsupported_kinds() {
    let egress = vec![
        node("d", EgressConfig::Direct),
        node("v", vmess_spec()),
        node("vl", vless_spec()),
        node(
            "t",
            EgressConfig::Trojan {
                server: "127.0.0.1".into(),
                port: 443,
                password: "x".into(),
                network: "tcp".into(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        ),
    ];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    assert_eq!(
        connectors.len(),
        4,
        "direct/vmess/vless/trojan(tcp) all registered"
    );
    assert!(connectors.contains_key("d"));
    assert!(connectors.contains_key("v"));
    assert!(connectors.contains_key("vl"));
    assert!(connectors.contains_key("t"));

    // vmess with network=ws does not register (UDP face unimplemented)
    let mut vmess_ws = vmess_spec();
    if let EgressConfig::Vmess { network, .. } = &mut vmess_ws {
        *network = "ws".into();
    }
    let egress = vec![node("v-ws", vmess_ws)];
    let connectors = build_udp_connectors(&egress, None, None).unwrap();
    assert!(
        connectors.is_empty(),
        "vmess ws should have no UDP connector"
    );
}

// ---------- P0-5 §10-S2 runtime wiring ----------

#[test]
fn udp_session_config_mapping() {
    // Test 1: a pure function asserts every field (including lifetime None/Some states), preventing "field added but not wired"
    let mut cfg = UdpConfig {
        enabled: true,
        strict_udp_source: false,
        session_idle_secs: 300,
        mapping_idle_secs: 45,
        max_sessions: 128,
        sweep_interval_secs: 5,
        max_mappings: 64,
        session_lifetime_secs: None,
        downlink_queue_depth: 32,
        max_associates: 16,
    };
    let sc = udp_session_config(&cfg);
    assert_eq!(sc.session_idle, Duration::from_secs(300));
    assert_eq!(sc.mapping_idle, Duration::from_secs(45));
    assert_eq!(sc.sweep_interval, Duration::from_secs(5));
    assert_eq!(sc.max_sessions, 128);
    assert_eq!(sc.max_mappings, 64);
    assert_eq!(sc.session_max_lifetime, None);
    assert_eq!(sc.downlink_capacity, 32);

    cfg.session_lifetime_secs = Some(3600);
    assert_eq!(
        udp_session_config(&cfg).session_max_lifetime,
        Some(Duration::from_secs(3600))
    );

    // Absent config = all fields identical to UdpSessionConfig::default (S0 default alignment)
    let d = udp_session_config(&UdpConfig::default());
    let dd = rillane_core::udp::UdpSessionConfig::default();
    assert_eq!(d.session_idle, dd.session_idle);
    assert_eq!(d.mapping_idle, dd.mapping_idle);
    assert_eq!(d.sweep_interval, dd.sweep_interval);
    assert_eq!(d.max_sessions, dd.max_sessions);
    assert_eq!(d.max_mappings, dd.max_mappings);
    assert_eq!(d.session_max_lifetime, dd.session_max_lifetime);
    assert_eq!(d.downlink_capacity, dd.downlink_capacity);
}

#[tokio::test]
async fn per_ingress_override_disabled_entry_rejects_associate() {
    // Test 2: global on + socks5 explicit false -> that ingress gets 0x07; mixed (None inherits) is accepted
    let _guard = S2_BIND_GUARD.lock().await;
    let cfg = s2_config(
        UdpConfig {
            enabled: true,
            ..Default::default()
        },
        Some(false),
        None,
    );
    let socks = socks_bind(&cfg);
    let mixed = mixed_bind(&cfg);
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(s2_runtime_config())
        .build()
        .expect("global on + per-ingress override should build");
    assert!(runtime.get_udp_service().is_some());
    let tasks = runtime.start().await.expect("start should succeed");

    assert_eq!(
        associate_rep(&socks).await,
        0x07,
        "explicitly disabled ingress should return 0x07"
    );
    assert_eq!(
        associate_rep(&mixed).await,
        0x00,
        "the mixed ingress inheriting global on should be accepted"
    );
    for t in tasks {
        t.abort();
    }
}

#[tokio::test]
async fn per_ingress_override_true_enables_when_global_off() {
    // Test 3: global off + mixed explicit true -> that ingress is accepted; socks5 (None) returns 0x07.
    // Build-time WARN is not asserted (verdict and assembly are definitive); the UDP service is built due to the override.
    let _guard = S2_BIND_GUARD.lock().await;
    let cfg = s2_config(UdpConfig::default(), None, Some(true));
    let socks = socks_bind(&cfg);
    let mixed = mixed_bind(&cfg);
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(s2_runtime_config())
        .build()
        .expect("global off + explicit on override should build and build the UDP service");
    assert!(
        runtime.get_udp_service().is_some(),
        "per-ingress Some(true) should trigger UDP block construction"
    );
    let tasks = runtime.start().await.expect("start should succeed");

    assert_eq!(
        associate_rep(&mixed).await,
        0x00,
        "the explicitly enabled mixed ingress should be accepted"
    );
    assert_eq!(
        associate_rep(&socks).await,
        0x07,
        "the socks5 inheriting global (off) should return 0x07"
    );
    for t in tasks {
        t.abort();
    }
}

#[tokio::test]
async fn udp_disabled_all_ingress_closed() {
    // Test 4 (acceptance #4 build assertion half): global off with no override -> all ingresses 0x07, no UDP service
    let _guard = S2_BIND_GUARD.lock().await;
    let cfg = s2_config(UdpConfig::default(), None, None);
    let socks = socks_bind(&cfg);
    let mixed = mixed_bind(&cfg);
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(s2_runtime_config())
        .build()
        .expect("global off should build");
    assert!(
        runtime.get_udp_service().is_none(),
        "no UdpAssociateService should be built when UDP is fully off"
    );
    let tasks = runtime.start().await.expect("start should succeed");

    assert_eq!(associate_rep(&socks).await, 0x07);
    assert_eq!(associate_rep(&mixed).await, 0x07);
    for t in tasks {
        t.abort();
    }
}

// -----------------------------------------------------------------------
// P1-5 §4.1/§8.1 two assembly states + D-10 singleton (M3)
// -----------------------------------------------------------------------

/// §4.1: block present and enabled -> pool+factory singletons in place; getter handles are the same instances.
#[test]
fn egress_pool_enabled_builds_pool_and_factory_singletons() {
    let cfg = pool_assembly_config(Some(pool_block(
        "enabled: true\nmax_idle_per_key: 3\nmax_idle_global: 128\n",
    )));
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    let pool = runtime
        .get_transport_pool()
        .expect("pool should be in place");
    let factory = runtime
        .get_tls_factory()
        .expect("factory should be in place");
    let pool_again = runtime
        .get_transport_pool()
        .expect("pool should be in place");
    assert!(
        Arc::ptr_eq(&pool, &pool_again),
        "getter returns the same instance (D-10 singleton)"
    );
    // D-8 mapping + policy mounted on the pool
    assert_eq!(pool.policy().max_idle_per_key, 3);
    assert_eq!(pool.policy().max_idle_global, 128);
    drop(pool_again);

    // Pool borrowed-object keys are derived from the trojan outbound (this test only checks assembly; dialing belongs to connector tests)
    drop(pool);
    drop(factory);
}

/// D-9: block absent -> double None (no pool, no factory).
#[test]
fn egress_pool_absent_yields_none_handles() {
    let runtime = RuntimeBuilder::new(pool_assembly_config(None))
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");
    assert!(runtime.get_transport_pool().is_none());
    assert!(runtime.get_tls_factory().is_none());
}

/// §3.1 "block present takes effect, independent of enabled": enabled=false builds only the factory, not the pool.
#[test]
fn egress_pool_disabled_still_builds_factory() {
    let cfg = pool_assembly_config(Some(pool_block("enabled: false\n")));
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");
    assert!(
        runtime.get_transport_pool().is_none(),
        "disabled does not build pool"
    );
    assert!(
        runtime.get_tls_factory().is_some(),
        "the resumption half takes effect independently"
    );
}

/// D-10/§4.3: update_config reconnect assembly does not rebuild the pool (instance ptr asserted, warmth retained).
#[tokio::test]
async fn update_config_keeps_pool_singleton_alive() {
    let cfg = pool_assembly_config(Some(pool_block("enabled: true\n")));
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");
    let before = runtime
        .get_transport_pool()
        .expect("pool should be in place");

    let mut new_cfg = pool_assembly_config(Some(pool_block("enabled: true\n")));
    new_cfg.egress.push(EgressDescriptor {
        name: "tr2".to_string(),
        spec: EgressConfig::Trojan {
            server: "e2.example".to_string(),
            port: 443,
            password: "pw".to_string(),
            network: "tcp".to_string(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            tls: true,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        },
    });
    runtime.update_config(new_cfg).await.expect("update");

    let after = runtime
        .get_transport_pool()
        .expect("pool should be in place");
    assert!(
        Arc::ptr_eq(&before, &after),
        "pool singleton not rebuilt after hot update"
    );
    assert!(
        runtime.get_egress_connectors().contains_key("tr2"),
        "new outbound assembled"
    );
}

/// D-7 warm key derivation: trojan tcp/ws keys share the source with the connector's transport_key (tcp
/// SNI defaults back to server, ws SNI belongs to the first Host value), http-tls primary key, vless ws
/// dual keys; plaintext/irrelevant egresses produce no keys; same keys across entries deduped.
#[test]
fn derive_tls_warm_keys_matches_connector_keys() {
    let egress = vec![
        EgressDescriptor {
            name: "tr".to_string(),
            spec: EgressConfig::Trojan {
                server: "e.example".to_string(),
                port: 443,
                password: "pw".to_string(),
                network: "tcp".to_string(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: Some("sni.example".to_string()),
                alpn: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "tr-nosni".to_string(),
            spec: EgressConfig::Trojan {
                server: "t.example".to_string(),
                port: 443,
                password: "pw".to_string(),
                network: "tcp".to_string(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "trws".to_string(),
            spec: EgressConfig::Trojan {
                server: "ws.example".to_string(),
                port: 443,
                password: "pw".to_string(),
                network: "ws".to_string(),
                path: Some("/ray".to_string()),
                host: Some(vec!["cdn.example".to_string()]),
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "vlws".to_string(),
            spec: EgressConfig::Vless {
                server: "w.example".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                flow: None,
                reality: None,
                network: "ws".to_string(),
                path: Some("/ws".to_string()),
                host: Some(vec!["cdn.example".to_string()]),
                grpc_service_name: None,
                grpc_reuse: None,
                xhttp_mode: None,
                packet_encoding: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "plain".to_string(),
            spec: EgressConfig::Http {
                server: "p.example".to_string(),
                port: 8080,
                username: None,
                password: None,
                tls: false,
                skip_cert_verify: false,
                sni: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        },
    ];
    let keys = derive_tls_warm_keys(&egress).expect("REASON");
    assert_eq!(
            keys.len(),
            5,
            "trojan tcp×2 (explicit sni / default fallback server) + trojan ws key + vless tcp/ws dual keys"
        );
    assert!(
        keys.contains(&TransportKey::tls(
            "e.example",
            443,
            Some("sni.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "trojan keys share the source with forward_pooled"
    );
    assert!(
            keys.contains(&TransportKey::tls(
                "t.example",
                443,
                Some("t.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "trojan tcp sni defaults back to server (borrowed key always Some, bare None key never intersects)"
        );
    assert!(
        keys.contains(&TransportKey::tls(
            "ws.example",
            443,
            Some("cdn.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "trojan ws key (actual SNI = sni ∥ first Host value ∥ server)"
    );
    assert!(
        keys.contains(&TransportKey::tls(
            "w.example",
            443,
            Some("w.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "vless tcp primary key (sni defaults to server)"
    );
    assert!(
        keys.contains(&TransportKey::tls(
            "w.example",
            443,
            Some("cdn.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "vless ws branch key (actual SNI = first host value)"
    );

    // Dedup same keys across multiple egress entries
    let dup = vec![
        egress[0].clone(),
        EgressDescriptor {
            name: "tr-again".to_string(),
            spec: egress[0].spec.clone(),
        },
    ];
    assert_eq!(
        derive_tls_warm_keys(&dup).expect("REASON").len(),
        1,
        "same key across entries deduped"
    );
}

/// P2-2 §7-3: mesh->routing quality bridge aggregation -- node p95 takes the worst adjacent hop
/// (max), loss aggregates as Σerrors/Σconnections across links, zero connections recorded as 0.0;
/// nodes without RTT samples are not produced (D-3 only feeds real data).
#[test]
fn aggregate_link_quality_worst_hop_and_loss() {
    let registry = MeshRegistry::new();
    let link = |source: &str, target: &str, latency_ms: u32| rillane_mesh::LinkState {
        source: source.into(),
        target: target.into(),
        latency_ms,
        bandwidth_mbps: 100,
        packet_loss_rate: 0.0,
        last_updated: std::time::Instant::now(),
    };
    registry
        .update_link_state(link("client1", "relay1", 10))
        .unwrap();
    registry
        .update_link_state(link("relay1", "exit1", 80))
        .unwrap();
    registry
        .update_link_state(link("client1", "exit1", 30))
        .unwrap();
    registry.record_link_connection(&"relay1".to_string(), &"exit1".to_string());
    registry.record_link_connection(&"relay1".to_string(), &"exit1".to_string());
    registry.record_link_error(&"relay1".to_string(), &"exit1".to_string());

    let rows = aggregate_link_quality(&registry);
    let by_node: HashMap<String, (u32, f64)> =
        rows.into_iter().map(|(n, p, l)| (n, (p, l))).collect();

    // relay1 adjacent link p95 = max(10, 80) = 80 (worst hop), loss = 1/2
    assert_eq!(by_node.get("relay1"), Some(&(80, 0.5)));
    // client1 adjacent link p95 = max(10, 30) = 30, no connection sample -> loss 0.0
    assert_eq!(by_node.get("client1"), Some(&(30, 0.0)));
    // exit1 adjacent link p95 = max(80, 30) = 80, loss = 1/2 (links recorded on both endpoint nodes)
    assert_eq!(by_node.get("exit1"), Some(&(80, 0.5)));
    // nodes not appearing are not produced
    assert_eq!(by_node.len(), 3);
}
