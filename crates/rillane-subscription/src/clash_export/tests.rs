//! Split from clash_export.rs (>2000-line redline batch 2026-12-05); items
//! moved verbatim, no behavior or API change (mod.rs glob re-exports keep
//! paths).

use super::*;
use crate::clash::{ClashConverter, ClashRule};
use rillane_config::{
    EgressDescriptor, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, Strategy,
};

fn sample_config() -> ProjectConfig {
    ProjectConfig {
            egress: vec![
                EgressDescriptor {
                    name: "direct-out".into(),
                    spec: EgressConfig::Direct,
                },
                EgressDescriptor {
                    name: "vm".into(),
                    spec: EgressConfig::Vmess {
                        server: "vm.example.com".into(),
                        port: 443,
                        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                        alter_id: 0,
                        security: "auto".into(),
                        network: "ws".into(),
                        path: Some("/ray".into()),
                        host: Some(vec!["cdn.example.com".into()]),
                        grpc_service_name: None,
                        grpc_reuse: None,
                        tls: true,
                        skip_cert_verify: false,
                        sni: Some("sni.example.com".into()),
                        alpn: Some(vec!["h2".into(), "http/1.1".into()]),
                        tls_fingerprint: None,
                    },
                },
                EgressDescriptor {
                    name: "ss".into(),
                    spec: EgressConfig::Shadowsocks {
                        server: "ss.example.com".into(),
                        port: 8388,
                        method: "aes-256-gcm".into(),
                        password: "pass-ss".into(),
                        plugin: None,
                        plugin_opts: None,
                    },
                },
                EgressDescriptor {
                    name: "hy2".into(),
                    spec: EgressConfig::Hysteria2 {
                        server: "hy.example.com".into(),
                        port: 36712,
                        password: "pass-hy2".into(),
                        mport: Some("36712-36720".into()),
                        obfs: Some("salamander".into()),
                        obfs_param: Some("obfs-pass".into()),
                        server_name: Some("hy-sni.example.com".into()),
                        skip_cert_verify: true,
                        alpn: None,
                    },
                },
                EgressDescriptor {
                    name: "wg".into(),
                    spec: EgressConfig::Wireguard {
                        endpoint: "wg.example.com:51820".into(),
                        private_key: "priv".into(),
                        public_key: "pub".into(),
                        address: "10.7.0.2/32".into(),
                        allowed_ips: Some(vec!["0.0.0.0/0".into()]),
                        preshared_key: None,
                        persistent_keepalive: Some(25),
                        listen_port: None,
                        mtu: Some(1420),
                        dns: None,
                    },
                },
            ],
            routing: RoutingConfig {
                default_node: "direct-out".into(),
                scenarios: Vec::new(),
                groups: vec![PolicyGroup {
                    name: "auto".into(),
                    strategy: Strategy::Latency,
                    members: vec![
                        GroupMember::Node { name: "vm".into() },
                        GroupMember::Node {
                            name: "direct-out".into(),
                        },
                    ],
                    slo: None,
                    url_test: None,
                }],
                rules: vec![
                    RouteRule {
                        name: "cn-direct".into(),
                        matches: vec![MatchCondition::DomainSuffix {
                            values: vec!["example.cn".into()],
                        }],
                        target: "direct-out".into(),
                    },
                    RouteRule {
                        name: "multi-cond".into(),
                        matches: vec![
                            MatchCondition::DomainSuffix {
                                values: vec!["a.com".into()],
                            },
                            MatchCondition::Port { values: vec![443] },
                        ],
                        target: "vm".into(),
                    },
                ],
                geoip_db: None,
                geosite_db: None,
                ..RoutingConfig::default()
            },
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        }
}

/// RIL-015 export face: Process / ProcessPath write back PROCESS-NAME /
/// PROCESS-PATH respectively; the two semantics are never mixed.
#[test]
fn process_conditions_export_distinct_kinds() {
    let cond = MatchCondition::Process {
        values: vec!["game.exe".to_string()],
    };
    let mut rules = Vec::new();
    let mut skipped = Vec::new();
    condition_to_rules(&cond, "PROXY", &mut rules, &mut skipped);
    assert_eq!(rules, vec!["PROCESS-NAME,game.exe,PROXY"]);
    assert!(skipped.is_empty());

    let cond = MatchCondition::ProcessPath {
        values: vec!["/usr/bin/firefox".to_string()],
    };
    let mut rules = Vec::new();
    condition_to_rules(&cond, "PROXY", &mut rules, &mut skipped);
    assert_eq!(rules, vec!["PROCESS-PATH,/usr/bin/firefox,PROXY"]);
}

/// Full-type mapping + groups + rules + MATCH + DIRECT mapping, asserted item by item
#[test]
fn export_maps_proxies_groups_rules() {
    let (yaml, report) = ClashExporter.export(&sample_config()).unwrap();
    // export face: direct produces no proxy; vm/ss/hy2/wg four exported
    assert_eq!(report.exported_proxies, vec!["vm", "ss", "hy2", "wg"]);
    assert!(report.exported_groups == vec!["auto"]);
    assert_eq!(
        report.exported_rules, 1,
        "only the single-condition rule counts after the multi-condition rule is skipped"
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.contains("multi-cond") && s.contains("AND")),
        "multi-condition rule should be logged: {:?}",
        report.skipped
    );
    // MATCH lands on default_node (direct-out → DIRECT)
    assert!(yaml.contains("MATCH,DIRECT"), "{yaml}");
    // single-condition rule expanded per value + target direct mapping
    assert!(yaml.contains("DOMAIN-SUFFIX,example.cn,DIRECT"), "{yaml}");
    // vmess key shape (kebab/alterId/servername) and the ws-opts block
    assert!(
        yaml.contains("type: vmess") && yaml.contains("alterId: 0"),
        "{yaml}"
    );
    assert!(yaml.contains("servername: sni.example.com"), "{yaml}");
    assert!(
        yaml.contains("ws-opts:") && yaml.contains("path: /ray"),
        "{yaml}"
    );
    assert!(yaml.contains("Host: cdn.example.com"), "{yaml}");
    // hy2 mport→ports, obfs-param→obfs-password, skip-cert-verify kebab
    assert!(yaml.contains("ports: 36712-36720"), "{yaml}");
    assert!(yaml.contains("obfs-password: obfs-pass"), "{yaml}");
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    // wireguard key shape and endpoint split
    assert!(
        yaml.contains("type: wireguard") && yaml.contains("private-key: priv"),
        "{yaml}"
    );
    assert!(
        yaml.contains("server: wg.example.com") && yaml.contains("port: 51820"),
        "{yaml}"
    );
    assert!(yaml.contains("persistent-keepalive: 25"), "{yaml}");
    // group: Latency → url-test + probe URL + direct member maps to DIRECT
    assert!(yaml.contains("type: url-test"), "{yaml}");
    assert!(yaml.contains("generate_204"), "{yaml}");
    assert!(yaml.contains("- DIRECT"), "{yaml}");
}

/// Read-back reconciliation: the exported YAML parses fully via the existing
/// ClashConverter.parse; proxies/groups/rules counts match the export report
/// (real round-trip evidence)
#[test]
fn exported_yaml_reparses_via_clash_converter() {
    let (yaml, report) = ClashExporter.export(&sample_config()).unwrap();
    let parsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export should be parseable by the import side");
    assert_eq!(parsed.proxies.len(), report.exported_proxies.len());
    assert_eq!(parsed.proxy_groups.len(), report.exported_groups.len());
    assert_eq!(parsed.rules.len(), report.exported_rules + 1); // + MATCH
}

/// ShadowQUIC export round trip (RIL-118): the key shape lands in the mihomo schema
/// (kebab canonical keys congestion-controller / zero-rtt / udp-over-stream), and the
/// exported YAML re-parses via ClashConverter back to equal ShadowQuic IR fields
/// (real round-trip evidence — the default face writes no key: sni falls back to
/// server, alpn defaults to h3, zero-rtt/udp-over-stream false)
#[test]
fn shadowquic_export_roundtrips_via_reparse() {
    let cfg = ProjectConfig {
            egress: vec![
                EgressDescriptor {
                    name: "sq-rt".into(),
                    spec: EgressConfig::ShadowQuic {
                        server: "sq.example.com".into(),
                        port: 443,
                        username: "u".into(),
                        password: "pw".into(),
                        server_name: Some("camo.example.com".into()),
                        alpn: Some(vec!["h3".into()]),
                        congestion_controller: Some("new-reno".into()),
                        zero_rtt: Some(true),
                        udp_over_stream: Some(true),
                    },
                },
                EgressDescriptor {
                    name: "sq-def".into(),
                    spec: EgressConfig::ShadowQuic {
                        server: "sq2.example.com".into(),
                        port: 8443,
                        username: "u2".into(),
                        password: "pw2".into(),
                        server_name: None,
                        alpn: None,
                        congestion_controller: None,
                        zero_rtt: None,
                        udp_over_stream: None,
                    },
                },
            ],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(report.exported_proxies, vec!["sq-rt", "sq-def"], "{yaml}");
    // explicit-face key shape
    assert!(yaml.contains("type: shadowquic"), "{yaml}");
    assert!(yaml.contains("congestion-controller: new-reno"), "{yaml}");
    assert!(yaml.contains("zero-rtt: true"), "{yaml}");
    assert!(yaml.contains("udp-over-stream: true"), "{yaml}");
    assert!(yaml.contains("sni: camo.example.com"), "{yaml}");
    // default face writes no key (the sq2 segment has no sni/zero-rtt/udp-over-stream)
    let sq2 = yaml.split("name: sq-def").nth(1).expect("sq2 segment");
    assert!(
        !sq2.contains("sni:"),
        "default sni falls back to server, no key written: {sq2}"
    );
    assert!(!sq2.contains("zero-rtt"), "{sq2}");
    assert!(!sq2.contains("udp-over-stream"), "{sq2}");
    assert!(!sq2.contains("congestion-controller"), "{sq2}");

    // re-parse back to IR: field equality (real round trip)
    let parsed = ClashConverter::new().parse(&yaml).unwrap();
    let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
    let by_name = |n: &str| {
        rillane
            .egress
            .iter()
            .find(|e| e.name == n)
            .unwrap_or_else(|| panic!("egress {n} missing"))
            .spec
            .clone()
    };
    let expected = by_name("sq-rt");
    assert_eq!(
        expected,
        EgressConfig::ShadowQuic {
            server: "sq.example.com".into(),
            port: 443,
            username: "u".into(),
            password: "pw".into(),
            server_name: Some("camo.example.com".into()),
            alpn: Some(vec!["h3".into()]),
            congestion_controller: Some("new-reno".into()),
            zero_rtt: Some(true),
            udp_over_stream: Some(true),
        },
        "sq-rt round-trip equality"
    );
    let expected_def = by_name("sq-def");
    assert_eq!(
        expected_def,
        EgressConfig::ShadowQuic {
            server: "sq2.example.com".into(),
            port: 8443,
            username: "u2".into(),
            password: "pw2".into(),
            server_name: None,
            alpn: None,
            congestion_controller: None,
            zero_rtt: None,
            udp_over_stream: None,
        },
        "sq-def default-face round-trip equality"
    );
}

/// Mieru export round trip (RIL-116): the key shape lands in the mihomo mieru schema
/// (transport explicit "tcp" — this repo only ships the TCP carrier), and the exported
/// YAML re-parses via ClashConverter back to equal Mieru IR fields (real round-trip
/// evidence — multiplexing/udp reuse and the UDP carrier face are not shipped,
/// defaults write no key)
#[test]
fn mieru_export_roundtrips_via_reparse() {
    let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "mi-rt".into(),
                spec: EgressConfig::Mieru {
                    server: "mi.example.com".into(),
                    port: 23420,
                    username: "u".into(),
                    password: "pw".into(),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(report.exported_proxies, vec!["mi-rt"], "{yaml}");
    assert!(yaml.contains("type: mieru"), "{yaml}");
    assert!(yaml.contains("transport: tcp"), "{yaml}");
    assert!(
        !yaml.contains("multiplexing"),
        "reuse face not shipped, no key written: {yaml}"
    );
    assert!(
        !yaml.contains("udp"),
        "UDP carrier not shipped, no key written: {yaml}"
    );

    // re-parse back to IR: field equality (real round trip)
    let parsed = ClashConverter::new().parse(&yaml).unwrap();
    let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
    assert_eq!(
        rillane.egress[0].spec,
        EgressConfig::Mieru {
            server: "mi.example.com".into(),
            port: 23420,
            username: "u".into(),
            password: "pw".into(),
        },
        "mi-rt round-trip equality"
    );
}

/// TrustTunnel export round trip (RIL-119): the key shape lands in the mihomo
/// trusttunnel schema (SNI/skip-cert-verify/client-fingerprint written at present
/// values; quic/name-cert-verify/the three reuse keys write no key by default), and
/// the exported YAML re-parses via ClashConverter back to equal TrustTunnel IR fields
/// (real round-trip evidence — with the named import rejections of explicit quic:
/// true and name-cert-verify: false as corroboration)
#[test]
fn trusttunnel_export_roundtrips_via_reparse() {
    let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "tt-rt".into(),
                spec: EgressConfig::TrustTunnel {
                    server: "tt.example.com".into(),
                    port: 443,
                    username: "u".into(),
                    password: "pw".into(),
                    sni: Some("camo.example.com".into()),
                    skip_cert_verify: true,
                    tls_fingerprint: Some("chrome".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(report.exported_proxies, vec!["tt-rt"], "{yaml}");
    assert!(yaml.contains("type: trusttunnel"), "{yaml}");
    assert!(yaml.contains("sni: camo.example.com"), "{yaml}");
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    assert!(yaml.contains("client-fingerprint: chrome"), "{yaml}");
    assert!(
        !yaml.contains("quic"),
        "QUIC carrier not shipped, no key written: {yaml}"
    );
    assert!(
        !yaml.contains("name-cert-verify"),
        "cert verification always on (default same shape), no key written: {yaml}"
    );
    assert!(
        !yaml.contains("max-connections"),
        "reuse face is single connection per flow (default same shape), no key written: {yaml}"
    );

    // re-parse back to IR: field equality (real round trip)
    let parsed = ClashConverter::new().parse(&yaml).unwrap();
    let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
    assert_eq!(
        rillane.egress[0].spec,
        EgressConfig::TrustTunnel {
            server: "tt.example.com".into(),
            port: 443,
            username: "u".into(),
            password: "pw".into(),
            sni: Some("camo.example.com".into()),
            skip_cert_verify: true,
            tls_fingerprint: Some("chrome".into()),
        },
        "tt-rt round-trip equality"
    );
}

/// TrustTunnel import boundary (RIL-119): quic: true (H3/QUIC carrier) and
/// name-cert-verify: false (degraded, no verification) are named-rejected on
/// import; alpn without h2 is named-rejected (the spec pins h2)
#[test]
fn trusttunnel_import_boundary_named_rejects() {
    let base = |extra: &str| {
        format!(
                "proxies:\n  - name: tt\n    type: trusttunnel\n    server: tt.example.com\n    port: 443\n    username: u\n    password: pw\n{extra}proxy-groups: []\nrules: []\n"
            )
    };
    for (yaml, needle) in [
        (base("    quic: true\n"), "quic"),
        (base("    name-cert-verify: false\n"), "name-cert-verify"),
        (base("    alpn:\n      - h3\n"), "alpn"),
    ] {
        let err = ClashConverter::new()
            .convert_to_rillane(&ClashConverter::new().parse(&yaml).unwrap())
            .expect_err(needle);
        assert!(
            format!("{err:#}").contains(needle),
            "named rejection should contain {needle}: {err:#}"
        );
    }
    // defaults (quic/name-cert-verify/alpn all default) and udp: true both pass through
    let ok = base("    udp: true\n");
    let rillane = ClashConverter::new()
        .convert_to_rillane(&ClashConverter::new().parse(&ok).unwrap())
        .expect("udp: true default face passes through");
    assert_eq!(
        rillane.egress[0].spec,
        EgressConfig::TrustTunnel {
            server: "tt.example.com".into(),
            port: 443,
            username: "u".into(),
            password: "pw".into(),
            sni: None,
            skip_cert_verify: false,
            tls_fingerprint: None,
        },
        "default face passes through"
    );
}

/// G0-2 domain regex export round trip: `DomainRegex` condition → `DOMAIN-REGEX`
/// rule string, and the exported YAML re-parses via ClashConverter back to the
/// `DomainRegex` variant (export → reparse real round-trip evidence).
#[test]
fn domain_regex_roundtrips_via_export_and_reparse() {
    let mut cfg = sample_config();
    cfg.routing.rules = vec![RouteRule {
        name: "ads-regex".into(),
        matches: vec![MatchCondition::DomainRegex {
            patterns: vec![r"^ad\d+\.".into()],
        }],
        target: "vm".into(),
    }];
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert!(
        yaml.contains(r"DOMAIN-REGEX,^ad\d+\.,vm"),
        "DOMAIN-REGEX rule should be exported: {yaml}"
    );
    assert_eq!(report.exported_rules, 1);

    // rule strings produced by the export face should re-parse on the import side
    // as DomainRegex
    let parsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export should be parseable by the import side");
    let regex_rule = parsed
        .rules
        .iter()
        .find(|r| matches!(r, ClashRule::DomainRegex { .. }))
        .expect("a DomainRegex rule should exist");
    match regex_rule {
        ClashRule::DomainRegex { patterns, .. } => {
            assert_eq!(patterns, &vec![r"^ad\d+\.".to_string()]);
        }
        other => panic!("should be DomainRegex: {other:?}"),
    }
}

/// Audit finding 2026-11-04: `^ad{1,3}\.com$` is a legal regex but contains commas;
/// exported as `DOMAIN-REGEX,^ad{1,3}\.com$,vm` the import side field-splits on
/// commas, truncating the regex and turning the target into `3}\.com$`. Regression:
/// comma-containing patterns produce no corrupted rules; the whole entry is logged
/// into skipped (the caller can present it) and no DOMAIN-REGEX line gets field-split
/// by the import side.
#[test]
fn domain_regex_containing_comma_is_reported_not_corrupted() {
    let mut cfg = sample_config();
    cfg.routing.rules = vec![RouteRule {
        name: "comma-regex".into(),
        matches: vec![MatchCondition::DomainRegex {
            patterns: vec![r"^ad{1,3}\.com$".into()],
        }],
        target: "vm".into(),
    }];
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(
        report.exported_rules, 0,
        "comma-containing regex should not be exported"
    );
    assert!(
        report.skipped.iter().any(|s| s.contains(
            "regex contains a comma; Clash rule string field-splitting cannot round-trip"
        )),
        "skip reason should be logged: {:?}",
        report.skipped
    );
    assert!(
        !yaml.contains("DOMAIN-REGEX"),
        "must not produce a rule string the import side would field-split: {yaml}"
    );
}

/// G0-2 regression: `DomainFull`/`GeoSite` export as Clash `DOMAIN`/
/// `GEOSITE` lines and re-parse on the import side into the corresponding conditions
/// (exact-domain/site-category semantics preserved, no longer degraded to a suffix
/// superset or skipped).
#[test]
fn domain_full_and_geosite_roundtrip() {
    let mut cfg = sample_config();
    cfg.routing.rules = vec![
        RouteRule {
            name: "exact".into(),
            matches: vec![MatchCondition::DomainFull {
                values: vec!["exact.org".into()],
            }],
            target: "vm".into(),
        },
        RouteRule {
            name: "sites".into(),
            matches: vec![MatchCondition::GeoSite {
                category: "cn".into(),
            }],
            target: "direct-out".into(),
        },
    ];
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(report.exported_rules, 2, "{:?}", report.skipped);
    assert!(yaml.contains("DOMAIN,exact.org,vm"), "{yaml}");
    assert!(yaml.contains("GEOSITE,cn,DIRECT"), "{yaml}");

    let parsed = ClashConverter::new().parse(&yaml).unwrap_or_else(|e| {
        panic!("exported YAML should be parseable by the import side: {e:#}\n{yaml}")
    });
    assert!(parsed
            .rules
            .iter()
            .any(|rule| matches!(rule, ClashRule::Domain { domains, .. } if domains == &vec!["exact.org".to_string()])));
    assert!(parsed.rules.iter().any(
        |rule| matches!(rule, ClashRule::Geosite { country_code, .. } if country_code == "cn")
    ));
}

/// Audit finding 2026-11-05: when a comma-containing regex was skipped whole,
/// clash_export still took the `rules.len()==before` branch and added a misleading
/// "Any/Not logical conditions not exported to Clash yet" entry; the same rule was
/// logged twice with a false second reason. Regression: when the skip reason already
/// carries a concrete explanation, the generic Any/Not reason is no longer added
/// (single log entry).
#[test]
fn comma_regex_rule_not_also_reported_as_any_not() {
    let mut cfg = sample_config();
    cfg.routing.rules = vec![RouteRule {
        name: "comma-regex".into(),
        matches: vec![MatchCondition::DomainRegex {
            patterns: vec![r"^ad{1,3}\.com$".into()],
        }],
        target: "vm".into(),
    }];
    let (_, report) = ClashExporter.export(&cfg).unwrap();
    let comma_notes: Vec<&String> = report
        .skipped
        .iter()
        .filter(|s| {
            s.contains(
                "regex contains a comma; Clash rule string field-splitting cannot round-trip",
            )
        })
        .collect();
    assert_eq!(
        comma_notes.len(),
        1,
        "comma-containing regex should log one concrete skip reason"
    );
    assert!(
        !report
            .skipped
            .iter()
            .any(|s| s.contains("Any/Not logical conditions not exported to Clash yet")),
        "the misleading generic Any/Not reason must not be added: {:?}",
        report.skipped
    );
}

/// Group strategy mapping policy: Fixed→select, ConsistentHash→consistent-hashing,
/// Weighted→round-robin (degradation logged)
#[test]
fn strategy_mapping_and_degrade_notes() {
    assert!(matches!(
        group_type(&Strategy::Fixed),
        ClashProxyGroupType::Select
    ));
    assert_eq!(
        load_balance_strategy(&Strategy::ConsistentHash).as_deref(),
        Some("consistent-hashing")
    );
    assert_eq!(
        load_balance_strategy(&Strategy::Weighted).as_deref(),
        Some("round-robin")
    );
    assert!(group_type(&Strategy::Latency) == ClashProxyGroupType::UrlTest);

    let mut cfg = sample_config();
    cfg.routing.groups[0].strategy = Strategy::Weighted;
    cfg.routing.rules.clear();
    let (_, report) = ClashExporter.export(&cfg).unwrap();
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.contains("group auto") && s.contains("Weighted")),
        "Weighted degradation should be logged (member weight face): {:?}",
        report.skipped
    );
}

/// Multi-egress negative shape: an invalid endpoint is logged and no proxy is
/// produced; vmess ws without host does not blow up
#[test]
fn export_rejects_bad_endpoint_and_tolerates_missing_host() {
    let mut cfg = sample_config();
    if let EgressConfig::Wireguard { endpoint, .. } = &mut cfg.egress[4].spec {
        *endpoint = "no-port-here".into();
    }
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.contains("wg") && s.contains("endpoint")),
        "invalid endpoint should be logged: {:?}",
        report.skipped
    );
    assert!(!yaml.contains("type: wireguard"));

    let mut cfg = sample_config();
    if let EgressConfig::Vmess { host, network, .. } = &mut cfg.egress[1].spec {
        *host = None;
        *network = "ws".into();
    }
    let (yaml, _) = ClashExporter.export(&cfg).unwrap();
    assert!(
        yaml.contains("path: /ray") && !yaml.contains("Host:"),
        "{yaml}"
    );
}

/// grpc node export: grpc-opts.grpc-service-name lands as a key inside the block;
/// ws-opts is not produced
#[test]
fn grpc_opts_exported_for_grpc_network() {
    let mut cfg = sample_config();
    if let EgressConfig::Vmess {
        network,
        path,
        grpc_service_name,
        ..
    } = &mut cfg.egress[1].spec
    {
        *network = "grpc".into();
        *path = None;
        *grpc_service_name = Some("GunService".into());
    }
    let (yaml, _) = ClashExporter.export(&cfg).unwrap();
    assert!(
        yaml.contains("grpc-opts:") && yaml.contains("grpc-service-name: GunService"),
        "{yaml}"
    );
    assert!(!yaml.contains("ws-opts:"), "{yaml}");
}

#[test]
fn h2_opts_exported_for_h2_network() {
    let mut cfg = sample_config();
    if let EgressConfig::Vmess {
        network,
        path,
        host,
        grpc_service_name,
        ..
    } = &mut cfg.egress[1].spec
    {
        *network = "h2".into();
        *path = Some("/h2path".into());
        *host = Some(vec!["cdn.example.com".into()]);
        *grpc_service_name = None;
    }
    let (yaml, _) = ClashExporter.export(&cfg).unwrap();
    assert!(yaml.contains("network: h2"), "{yaml}");
    assert!(
        yaml.contains("h2-opts:")
            && yaml.contains("path: /h2path")
            && yaml.contains("cdn.example.com"),
        "{yaml}"
    );
    assert!(!yaml.contains("grpc-opts:"), "{yaml}");
    assert!(!yaml.contains("ws-opts:"), "{yaml}");
}

/// SSR export round trip (RIL-115): the key shape lands in the mihomo ssr schema
/// (cipher/protocol/obfs/obfs-param/protocol-param), and the exported YAML re-parses
/// via ClashConverter back to equal SSR IR fields (real round-trip evidence —
/// defaults write no key, same policy)
#[test]
fn ssr_export_roundtrips_via_reparse() {
    let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "ssr-rt".into(),
                spec: EgressConfig::Shadowsocksr {
                    server: "ssr.example.com".into(),
                    port: 8388,
                    method: "aes-128-ctr".into(),
                    password: "pw".into(),
                    protocol: "auth_aes128_sha1".into(),
                    obfs: "http_simple".into(),
                    obfs_param: Some("cdn.example.com".into()),
                    protocol_param: Some("3411:abcd".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = ClashExporter.export(&cfg).unwrap();
    assert_eq!(report.exported_proxies, vec!["ssr-rt"], "{yaml}");
    assert!(yaml.contains("type: ssr"), "{yaml}");
    assert!(yaml.contains("cipher: aes-128-ctr"), "{yaml}");
    assert!(yaml.contains("protocol: auth_aes128_sha1"), "{yaml}");
    assert!(yaml.contains("obfs: http_simple"), "{yaml}");
    assert!(yaml.contains("obfs-param: cdn.example.com"), "{yaml}");
    assert!(yaml.contains("protocol-param: 3411:abcd"), "{yaml}");

    // re-parse back to IR: field equality (real round trip)
    let parsed = ClashConverter::new().parse(&yaml).unwrap();
    let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
    assert_eq!(
        rillane.egress[0].spec,
        EgressConfig::Shadowsocksr {
            server: "ssr.example.com".into(),
            port: 8388,
            method: "aes-128-ctr".into(),
            password: "pw".into(),
            protocol: "auth_aes128_sha1".into(),
            obfs: "http_simple".into(),
            obfs_param: Some("cdn.example.com".into()),
            protocol_param: Some("3411:abcd".into()),
        },
        "ssr-rt round-trip equality"
    );
}
