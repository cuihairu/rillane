//! network.dns config block integration test (P2-8 M1, dns-partition.md §4-3/§7).
//!
//! Covers: defaults and zero-difference against existing configs, three-layer
//! deny_unknown_fields, serde round-trip, the validate matrix (E1 face), and
//! the enabled=false half-config short-circuit.

use rillane_config::{
    parse_cidr_pair, DnsAntiPoisonMode, DnsBlockConfig, DnsCacheBlockConfig, DnsGroup,
    DnsRuleConfig, NetworkBlockConfig, NetworkBlockMode, RillaneConfig, RoutingBlockConfig,
    TunBlockConfig,
};

/// Zero difference against existing configs: network block absent / network
/// block present but no dns keys -- both parse to None.
#[test]
fn dns_block_absent_is_none() {
    let src = r#"
control: { api_bind: "127.0.0.1:9090" }
telemetry: { log_level: info, enable_metrics: false, enable_tracing: false }
ingress: []
egress: []
routing: { default_node: direct, groups: [], rules: [] }
"#;
    let cfg: RillaneConfig =
        serde_yaml::from_str(src).expect("without network block it must parse");
    assert!(cfg.network.is_none());

    let src = r#"
control: { api_bind: "127.0.0.1:9090" }
telemetry: { log_level: info, enable_metrics: false, enable_tracing: false }
ingress: []
egress: []
routing: { default_node: direct, groups: [], rules: [] }
network:
  tun:
    name: rillane0
"#;
    let cfg: RillaneConfig =
        serde_yaml::from_str(src).expect("network without dns keys it must parse");
    let network = cfg.network.expect("network block should be present");
    assert!(network.dns.is_none(), "default should be None");
    network
        .validate()
        .expect("legacy form should pass validate");
}

/// Defaults face: block defaults to enabled when present, domestic fallback, off
/// anti-poison, listening on 127.0.0.1:15353.
#[test]
fn dns_block_defaults() {
    let cfg: DnsBlockConfig = serde_yaml::from_str("trusted: ['1.1.1.1:53']").expect("must parse");
    assert!(cfg.enabled, "block defaults to enabled when present");
    assert!(
        cfg.domestic.is_empty(),
        "domestic defaults empty (falls back to tun.dns_servers)"
    );
    assert_eq!(
        cfg.default_group,
        DnsGroup::Domestic,
        "fallback default domestic"
    );
    assert_eq!(cfg.anti_poison, DnsAntiPoisonMode::Off);
    assert_eq!(cfg.timeout_ms, 5_000);
    assert_eq!(cfg.retries, 2);
    assert_eq!(cfg.listen_address.to_string(), "127.0.0.1");
    assert_eq!(cfg.listen_port, 15_353);
    assert!(
        cfg.cache.is_none(),
        "cache block defaults None = no caching"
    );
    cfg.validate()
        .expect("only trusted upstreams should pass (default=domestic can fall back)");
}

/// Three-layer deny_unknown_fields: typos in the block body / rules[] / cache
/// sub-block fail immediately.
#[test]
fn dns_block_deny_unknown_fields() {
    assert!(serde_yaml::from_str::<DnsBlockConfig>("upstreams: ['1.1.1.1:53']").is_err());
    assert!(
        serde_yaml::from_str::<DnsBlockConfig>(
            "rules:\n  - { pattern: '.cn', group: domestic, mode: suffix }"
        )
        .is_err(),
        "unknown rules[] fields must be rejected"
    );
    assert!(serde_yaml::from_str::<DnsBlockConfig>("cache: { ttl: 300 }").is_err());
}

/// serde round-trip: suffix/exact rules, cross_check, and explicit cache retain all fields.
#[test]
fn dns_block_roundtrip() {
    let cfg = DnsBlockConfig {
        enabled: true,
        domestic: vec!["223.5.5.5:53".to_string()],
        trusted: vec!["1.1.1.1:53".to_string(), "[2001:db8::1]:53".to_string()],
        rules: vec![
            DnsRuleConfig {
                pattern: ".cn".to_string(),
                group: DnsGroup::Domestic,
            },
            DnsRuleConfig {
                pattern: "example.com".to_string(),
                group: DnsGroup::Trusted,
            },
        ],
        default_group: DnsGroup::Trusted,
        anti_poison: DnsAntiPoisonMode::CrossCheck,
        tls_skip_verify: false,
        timeout_ms: 2_500,
        retries: 3,
        cache: Some(DnsCacheBlockConfig {
            max_entries: 1024,
            min_ttl: 30,
            max_ttl: 3600,
            enable_negative_cache: false,
            negative_ttl: 60,
        }),
        listen_address: "0.0.0.0".parse().unwrap(),
        listen_port: 5353,
        fake_ip: None,
        hosts: None,
        bootstrap: Vec::new(),
    };
    let rendered = serde_yaml::to_string(&cfg).expect("must be serializable");
    let reparsed: DnsBlockConfig = serde_yaml::from_str(&rendered).expect("must round-trip");
    assert_eq!(reparsed, cfg);
}

/// validate legal boundaries: explicit domestic + suffix rules + cross_check + cache.
#[test]
fn dns_block_validate_accepts_legal_edge() {
    let cfg = DnsBlockConfig {
        domestic: vec!["223.5.5.5:53".to_string()],
        trusted: vec!["9.9.9.9:53".to_string()],
        rules: vec![DnsRuleConfig {
            pattern: ".cn".to_string(),
            group: DnsGroup::Domestic,
        }],
        anti_poison: DnsAntiPoisonMode::CrossCheck,
        cache: Some(DnsCacheBlockConfig {
            max_entries: 1,
            min_ttl: 60,
            max_ttl: 60,
            enable_negative_cache: true,
            negative_ttl: 1,
        }),
        ..serde_yaml::from_str::<DnsBlockConfig>("{}").unwrap()
    };
    cfg.validate().expect("legal boundaries should pass");
}

/// validate E1 matrix: bad upstream strings / port 0 / bare "." / duplicate
/// patterns / cross_check without trusted / cache min>max / listen_port 0 / timeout 0.
#[test]
fn dns_block_validate_rejects_illegal_values() {
    let base = || DnsBlockConfig {
        enabled: true,
        domestic: vec!["223.5.5.5:53".to_string()],
        trusted: vec!["1.1.1.1:53".to_string()],
        rules: vec![],
        default_group: DnsGroup::Domestic,
        anti_poison: DnsAntiPoisonMode::Off,
        timeout_ms: 5_000,
        retries: 2,
        cache: None,
        tls_skip_verify: false,
        listen_address: "127.0.0.1".parse().unwrap(),
        listen_port: 15_353,
        fake_ip: None,
        hosts: None,
        bootstrap: Vec::new(),
    };

    let mut cfg = base();
    cfg.domestic = vec!["223.5.5.5".to_string()];
    let err = cfg
        .validate()
        .expect_err("upstream missing port must be rejected");
    assert!(
        err.to_string().contains("ip:port"),
        "must indicate an ip:port form: {err}"
    );

    let mut cfg = base();
    cfg.trusted = vec!["1.1.1.1:0".to_string()];
    let err = cfg
        .validate()
        .expect_err("port-0 upstream must be rejected");
    assert!(
        err.to_string().contains("1.1.1.1:0"),
        "must carry the original value: {err}"
    );

    let mut cfg = base();
    cfg.rules = vec![DnsRuleConfig {
        pattern: ".".to_string(),
        group: DnsGroup::Domestic,
    }];
    let err = cfg.validate().expect_err("bare \".\" must be rejected");
    assert!(
        err.to_string().contains("suffix"),
        "must indicate a suffix rule: {err}"
    );

    let mut cfg = base();
    cfg.rules = vec![
        DnsRuleConfig {
            pattern: "example.com".to_string(),
            group: DnsGroup::Domestic,
        },
        DnsRuleConfig {
            pattern: "example.com".to_string(),
            group: DnsGroup::Trusted,
        },
    ];
    let err = cfg
        .validate()
        .expect_err("duplicate pattern must be rejected");
    assert!(
        err.to_string().contains("example.com"),
        "must carry the original value: {err}"
    );

    let mut cfg = base();
    cfg.trusted = vec![];
    cfg.anti_poison = DnsAntiPoisonMode::CrossCheck;
    let err = cfg
        .validate()
        .expect_err("cross_check without trusted must be rejected");
    assert!(
        err.to_string().contains("cross_check"),
        "must name the mode: {err}"
    );

    let mut cfg = base();
    cfg.cache = Some(DnsCacheBlockConfig {
        max_entries: 16,
        min_ttl: 300,
        max_ttl: 60,
        enable_negative_cache: true,
        negative_ttl: 300,
    });
    let err = cfg.validate().expect_err("min>max must be rejected");
    assert!(
        err.to_string().contains("min_ttl"),
        "must name the field: {err}"
    );

    let mut cfg = base();
    cfg.listen_port = 0;
    assert!(cfg.validate().is_err(), "listen_port 0 must be rejected");

    let mut cfg = base();
    cfg.timeout_ms = 0;
    assert!(cfg.validate().is_err(), "timeout_ms 0 must be rejected");
}

/// enabled=false first-position short-circuit: half-configs (bad upstreams / port
/// 0 / bare ".") are tolerated and not reported.
#[test]
fn dns_block_disabled_tolerates_half_config() {
    let cfg: DnsBlockConfig = serde_yaml::from_str(
        "enabled: false\ndomestic: ['not-an-addr']\nrules:\n  - { pattern: '.', group: domestic }",
    )
    .expect("half-config must parse");
    cfg.validate()
        .expect("disabled state short-circuits validation");
}

/// The network block's whole validate propagates through: an illegal dns sub-block
/// surfaces via `NetworkBlockConfig::validate`; a network round-trip with a dns block
/// (side note on dns_servers consumption).
#[test]
fn network_block_carries_dns_validation() {
    let base = || NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Tun,
        tun: Some(TunBlockConfig {
            name: Some("rillane0".to_string()),
            mtu: 1400,
            ipv4: Some("10.255.0.1/24".to_string()),
            ipv6: None,
            dns_servers: vec!["192.168.1.1".parse().unwrap()],
        }),
        routing: Some(RoutingBlockConfig {
            include: vec!["203.0.113.0/24".to_string()],
        }),
        dns: Some(
            serde_yaml::from_str::<DnsBlockConfig>(
                "domestic: ['223.5.5.5:53']\ntrusted: ['1.1.1.1:53']",
            )
            .unwrap(),
        ),
        transparent: None,
    };
    base().validate().expect("legal form should pass");

    let mut cfg = base();
    cfg.dns.as_mut().unwrap().listen_port = 0;
    let err = cfg
        .validate()
        .expect_err("illegal dns sub-block must propagate");
    assert!(
        err.to_string().contains("listen_port"),
        "must carry the dns face: {err}"
    );

    // parse_cidr_pair is still present (the dns block did not break the existing export surface)
    assert_eq!(parse_cidr_pair("10.0.0.1/8").unwrap().1, 8);
}

/// G1-8: tls:// / dot:// / https:// upstream forms pass validate; port 0 and missing
/// host are rejected.
#[test]
fn dns_block_encrypted_upstream_forms() {
    let cfg: DnsBlockConfig = serde_yaml::from_str(
        "enabled: true\n\
         domestic: ['tls://dns.cn:8853']\n\
         trusted: ['dot://a.example', 'https://dns.example/dns-query']\n\
         default_group: trusted\n",
    )
    .expect("three forms must parse");
    cfg.validate().expect("three forms must pass validate");
    assert!(
        !cfg.tls_skip_verify,
        "default does not skip certificate verification"
    );

    let cfg: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ntrusted: ['tls://h:0']\ndefault_group: trusted\n")
            .unwrap();
    let err = cfg.validate().expect_err("DoT port 0 must be rejected");
    assert!(err.to_string().contains("port"), "{err}");

    let cfg: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ntrusted: ['https://']\ndefault_group: trusted\n")
            .unwrap();
    let err = cfg
        .validate()
        .expect_err("DoH missing host must be rejected");
    assert!(err.to_string().contains("host"), "{err}");
}

/// fake-ip block (G1-10): absent = None (zero difference against existing configs);
/// when present, defaults to enabled + the reference range 198.18.0.0/15; the whole-config
/// validate propagates per block.
#[test]
fn dns_block_fake_ip_schema_and_defaults() {
    let cfg: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ntrusted: ['1.1.1.1:53']").expect("must parse");
    assert!(
        cfg.fake_ip.is_none(),
        "absent block should be None (zero difference against existing configs)"
    );
    cfg.validate().expect("no fake_ip should pass validate");

    let cfg: DnsBlockConfig = serde_yaml::from_str(
        "enabled: true\ntrusted: ['1.1.1.1:53']\nfake_ip: {}\ndefault_group: trusted",
    )
    .expect("empty block must parse (all defaults)");
    let fake = cfg
        .fake_ip
        .as_ref()
        .expect("fake_ip block should be present");
    assert!(fake.enabled, "block defaults to enabled when present");
    assert_eq!(
        fake.range, "198.18.0.0/15",
        "range defaults to the RFC 2544 benchmark"
    );
    cfg.validate().expect("defaults should pass validate");
}

/// fake_ip.range value-domain matrix: missing prefix / non-IPv4 / non-numeric prefix /
/// prefix out of range / host bits not cleared -- all rejected; enabled=false tolerates
/// half-configs (same rule as the dns block).
#[test]
fn dns_block_fake_ip_range_matrix() {
    let block = |range: &str| {
        serde_yaml::from_str::<DnsBlockConfig>(&format!(
            "enabled: true\ntrusted: ['1.1.1.1:53']\nfake_ip:\n  range: \"{range}\""
        ))
        .expect("must parse")
    };
    for (range, expect) in [
        ("198.18.0.0", "missing prefix length"),
        ("host/24", "must be IPv4"),
        ("198.18.0.0/x", "must be numeric"),
        ("198.18.0.0/0", "1..=30"),
        ("198.18.0.0/31", "1..=30"),
        ("198.18.1.1/15", "host bits"),
    ] {
        let cfg = block(range);
        let err = cfg.validate().expect_err(range);
        assert!(
            err.to_string().contains(expect),
            "range {range:?} must report {expect:?}: {err}"
        );
    }

    let cfg: DnsBlockConfig = serde_yaml::from_str(
        "enabled: true\ntrusted: ['1.1.1.1:53']\nfake_ip:\n  enabled: false\n  range: \"bad\"",
    )
    .expect("must parse");
    cfg.validate()
        .expect("enabled=false must tolerate half-config (first-position short-circuit rule)");
}

/// hosts mapping schema: default None; non-empty maps pass validate; values must be
/// IPv4/IPv6 literals; blank keys / IP keys are rejected (G2-15).
#[test]
fn dns_block_hosts_schema_and_matrix() {
    // default None (zero difference against existing configs)
    let cfg: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ntrusted: ['1.1.1.1:53']").expect("must parse");
    assert!(cfg.hosts.is_none(), "hosts defaults to None");
    cfg.validate().expect("should pass validate");

    // legal mapping (v4 + v6 mixed)
    let cfg: DnsBlockConfig = serde_yaml::from_str(
        "enabled: true\ntrusted: ['1.1.1.1:53']\nhosts:\n  \"a.test\": \"10.0.0.1\"\n  \"v6.test\": \"::1\"",
    )
    .expect("must parse");
    let hosts = cfg.hosts.as_ref().expect("hosts should be present");
    assert_eq!(hosts.get("a.test").map(String::as_str), Some("10.0.0.1"));
    assert_eq!(hosts.get("v6.test").map(String::as_str), Some("::1"));
    cfg.validate().expect("legal mapping should pass validate");

    // matrix: bad values / blank keys / IP keys
    for (yaml, expect) in [
        (
            "enabled: true\ntrusted: ['1.1.1.1:53']\nhosts:\n  \"a.test\": \"not-an-ip\"",
            "IPv4/IPv6",
        ),
        (
            "enabled: true\ntrusted: ['1.1.1.1:53']\nhosts:\n  \"   \": \"10.0.0.1\"",
            "key must not be empty",
        ),
        (
            "enabled: true\ntrusted: ['1.1.1.1:53']\nhosts:\n  \"10.0.0.1\": \"10.0.0.2\"",
            "not an IP address",
        ),
    ] {
        let cfg: DnsBlockConfig = serde_yaml::from_str(yaml).expect("must parse");
        let err = cfg.validate().expect_err(yaml);
        assert!(
            err.to_string().contains(expect),
            "must report {expect:?}: {err}"
        );
    }

    // empty mapping = legal (equivalent to disabled)
    let cfg: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ntrusted: ['1.1.1.1:53']\nhosts: {}")
            .expect("must parse");
    assert!(cfg
        .hosts
        .as_ref()
        .expect("hosts should be present")
        .is_empty());
    cfg.validate().expect("empty mapping should pass validate");
}

/// RIL-144 bootstrap surface (config half of the acceptance "prevent parsing
/// dependency cycles"): IP-literal upstreams accepted (UDP `ip:port` / DoT
/// `tls://ip:port`); domain-form DoT / DoH bootstrap entries are named-rejected
/// (bootstrap itself must not depend on parsing -- loop vectors excluded by
/// construction); port 0 rejected; serde round-trip preserves them and absent
/// keys never land on disk.
#[test]
fn dns_bootstrap_block_validates_and_roundtrips() {
    let base = || DnsBlockConfig {
        enabled: true,
        domestic: vec!["223.5.5.5:53".to_string()],
        trusted: vec!["tls://9.9.9.9:853".to_string()],
        rules: vec![],
        default_group: DnsGroup::Trusted,
        anti_poison: DnsAntiPoisonMode::Off,
        timeout_ms: 5_000,
        retries: 2,
        cache: None,
        tls_skip_verify: false,
        listen_address: "127.0.0.1".parse().unwrap(),
        listen_port: 15_353,
        fake_ip: None,
        hosts: None,
        bootstrap: Vec::new(),
    };

    let mut cfg = base();
    cfg.bootstrap = vec!["223.5.5.5:53".to_string(), "tls://1.1.1.1:853".to_string()];
    cfg.validate().expect("IP-literal bootstrap should pass");

    for (bad, why) in [
        ("tls://dns.google:853", "domain-form DoT bootstrap"),
        ("https://dns.google/dns-query", "DoH bootstrap"),
        ("223.5.5.5:0", "UDP port 0"),
        ("tls://1.1.1.1:0", "DoT port 0"),
        ("domain.example", "bare domain entry"),
    ] {
        let mut c = base();
        c.bootstrap = vec![bad.to_string()];
        let err = c.validate().expect_err(why);
        assert!(
            err.to_string().contains("network.dns.bootstrap"),
            "{why}: {err}"
        );
    }

    let mut cfg = base();
    cfg.bootstrap = vec!["223.5.5.5:53".to_string(), "[2001:db8::1]:53".to_string()];
    let rendered = serde_yaml::to_string(&cfg).expect("must be serializable");
    let reparsed: DnsBlockConfig = serde_yaml::from_str(&rendered).expect("must round-trip");
    assert_eq!(reparsed.bootstrap, cfg.bootstrap);

    let empty: DnsBlockConfig =
        serde_yaml::from_str("enabled: true\ndomestic: ['223.5.5.5:53']\n").unwrap();
    assert!(empty.bootstrap.is_empty());
    assert!(
        !serde_yaml::to_string(&empty).unwrap().contains("bootstrap"),
        "absent bootstrap keys never land on disk"
    );
}
