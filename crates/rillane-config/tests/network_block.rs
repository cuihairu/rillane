//! P1-3 network-route.md §7.1 (R0 half): the network block schema -- zero
//! difference against existing configs / round-trip / deny closure / three
//! illegal mode values / illegal CIDRs and mtu. The conversion half lives in
//! rillane-runtime `network_config.rs`.

use rillane_config::{
    NetworkBlockConfig, NetworkBlockMode, RillaneConfig, RoutingBlockConfig,
    TransparentBlockConfig, TransparentMode, TunBlockConfig,
};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;

/// §1.5: legacy configs without network: -> None, zero behavior difference;
/// with a block it parses and defaults are correct.
#[test]
fn network_block_defaults_backward_compatible() {
    let cfg: RillaneConfig =
        serde_yaml::from_str(BASE_YAML).expect("without network block it must parse");
    assert_eq!(cfg.network, None, "legacy config network should be None");

    let yaml = format!(
        "{BASE_YAML}network:\n  tun:\n    name: rillane0\n  routing:\n    include:\n      - 203.0.113.0/24\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("with network block it must parse");
    let network = cfg.network.expect("network block should exist");
    assert_eq!(network.mode, NetworkBlockMode::Tun, "mode defaults to tun");
    assert_eq!(
        network.egress_fwmark, None,
        "egress_fwmark defaults None = no mark, zero difference"
    );
    let tun = network.tun.expect("tun block should exist");
    assert_eq!(tun.name.as_deref(), Some("rillane0"));
    assert_eq!(tun.mtu, 1500, "mtu defaults to 1500");
    assert_eq!(
        tun.ipv4.as_deref(),
        Some("10.255.0.1/24"),
        "ipv4 default matches the §1.1 sample"
    );
    assert_eq!(tun.ipv6, None);
    assert!(tun.dns_servers.is_empty());
    let routing = network.routing.expect("routing block should exist");
    assert_eq!(routing.include, ["203.0.113.0/24"]);

    // Device only, no routes = legal (E4: pure capture/test scenarios)
    let yaml = format!("{BASE_YAML}network:\n  tun:\n    mtu: 1400\n");
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("tun-only block must parse");
    assert!(cfg.network.unwrap().routing.is_none());

    // Explicit egress_fwmark value parses (the None default half is above)
    let yaml = format!("{BASE_YAML}network:\n  egress_fwmark: 24165\n");
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("egress_fwmark must parse");
    assert_eq!(
        cfg.network.expect("network block").egress_fwmark,
        Some(24165),
        "egress_fwmark should parse by value"
    );
}

/// §1.5: block-level deny_unknown_fields -- misspelled sub-fields fail at build
/// time (targeted B2 closure).
#[test]
fn network_block_denies_unknown_fields() {
    let yaml = "mode: tun\nunknwon_field: 1\n";
    let err =
        serde_yaml::from_str::<NetworkBlockConfig>(yaml).expect_err("unknown field must be denied");
    assert!(
        err.to_string().contains("unknown field"),
        "error must name the unknown field: {err}"
    );

    let yaml = "mode: tun\ntun:\n  nam: rillane0\n";
    let err = serde_yaml::from_str::<NetworkBlockConfig>(yaml)
        .expect_err("unknown tun sub-block field must be rejected");
    assert!(
        err.to_string().contains("unknown field"),
        "error must name the unknown field: {err}"
    );

    let yaml = "mode: tun\nrouting:\n  inclde: []\n";
    let err = serde_yaml::from_str::<NetworkBlockConfig>(yaml)
        .expect_err("unknown routing sub-block field must be rejected");
    assert!(
        err.to_string().contains("unknown field"),
        "error must name the unknown field: {err}"
    );
}

/// Serde round-trip equivalence for configs with the block (default fields retain
/// their default values after round-trip).
#[test]
fn network_block_serde_roundtrip() {
    let cfg = NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Tun,
        tun: Some(TunBlockConfig {
            name: Some("rillane0".to_string()),
            mtu: 1400,
            ipv4: Some("10.255.0.1/24".to_string()),
            ipv6: Some("fd00:db8::1/64".to_string()),
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
        }),
        routing: Some(RoutingBlockConfig {
            include: vec![
                "203.0.113.0/24".to_string(),
                "2001:db8::/32".to_string(),
                "198.51.100.7/32".to_string(),
            ],
        }),
        dns: None,
        transparent: None,
    };
    let rendered = serde_yaml::to_string(&cfg).expect("must be serializable");
    let reparsed: NetworkBlockConfig =
        serde_yaml::from_str(&rendered).expect("serialized result must round-trip");
    assert_eq!(reparsed, cfg);
}

/// §1.4 E1: tap/hybrid have no implementation surface and fail at build time
/// with "not implemented"; transparent was delivered by RIL-139 -- block absent
/// is rejected (block required), block present passes (transparent has an owner
/// decision).
#[test]
fn network_block_rejects_unimplemented_modes_and_locks_transparent() {
    for mode in [NetworkBlockMode::Tap, NetworkBlockMode::Hybrid] {
        let cfg = NetworkBlockConfig {
            sniff: None,
            egress_fwmark: None,
            mode,
            tun: None,
            routing: None,
            dns: None,
            transparent: None,
        };
        let err = cfg
            .validate()
            .expect_err("unimplemented mode must be rejected");
        assert!(
            err.to_string().contains("not implemented"),
            "error must carry a \"not implemented\" indication: {err}"
        );
    }
    // transparent without a block: named rejection (E1-TP), not "not implemented"
    let cfg = NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Transparent,
        tun: None,
        routing: None,
        dns: None,
        transparent: None,
    };
    let err = cfg
        .validate()
        .expect_err("transparent without a block must be rejected");
    assert!(
        err.to_string()
            .contains("requires a network.transparent block"),
        "error must indicate a required block: {err}"
    );
    // transparent with a block: pass (delivered by RIL-139)
    let cfg = NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Transparent,
        tun: None,
        routing: None,
        dns: None,
        transparent: Some(TransparentBlockConfig {
            mode: TransparentMode::Redirect,
            listen: "0.0.0.0:80".to_string(),
            target: "edge-1".to_string(),
            intercept_ports: vec![80],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
            udp: false,
        }),
    };
    cfg.validate().expect("transparent with a block must pass");
    // Block under mode=tun = named rejection (never silently ignored)
    let cfg = NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        dns: None,
        transparent: Some(TransparentBlockConfig {
            mode: TransparentMode::Tproxy,
            listen: "127.0.0.1:8080".to_string(),
            target: "edge-2".to_string(),
            intercept_ports: vec![443],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
            udp: false,
        }),
    };
    let err = cfg
        .validate()
        .expect_err("transparent block under tun mode must be rejected");
    assert!(
        err.to_string()
            .contains("only valid with network.mode = transparent"),
        "error must indicate block ownership: {err}"
    );
    // tun passes (empty block = minimal legal form)
    NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        dns: None,
        transparent: None,
    }
    .validate()
    .expect("empty tun block must pass");
}

/// §1.4 E3: mtu < 68 / illegal CIDRs everywhere (bad address, bad prefix,
/// over-limit, bare IP) -- errors carry the original string.
#[test]
fn network_block_validate_rejects_illegal_values() {
    let base = || NetworkBlockConfig {
        sniff: None,
        egress_fwmark: None,
        mode: NetworkBlockMode::Tun,
        tun: Some(TunBlockConfig {
            name: None,
            mtu: 1400,
            ipv4: Some("10.255.0.1/24".to_string()),
            ipv6: None,
            dns_servers: vec![],
        }),
        routing: Some(RoutingBlockConfig {
            include: vec!["203.0.113.0/24".to_string()],
        }),
        dns: None,
        transparent: None,
    };

    // mtu lower bound (68 = minimum IPv4 MTU, per TunConfig::validate)
    let mut cfg = base();
    cfg.tun.as_mut().unwrap().mtu = 67;
    let err = cfg.validate().expect_err("mtu<68 must be rejected");
    assert!(
        err.to_string().contains("68"),
        "error must carry the lower bound: {err}"
    );

    // tun.ipv4 bad address
    let mut cfg = base();
    cfg.tun.as_mut().unwrap().ipv4 = Some("10.255.0.300/24".to_string());
    let err = cfg.validate().expect_err("bad address must be rejected");
    assert!(
        err.to_string().contains("10.255.0.300/24"),
        "must carry the original string: {err}"
    );

    // tun.ipv6 prefix over the limit
    let mut cfg = base();
    cfg.tun.as_mut().unwrap().ipv6 = Some("fd00:db8::1/129".to_string());
    let err = cfg
        .validate()
        .expect_err("v6 prefix over the limit must be rejected");
    assert!(
        err.to_string().contains("/129"),
        "must carry the original string: {err}"
    );

    // include bare IP (no prefix) -- must be reported with a /32 hint (§9-10:
    // the Host variant does not enter the schema)
    let mut cfg = base();
    cfg.routing.as_mut().unwrap().include = vec!["198.51.100.7".to_string()];
    let err = cfg.validate().expect_err("bare IP must be rejected");
    assert!(
        err.to_string().contains("198.51.100.7") && err.to_string().contains("/32"),
        "must carry the original string and a /32 hint: {err}"
    );

    // include v4 prefix over the limit
    let mut cfg = base();
    cfg.routing.as_mut().unwrap().include = vec!["203.0.113.0/33".to_string()];
    let err = cfg
        .validate()
        .expect_err("v4 prefix over the limit must be rejected");
    assert!(
        err.to_string().contains("/33"),
        "must carry the original string: {err}"
    );

    // All legal boundaries pass (/0 and /32, v6 /128)
    let mut cfg = base();
    cfg.routing.as_mut().unwrap().include = vec![
        "0.0.0.0/0".to_string(),
        "198.51.100.7/32".to_string(),
        "::/0".to_string(),
        "fd00::/128".to_string(),
    ];
    cfg.validate().expect("legal boundaries must pass");
}
