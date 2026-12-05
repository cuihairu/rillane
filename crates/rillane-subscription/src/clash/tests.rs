//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;

/// G1-9: the url-test group's url/interval maps to UrlTestConfig —
/// liveness probing runs at the original cadence right after import. A
/// missing url = not injected (prefer omission over fabrication); a
/// non-url-test group is not injected even if it carries a url.
#[test]
fn test_urltest_group_probe_config_mapped() {
    let yaml_content = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "auto"
    type: url-test
    url: "https://cp.cloudflare.com/generate_204"
    interval: 60000
    proxies:
      - "ss-1"
  - name: "manual"
    type: url-test
    proxies:
      - "ss-1"
  - name: "pick"
    type: select
    url: "https://cp.cloudflare.com/generate_204"
    proxies:
      - "ss-1"
rules:
  - MATCH,auto
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let groups = converter
        .convert_proxy_groups_to_groups(
            &config.proxy_groups,
            &std::collections::HashMap::new(),
            &mut Default::default(),
        )
        .unwrap();
    assert_eq!(groups.len(), 3);

    // auto: the url is split into probe/path and the interval unit is
    // seconds — 60000 means 60000 seconds (RIL-092: the old
    // implementation misread it as milliseconds and converted to 60
    // seconds, inflating the probe cadence roughly 1000x)
    let auto = groups.iter().find(|g| g.name.ends_with("auto")).unwrap();
    let url_test = auto
        .url_test
        .as_ref()
        .expect("a url-test group with a url should be injected");
    assert_eq!(url_test.probe, "cp.cloudflare.com:443");
    assert_eq!(url_test.path, "/generate_204");
    assert_eq!(url_test.interval_secs, 60000);

    // manual: a url-test group missing url → not injected (prefer omission
    // over fabrication)
    let manual = groups.iter().find(|g| g.name.ends_with("manual")).unwrap();
    assert!(manual.url_test.is_none());

    // pick: a select group is not injected even with a url (only url-test
    // groups count)
    let pick = groups.iter().find(|g| g.name.ends_with("pick")).unwrap();
    assert!(pick.url_test.is_none());
}

/// RIL-092 counter-case: the interval unit is seconds, not milliseconds.
/// Explicit 300 → 300 seconds, explicit 60000 → 60000 seconds,
/// absent/written 0 → 300 seconds.
#[test]
fn test_urltest_interval_read_in_seconds() {
    let yaml_content = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "sec-300"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 300
    proxies:
      - "ss-1"
  - name: "sec-60000"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 60000
    proxies:
      - "ss-1"
  - name: "zero"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 0
    proxies:
      - "ss-1"
  - name: "defaulted"
    type: url-test
    url: "https://example.com/generate_204"
    proxies:
      - "ss-1"
rules:
  - MATCH,sec-300
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let groups = converter
        .convert_proxy_groups_to_groups(
            &config.proxy_groups,
            &std::collections::HashMap::new(),
            &mut Default::default(),
        )
        .unwrap();

    let interval_of = |suffix: &str| -> u64 {
        groups
            .iter()
            .find(|g| g.name.ends_with(suffix))
            .unwrap()
            .url_test
            .as_ref()
            .expect("a url-test group with a url should have probe config injected")
            .interval_secs
    };
    assert_eq!(interval_of("sec-300"), 300);
    assert_eq!(interval_of("sec-60000"), 60000);
    // 0 and absent share the same policy: default 300 seconds, never 0
    assert_eq!(interval_of("zero"), 300);
    assert_eq!(interval_of("defaulted"), 300);
}

/// Direct unit test of the RIL-092 unit policy (no YAML, isolating the
/// policy itself).
#[test]
fn clash_interval_secs_policy() {
    assert_eq!(clash_interval_secs(None), 300);
    assert_eq!(clash_interval_secs(Some(0)), 300);
    assert_eq!(clash_interval_secs(Some(300)), 300);
    assert_eq!(clash_interval_secs(Some(60000)), 60000);
    assert_eq!(clash_interval_secs(Some(1)), 1);
}

#[test]
fn test_ss_plugin_obfs_import_converts_to_sip003() {
    let yaml_content = r#"
proxies:
  - name: "ss-obfs"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: obfs
    plugin-opts:
      mode: http
      host: www.example.com

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-obfs"
rules:
  - MATCH,auto
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let egress = converter
        .convert_proxies_to_egress(&config.proxies, &mut Default::default())
        .unwrap();
    assert_eq!(egress.len(), 1);
    match &egress[0].spec {
        EgressConfig::Shadowsocks {
            plugin,
            plugin_opts,
            ..
        } => {
            assert_eq!(plugin.as_deref(), Some("obfs-local"));
            assert_eq!(
                plugin_opts.as_deref(),
                Some("obfs=http;obfs-host=www.example.com")
            );
        }
        other => panic!("expected a Shadowsocks config: {other:?}"),
    }
}

#[test]
fn test_ss_plugin_v2ray_import_converts_to_sip003() {
    let yaml_content = r#"
proxies:
  - name: "ss-v2ray"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      host: example.com
      path: /ws
      tls: true
      mux: false

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-v2ray"
rules:
  - MATCH,auto
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let egress = converter
        .convert_proxies_to_egress(&config.proxies, &mut Default::default())
        .unwrap();
    assert_eq!(egress.len(), 1);
    match &egress[0].spec {
        EgressConfig::Shadowsocks {
            plugin,
            plugin_opts,
            ..
        } => {
            assert_eq!(plugin.as_deref(), Some("v2ray-plugin"));
            // tls: true → bare flag; mux: false → dropped
            assert_eq!(
                plugin_opts.as_deref(),
                Some("mode=websocket;host=example.com;path=/ws;tls")
            );
        }
        other => panic!("expected a Shadowsocks config: {other:?}"),
    }
}

#[test]
fn test_ss_plugin_unknown_rejected() {
    let yaml_content = r#"
proxies:
  - name: "ss-kcp"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: kcptun-client

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-kcp"
rules:
  - MATCH,auto
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let err = converter
        .convert_proxies_to_egress(&config.proxies, &mut Default::default())
        .expect_err("a plugin with no conversion table should be refused on import");
    assert!(
        err.to_string().contains("kcptun-client"),
        "the error should name the plugin: {err:#}"
    );
}

#[test]
fn test_clash_config_parsing() {
    let yaml_content = r#"
proxies:
  - name: "test-ss"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
  - name: "test-vmess"
    type: vmess
    server: example.org
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
    network: ws
    tls: true
  - name: "test-hy2"
    type: hysteria2
    server: example.net
    port: 443
    password: secret
    ports: "35000-39000"

proxy-groups:
  - name: "auto"
    type: url-test
    proxies:
      - test-ss
      - test-vmess
    url: "http://www.gstatic.com/generate_204"
    interval: 300

rules:
  - DOMAIN-SUFFIX,google.com,auto
  - GEOIP,CN,DIRECT
  - MATCH,auto
        "#;

    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();

    assert_eq!(clash_config.proxies.len(), 3);
    assert_eq!(clash_config.proxy_groups.len(), 1);
    assert_eq!(clash_config.rules.len(), 3);

    let ss_proxy = &clash_config.proxies[0];
    assert_eq!(ss_proxy.proxy_type, ClashProxyType::Ss);
    assert_eq!(ss_proxy.name, "test-ss");

    let vmess_proxy = &clash_config.proxies[1];
    assert_eq!(vmess_proxy.proxy_type, ClashProxyType::Vmess);
    assert!(vmess_proxy.tls);

    let hy2_proxy = &clash_config.proxies[2];
    assert_eq!(hy2_proxy.proxy_type, ClashProxyType::Hysteria2);
    assert_eq!(hy2_proxy.mport.as_deref(), Some("35000-39000"));
}

#[test]
fn test_hysteria2_ports_mapping_to_egress() {
    let yaml_content = r#"
proxies:
  - name: "test-hy2"
    type: hysteria2
    server: example.net
    port: 443
    password: secret
    ports: "35000-39000"

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    assert!(
        rillane_config.control.admin_token.is_none(),
        "subscription conversion must not generate a hardcoded admin_token"
    );

    let hy2 = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-hy2")
        .expect("hy2 egress");

    match &hy2.spec {
        EgressConfig::Hysteria2 { mport, .. } => {
            assert_eq!(mport.as_deref(), Some("35000-39000"));
        }
        other => panic!("unexpected egress config: {:?}", other),
    }
}

#[test]
fn test_snell_v4_converted_to_egress() {
    // RIL-111: the psk key + absent version (treated as 4 per mihomo
    // convention) → Snell IR
    let yaml_content = r#"
proxies:
  - name: "test-snell"
    type: snell
    server: snell.example.com
    port: 6160
    psk: "hunter2"

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    let snell = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-snell")
        .expect("snell egress");
    match &snell.spec {
        EgressConfig::Snell { server, port, psk } => {
            assert_eq!(server, "snell.example.com");
            assert_eq!(*port, 6160);
            assert_eq!(psk, "hunter2");
        }
        other => panic!("unexpected egress config: {:?}", other),
    }
}

#[test]
fn test_snell_boundary_configs_refused_by_name() {
    // Supported type → config-level errors are hard errors (loose mode
    // also rejects the whole import, RIL-093/G1-6)
    let base = |extra: &str| {
        format!(
            r#"
proxies:
  - name: "snell-edge"
    type: snell
    server: snell.example.com
    port: 6160
    psk: "hunter2"
{}
proxy-groups: []
rules: []
"#,
            extra
        )
    };
    let converter = ClashConverter::new();
    // Explicit v3 (different frame format) rejected by name
    let clash_config = converter.parse(&base("    version: 3\n")).unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("v3 must be rejected");
    assert!(err.to_string().contains("only v4"), "actual: {err:#}");
    // obfs obfuscation (http/tls) rejected by name — both key shapes
    // (legacy obfs / obfs-opts)
    let clash_config = converter
        .parse(&base(
            "    obfs: tls
",
        ))
        .unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("obfs must be rejected");
    assert!(err.to_string().contains("obfs"), "actual: {err:#}");
    let clash_config = converter
        .parse(&base(
            "    obfs-opts:
      mode: http
      host: bing.com
",
        ))
        .unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("obfs-opts must be rejected");
    assert!(err.to_string().contains("obfs"), "actual: {err:#}");
    // Missing psk: intercepted first by validity checks (filtering on by
    // default) — the node is dropped and the loss visible, never a silent
    // half-empty config
    let clash_config = converter
        .parse(&base("").replace(r#"    psk: "hunter2""#, ""))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(out.is_empty(), "a node missing psk must not be produced");
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "snell-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );
}

#[test]
fn test_shadowquic_converted_to_egress() {
    // RIL-118: kebab canonical keys (zero-rtt / udp-over-stream /
    // congestion-controller + the mihomo key form new_reno) → ShadowQuic IR
    let yaml_content = r#"
proxies:
  - name: "test-sq"
    type: shadowquic
    server: sq.example.com
    port: 443
    username: "u"
    password: "hunter2"
    sni: camo.example.com
    zero-rtt: true
    udp-over-stream: true
    congestion-controller: new_reno
    alpn:
      - h3

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    let sq = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-sq")
        .expect("shadowquic egress");
    match &sq.spec {
        EgressConfig::ShadowQuic {
            server,
            port,
            username,
            password,
            server_name,
            alpn,
            congestion_controller,
            zero_rtt,
            udp_over_stream,
        } => {
            assert_eq!(server, "sq.example.com");
            assert_eq!(*port, 443);
            assert_eq!(username, "u");
            assert_eq!(password, "hunter2");
            assert_eq!(server_name.as_deref(), Some("camo.example.com"));
            assert_eq!(alpn.as_deref(), Some(["h3".to_string()].as_slice()));
            assert_eq!(congestion_controller.as_deref(), Some("new_reno"));
            assert_eq!(*zero_rtt, Some(true));
            assert_eq!(*udp_over_stream, Some(true));
        }
        other => panic!("unexpected egress config: {:?}", other),
    }
}

#[test]
fn test_shadowquic_boundary_configs_refused_by_name() {
    // Supported type → config-level errors are hard errors (loose mode
    // also rejects the whole import, RIL-093/G1-6)
    let base = |extra: &str| {
        format!(
            r#"
proxies:
  - name: "sq-edge"
    type: shadowquic
    server: sq.example.com
    port: 443
    username: "u"
    password: "hunter2"
{}
proxy-groups: []
rules: []
"#,
            extra
        )
    };
    let converter = ClashConverter::new();
    // quic-versions non-v1 (v2 is a different wire-format family) rejected
    // by name
    let clash_config = converter
        .parse(&base("    quic-versions:\n      - v2\n"))
        .unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("quic-versions v2 must be rejected");
    assert!(err.to_string().contains("v1"), "actual: {err:#}");
    // Congestion control outside the supported set is not intercepted at
    // the import surface (rejected by name inside new() before dialing,
    // same convention as tuic — the conversion surface passes the raw
    // value through without judging its shape); here we only verify
    // pass-through without swallowing the key
    let clash_config = converter
        .parse(&base("    congestion-controller: brutal\n"))
        .unwrap();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .unwrap();
    match &out[0].spec {
        EgressConfig::ShadowQuic {
            congestion_controller,
            ..
        } => assert_eq!(congestion_controller.as_deref(), Some("brutal")),
        other => panic!("unexpected egress config: {:?}", other),
    }
    // Missing password: intercepted first by validity checks (filtering
    // on by default) — the node is dropped and the loss visible
    let clash_config = converter
        .parse(&base("").replace(r#"    password: "hunter2""#, ""))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(
        out.is_empty(),
        "a node missing password must not be produced"
    );
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "sq-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );
}

#[test]
fn test_mieru_converted_to_egress() {
    // RIL-116: the mieru key shape (username/password/transport tcp +
    // multiplexing tolerated on read) → Mieru IR
    let yaml_content = r#"
proxies:
  - name: "test-mi"
    type: mieru
    server: mi.example.com
    port: 23420
    username: "u"
    password: "hunter2"
    transport: tcp
    multiplexing: MULTIPLEXING_OFF

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    let mi = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-mi")
        .expect("mieru egress");
    assert_eq!(
        mi.spec,
        EgressConfig::Mieru {
            server: "mi.example.com".into(),
            port: 23420,
            username: "u".into(),
            password: "hunter2".into(),
        },
        "mieru IR equality (multiplexing is tolerated on read without entering the IR)"
    );
}

#[test]
fn test_mieru_boundary_configs_refused_by_name() {
    // Supported type → config-level errors are hard errors (loose mode
    // also rejects the whole import, RIL-093/G1-6)
    let base = |extra: &str| {
        format!(
            r#"
proxies:
  - name: "mi-edge"
    type: mieru
    server: mi.example.com
    port: 23420
    username: "u"
    password: "hunter2"
{}
proxy-groups: []
rules: []
"#,
            extra
        )
    };
    let converter = ClashConverter::new();
    // transport udp (the UDP carrier is not shipped) rejected by name
    let clash_config = converter.parse(&base("    transport: udp\n")).unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("transport udp must be rejected");
    assert!(err.to_string().contains("TCP"), "actual: {err:#}");
    // The port-range port-range key shape (aliased into mport) rejected
    // by name
    let clash_config = converter
        .parse(&base("    port-range: 23420-23430\n"))
        .unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("port-range must be rejected");
    assert!(err.to_string().contains("single port"), "actual: {err:#}");
    // Missing password: intercepted first by validity checks (filtering
    // on by default) — the node is dropped and the loss visible
    let clash_config = converter
        .parse(&base("").replace(r#"    password: "hunter2""#, ""))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(
        out.is_empty(),
        "a node missing password must not be produced"
    );
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "mi-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );
}

#[test]
fn test_ssh_publickey_converted_to_egress() {
    // RIL-113: host-key pinning + private-key auth → Ssh IR (exactly one
    // surface; passphrase omitted = plaintext key)
    let yaml_content = r#"
proxies:
  - name: "test-ssh"
    type: ssh
    server: ssh.example.com
    port: 22
    username: cui
    private-key: /tmp/id_ed25519
    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    let ssh = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-ssh")
        .expect("ssh egress");
    match &ssh.spec {
        EgressConfig::Ssh {
            server,
            port,
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
        } => {
            assert_eq!(server, "ssh.example.com");
            assert_eq!(*port, 22);
            assert_eq!(username, "cui");
            assert_eq!(password, &None);
            assert_eq!(private_key, &Some("/tmp/id_ed25519".to_string()));
            assert_eq!(private_key_passphrase, &None);
            assert_eq!(
                host_key,
                "SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU"
            );
        }
        other => panic!("unexpected egress config: {:?}", other),
    }
}

#[test]
fn test_ssh_boundary_configs_refused_by_name() {
    let base = |extra: &str| {
        format!(
            r#"
proxies:
  - name: "ssh-edge"
    type: ssh
    server: ssh.example.com
    port: 22
    username: cui
    password: "hunter2"
    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU
{}
proxy-groups: []
rules: []
"#,
            extra
        )
    };
    // Both auth surfaces carried: validity fails (the xor surface) → the
    // default-filter drop is visible; with filtering off the conversion
    // surface rejects by name (defense surface, supported type →
    // config-level errors are hard errors, RIL-093/G1-6)
    let converter = ClashConverter::new();
    let clash_config = converter
        .parse(&base("    private-key: /tmp/id_ed25519\n"))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(
        out.is_empty(),
        "a node carrying both auth surfaces must not be produced"
    );
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );
    let no_filter = ClashConverter::new().with_filtering(false);
    let err = no_filter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("with filtering off, carrying both must be rejected by name");
    assert!(err.to_string().contains("exactly one"), "actual: {err:#}");

    // Missing host-key pinning: intercepted first by validity checks
    // (filtering on by default) — the node is dropped and the loss
    // visible, never a silent trust-on-first-use config
    let clash_config = converter
        .parse(&base("").replace(
            "    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU\n",
            "",
        ))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(
        out.is_empty(),
        "a node missing pinning must not be produced"
    );
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );

    // Both auth surfaces missing: validity fails (the xor surface) → the
    // drop is visible
    let clash_config = converter
        .parse(&base("").replace("    password: \"hunter2\"\n", ""))
        .unwrap();
    let mut report = Default::default();
    let out = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut report)
        .unwrap();
    assert!(
        out.is_empty(),
        "a node with neither auth surface must not be produced"
    );
    assert!(
        report
            .dropped_nodes
            .iter()
            .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
        "drops must be visible: {:?}",
        report.dropped_nodes
    );
}

#[test]
fn test_ssh_export_roundtrip_fields() {
    // RIL-113 export surface: IR → clash yaml writes auth keys from the
    // current values, host-key always carries the SHA256: prefix; a None
    // auth surface writes no key
    let config = rillane_config::RillaneConfig {
            routing: rillane_config::RoutingConfig {
                default_node: "rt-ssh".into(),
                ..Default::default()
            },
            egress: vec![rillane_config::EgressDescriptor {
                name: "rt-ssh".into(),
                spec: EgressConfig::Ssh {
                    server: "ssh.example.com".into(),
                    port: 2222,
                    username: "cui".into(),
                    password: None,
                    private_key: Some("/tmp/id_ed25519".into()),
                    private_key_passphrase: Some("pp".into()),
                    host_key: "RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU".into(),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = crate::clash_export::ClashExporter.export(&config).unwrap();
    assert_eq!(report.exported_proxies, vec!["rt-ssh"], "{report:?}");
    for needle in [
        "type: ssh",
        "username: cui",
        "private-key: /tmp/id_ed25519",
        "private-key-passphrase: pp",
        "host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU",
        "port: 2222",
    ] {
        assert!(
            yaml.contains(needle),
            "export must contain {needle}:\n{yaml}"
        );
    }
    assert!(
        !yaml.split("rt-ssh:").last().unwrap().contains("password:"),
        "a None auth surface writes no key:\n{yaml}"
    );
}

#[test]
fn test_tor_type_refused_by_name_at_parse_and_skipped_at_export() {
    // RIL-114 boundary: the mihomo outbound schema has no tor type
    // (sing-box likewise has no tor egress — both systems consume Tor as
    // a managed tor process/external client). Import surface: the
    // ClashProxyType enum is closed with no catch-all, so a foreign tor
    // node fails by name at parse time (same posture as all out-of-catalog
    // types, never a silent node drop); export surface: IR Tor nodes are
    // skipped by name under the Reject convention (observable in the
    // skipped list).
    let yaml_content = r#"
proxies:
  - name: "test-tor"
    type: tor

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let err = converter
        .parse(yaml_content)
        .expect_err("the tor type should be rejected at parse time");
    let msg = format!("{err:#}");
    assert!(msg.contains("tor"), "should name tor: {msg}");

    let config = rillane_config::RillaneConfig {
            routing: rillane_config::RoutingConfig {
                default_node: "rt-tor".into(),
                ..Default::default()
            },
            egress: vec![rillane_config::EgressDescriptor {
                name: "rt-tor".into(),
                spec: EgressConfig::Tor {
                    proxy: Some("http://10.0.0.1:7897".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
    let (yaml, report) = crate::clash_export::ClashExporter.export(&config).unwrap();
    assert!(
        report.exported_proxies.is_empty(),
        "tor has no Clash counterpart and must not produce a node: {report:?}"
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.contains("rt-tor") && s.contains("tor")),
        "the skipped list should record the tor skip by name: {report:?}"
    );
    assert!(
        yaml.contains("proxies: []"),
        "the proxies node table must not contain a tor node:\n{yaml}"
    );
}

#[test]
fn test_vmess_ws_opts_path_and_host_converted() {
    // Regression: ws transport parameters for Clash vmess/vless live in
    // the `ws-opts` block per the spec (path / headers.Host), while flat
    // `path`/`host` are used by only a few variants — without the block
    // serde silently drops them → path/host always None after conversion,
    // so ws nodes could only connect to `/` with no Host camouflage and
    // ws+tls nodes would fail the handshake with a real server.
    let yaml_content = r#"
proxies:
  - name: "vm-wsopts"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    servername: vm.test
    skip-cert-verify: true
    ws-opts:
      path: /vmws
      headers:
        Host: vm.test
  - name: "vl-wsopts"
    type: vless
    server: 127.0.0.1
    port: 8444
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: ws
    tls: true
    servername: vm.test
    ws-opts:
      path: /vl
      headers:
        host: lower.test
  - name: "vm-flat"
    type: vmess
    server: 127.0.0.1
    port: 8445
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: ws
    path: /flat
    host: flat.test

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash = converter.parse(yaml_content).unwrap();
    let rillane = converter.convert_to_rillane(&clash).unwrap();

    let grab = |name: &str| -> (Option<String>, Option<Vec<String>>) {
        let egress = rillane
            .egress
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing egress {name}"));
        match &egress.spec {
            EgressConfig::Vmess { path, host, .. } => (path.clone(), host.clone()),
            EgressConfig::Vless { path, host, .. } => (path.clone(), host.clone()),
            other => panic!("unexpected egress config: {other:?}"),
        }
    };

    assert_eq!(
        grab("vm-wsopts"),
        (Some("/vmws".into()), Some(vec!["vm.test".into()]))
    );
    assert_eq!(
        grab("vl-wsopts"),
        (Some("/vl".into()), Some(vec!["lower.test".into()]))
    );
    // Flat keys (legacy variants) still work and take precedence over
    // same-named keys inside the block
    assert_eq!(
        grab("vm-flat"),
        (Some("/flat".into()), Some(vec!["flat.test".into()]))
    );

    // No path inside ws-opts falls back to None (the connector fills `/`)
    let only_headers = "proxies:\n  - name: n\n    type: vmess\n    server: h\n    port: 1\n    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3\n    network: ws\n    ws-opts:\n      headers:\n        Host: h.test\nproxy-groups: []\nrules: []\n";
    let c2 = converter.parse(only_headers).unwrap();
    assert_eq!(c2.proxies[0].ws_path(), None);
    assert_eq!(c2.proxies[0].ws_host(), Some("h.test".to_string()));
}

#[test]
fn test_httpupgrade_opts_converted_for_vmess_and_vless() {
    // httpupgrade transport (mihomo canonical block key httpupgrade-opts:
    // path / headers.Host): network passes through unchanged, path/host
    // are taken from the block; flat keys take precedence. When the block
    // is missing path/host = None (the connector fills `/`).
    let yaml_content = r#"
proxies:
  - name: "vm-hu"
    type: vmess
    server: 127.0.0.1
    port: 8447
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    network: httpupgrade
    tls: true
    servername: vm.test
    httpupgrade-opts:
      path: /vmhu
      headers:
        Host: hu.test
  - name: "vl-hu"
    type: vless
    server: 127.0.0.1
    port: 8448
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: httpupgrade
    tls: true
    servername: vm.test
    httpupgrade-opts:
      path: /vlhu
      headers:
        host: lower.test

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash = converter.parse(yaml_content).unwrap();
    let rillane = converter.convert_to_rillane(&clash).unwrap();

    let grab = |name: &str| -> (String, Option<String>, Option<Vec<String>>) {
        let egress = rillane
            .egress
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing egress {name}"));
        match &egress.spec {
            EgressConfig::Vmess {
                network,
                path,
                host,
                ..
            } => (network.clone(), path.clone(), host.clone()),
            EgressConfig::Vless {
                network,
                path,
                host,
                ..
            } => (network.clone(), path.clone(), host.clone()),
            other => panic!("unexpected egress config: {other:?}"),
        }
    };

    let (network, path, host) = grab("vm-hu");
    assert_eq!(network, "httpupgrade");
    assert_eq!(path.as_deref(), Some("/vmhu"));
    assert_eq!(host, Some(vec!["hu.test".to_string()]));

    let (network, path, host) = grab("vl-hu");
    assert_eq!(network, "httpupgrade");
    assert_eq!(path.as_deref(), Some("/vlhu"));
    assert_eq!(host, Some(vec!["lower.test".to_string()]));

    // Block missing: path/host are both None (the connector fills `/`,
    // and Host falls back to sni/server)
    let bare = "proxies:\n  - name: n\n    type: vmess\n    server: h\n    port: 1\n    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3\n    network: httpupgrade\nproxy-groups: []\nrules: []\n";
    let c2 = converter.parse(bare).unwrap();
    assert_eq!(c2.proxies[0].httpupgrade_path(), None);
    assert_eq!(c2.proxies[0].httpupgrade_host(), None);
}

#[test]
fn test_grpc_opts_service_name_converted() {
    // grpc transport: the canonical Clash block key
    // grpc-opts.grpc-service-name → grpc_service_name (network=grpc without
    // a service name is intercepted by RuntimeBuilder at build time)
    let yaml_content = r#"
proxies:
  - name: "vm-grpc"
    type: vmess
    server: 127.0.0.1
    port: 8446
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: grpc
    tls: true
    servername: vm.test
    grpc-opts:
      grpc-service-name: GunService
  - name: "tr-grpc"
    type: trojan
    server: 127.0.0.1
    port: 8447
    password: pass
    network: grpc
    skip-cert-verify: true
    grpc-opts:
      grpc-service-name: TrSvc

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash = converter.parse(yaml_content).unwrap();
    let rillane = converter.convert_to_rillane(&clash).unwrap();

    let grab = |name: &str| -> (String, Option<String>) {
        let egress = rillane
            .egress
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing egress {name}"));
        match &egress.spec {
            EgressConfig::Vmess {
                network,
                grpc_service_name,
                ..
            }
            | EgressConfig::Vless {
                network,
                grpc_service_name,
                ..
            }
            | EgressConfig::Trojan {
                network,
                grpc_service_name,
                ..
            } => (network.clone(), grpc_service_name.clone()),
            other => panic!("unexpected egress config: {other:?}"),
        }
    };

    assert_eq!(grab("vm-grpc"), ("grpc".into(), Some("GunService".into())));
    assert_eq!(grab("tr-grpc"), ("grpc".into(), Some("TrSvc".into())));
}

#[test]
fn vmess_packet_encoding_non_raw_refused_by_name() {
    // RIL-130: non-raw vmess packet encoding is not shipped (the sing-vmess
    // mux/chunk carrier is not in-house) — G1-6 convention: config-level
    // errors on supported types are named hard errors, no silent downgrade
    // to raw and no silent node drop; the raw value is allowed (it enters
    // the model via the same key as the vless surface)
    let yaml_content = r#"
proxies:
  - name: "vm-xudp"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    cipher: auto
    packet-encoding: xudp
proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml_content).unwrap();
    let err = converter
        .convert_to_rillane(&clash)
        .expect_err("non-raw vmess packet encoding must be rejected by name");
    let msg = format!("{err:#}");
    assert!(msg.contains("VMess packet-encoding"), "{msg}");
    assert!(msg.contains("only raw is deliverable"), "{msg}");
    assert!(msg.contains("xudp"), "name the current value: {msg}");

    // The raw value is allowed and enters the same vless key (the vmess IR
    // has no such field — raw is the in-repo UDP surface, carried neither
    // as a field nor as a downgrade)
    let raw_yaml = yaml_content
        .replace("packet-encoding: xudp", "packet-encoding: raw")
        .replace("type: vmess", "type: vless");
    let clash = converter.parse(&raw_yaml).unwrap();
    let rillane = converter.convert_to_rillane(&clash).unwrap();
    match &rillane.egress[0].spec {
        EgressConfig::Vless {
            packet_encoding, ..
        } => {
            assert_eq!(
                packet_encoding.as_deref(),
                Some("raw"),
                "raw should enter the IR"
            );
        }
        other => panic!("unexpected egress config: {other:?}"),
    }
}

#[test]
fn test_h2_opts_converted_for_vmess_and_vless() {
    // h2 transport: the canonical Clash block keys h2-opts.host (scalar or
    // array) / h2-opts.path → flat path/host fields (network=h2 without
    // path errors at the protocol connector's handshake)
    let yaml_content = r#"
proxies:
  - name: "vm-h2"
    type: vmess
    server: 127.0.0.1
    port: 8446
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: h2
    tls: true
    servername: vm.test
    h2-opts:
      host:
        - cdn.example.com
      path: /h2path
  - name: "vl-h2"
    type: vless
    server: 127.0.0.1
    port: 8447
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: h2
    tls: true
    servername: vl.test
    h2-opts:
      host: [alt.example.com]
      path: /h2vl

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash = converter.parse(yaml_content).unwrap();
    let rillane = converter.convert_to_rillane(&clash).unwrap();

    let grab = |name: &str| -> (String, Option<String>, Option<Vec<String>>) {
        let egress = rillane
            .egress
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing egress {name}"));
        match &egress.spec {
            EgressConfig::Vmess {
                network,
                path,
                host,
                ..
            }
            | EgressConfig::Vless {
                network,
                path,
                host,
                ..
            } => (network.clone(), path.clone(), host.clone()),
            other => panic!("unexpected egress config: {other:?}"),
        }
    };

    assert_eq!(
        grab("vm-h2"),
        (
            "h2".into(),
            Some("/h2path".into()),
            Some(vec!["cdn.example.com".into()])
        )
    );
    assert_eq!(
        grab("vl-h2"),
        (
            "h2".into(),
            Some("/h2vl".into()),
            Some(vec!["alt.example.com".into()])
        )
    );
}

#[test]
fn test_vmess_skip_cert_verify_kebab_key_not_dropped() {
    // Regression: the canonical Clash key is kebab-case
    // `skip-cert-verify`; without rename_all or a field alias serde
    // silently dropped the key → conversion always false and self-signed
    // handshakes failed. With the alias fix the kebab key must work, and
    // the snake key (legacy) stays compatible.
    let yaml_content = r#"
proxies:
  - name: "vm-kebab"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: 127.0.0.1
    network: ws
    ws-opts:
      path: /vws
    skip-cert-verify: true
  - name: "vm-snake"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    tls: true
    skip_cert_verify: true

proxy-groups: []
rules: []
        "#;

    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    assert_eq!(clash_config.proxies.len(), 2);
    assert!(clash_config.proxies[0].skip_cert_verify);
    assert!(clash_config.proxies[1].skip_cert_verify);

    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    for name in ["vm-kebab", "vm-snake"] {
        let egress = rillane_config
            .egress
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing egress {name}"));
        match &egress.spec {
            EgressConfig::Vmess {
                skip_cert_verify, ..
            } => assert!(
                skip_cert_verify,
                "skip_cert_verify of {name} was not passed through"
            ),
            other => panic!("unexpected egress config: {:?}", other),
        }
    }
}

#[test]
fn test_proxy_type_conversion() {
    let converter = ClashConverter::new();

    assert_eq!(
        converter
            .convert_group_type_to_strategy(ClashProxyGroupType::Select)
            .unwrap(),
        Strategy::Fixed
    );
    assert_eq!(
        converter
            .convert_group_type_to_strategy(ClashProxyGroupType::UrlTest)
            .unwrap(),
        Strategy::Latency
    );
    // RIL-013: LB/relay sub-key dispatch is in the caller; here they
    // directly error and no longer produce Weighted
    assert!(converter
        .convert_group_type_to_strategy(ClashProxyGroupType::LoadBalance)
        .is_err());
    assert!(converter
        .convert_group_type_to_strategy(ClashProxyGroupType::Relay)
        .is_err());
}

#[test]
fn test_proxy_validation() {
    let converter = ClashConverter::new();

    let valid_proxy = ClashProxy {
        name: "test".to_string(),
        proxy_type: ClashProxyType::Ss,
        server: "example.com".to_string(),
        port: 8388,
        cipher: Some("aes-256-gcm".to_string()),
        password: Some("password".to_string()),
        ..Default::default()
    };
    assert!(converter.is_valid_proxy(&valid_proxy));

    let invalid_proxy = ClashProxy {
        name: "test".to_string(),
        proxy_type: ClashProxyType::Ss,
        server: "".to_string(),
        port: 0,
        cipher: None,
        password: None,
        ..Default::default()
    };
    assert!(!converter.is_valid_proxy(&invalid_proxy));
}

#[test]
fn test_proxy_type_counting() {
    let proxies = vec![
        ClashProxy {
            name: "ss1".to_string(),
            proxy_type: ClashProxyType::Ss,
            server: "example.com".to_string(),
            port: 8388,
            ..Default::default()
        },
        ClashProxy {
            name: "ss2".to_string(),
            proxy_type: ClashProxyType::Ss,
            server: "example.org".to_string(),
            port: 8388,
            ..Default::default()
        },
        ClashProxy {
            name: "vmess1".to_string(),
            proxy_type: ClashProxyType::Vmess,
            server: "example.net".to_string(),
            port: 443,
            ..Default::default()
        },
    ];

    let counts = ClashConverter::count_proxy_types(&proxies);
    assert_eq!(counts.get(&ClashProxyType::Ss), Some(&2));
    assert_eq!(counts.get(&ClashProxyType::Vmess), Some(&1));
    assert_eq!(counts.get(&ClashProxyType::Http), None);
}
