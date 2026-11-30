//! Protocol catalog admission acceptance (RIL-104): non-admitted/uncatalogued egress types are rejected at
//! assembly time with a named stable reason code — unreviewed config never enters the hot path (before any
//! connector is built); the catalog's UDP capability column agrees with the runtime's build-time capability
//! scan (udp-relay-path §3.1 semantics).

use rillane_config::{
    protocol_catalog, ControlConfig, EgressConfig, EgressDescriptor, IngressConfig,
    IngressDescriptor, RillaneConfig, RoutingConfig, TelemetryConfig, UdpConfig,
};
use rillane_runtime::{RuntimeBuilder, RuntimeConfig};

/// Assemblable config shell (independent of subscription output — this acceptance writes the IR surface by hand)
fn shell(egress: Vec<EgressDescriptor>, default_node: &str, udp_enabled: bool) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: TelemetryConfig {
            log_level: "warn".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "admission-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: Some(false),
            },
        }],
        egress,
        routing: RoutingConfig {
            default_node: default_node.to_string(),
            ..Default::default()
        },
        udp: UdpConfig {
            enabled: udp_enabled,
            ..Default::default()
        },
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    }
}

fn opts() -> RuntimeConfig {
    RuntimeConfig {
        enable_hot_reload: false,
        ..RuntimeConfig::default()
    }
}

fn direct_node() -> EgressDescriptor {
    EgressDescriptor {
        name: "direct-out".to_string(),
        spec: EgressConfig::Direct,
    }
}

/// Hysteria v1 node (RIL-109 admitted: in-tree implementation, carrier = QUIC over native UDP;
/// parameters are parameterized — protocol/obfs combinations drive carrier-negative samples)
#[allow(clippy::too_many_arguments)]
fn hysteria_node_params(
    name: &str,
    protocol: &str,
    obfs: Option<&str>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
) -> EgressDescriptor {
    EgressDescriptor {
        name: name.to_string(),
        spec: EgressConfig::Hysteria {
            server: "203.0.113.7".to_string(),
            port: 443,
            password: "REDACTED".to_string(),
            protocol: protocol.to_string(),
            up_mbps,
            down_mbps,
            auth: None,
            auth_str: None,
            obfs: obfs.map(str::to_string),
            obfs_param: obfs.map(|_| "30:REDACTED".to_string()),
            server_name: None,
            skip_cert_verify: false,
            alpn: None,
        },
    }
}

fn hysteria_node() -> EgressDescriptor {
    hysteria_node_params("hy1-node", "udp", None, None, None)
}

fn hysteria2_node() -> EgressDescriptor {
    EgressDescriptor {
        name: "hy2-out".to_string(),
        spec: EgressConfig::Hysteria2 {
            server: "203.0.113.8".to_string(),
            port: 443,
            password: "REDACTED".to_string(),
            mport: None,
            obfs: None,
            obfs_param: None,
            server_name: None,
            skip_cert_verify: false,
            alpn: None,
        },
    }
}

/// Catalog semantics (after the RIL-109 flip): all catalog entries are admitted and carry evidence anchors
/// and backend-selection conclusions — the assembly-time "not admitted" rejection path is now purely defensive
/// (no catalog entry can trigger it; regressions are pinned by catalog unit tests); types outside the catalog
/// are always Unknown (named by the subscription conversion/diagnostics surface).
#[test]
fn catalog_entries_all_admitted_with_evidence() {
    assert_eq!(
        protocol_catalog::CATALOG.len(),
        27,
        "all 27 catalog entries"
    );
    for e in protocol_catalog::CATALOG {
        let evidence = e
            .evidence()
            .unwrap_or_else(|| panic!("{} already admitted must carry an evidence anchor", e.kind));
        assert!(
            evidence.starts_with("protocol-backends.md#"),
            "{} evidence anchor semantics: {evidence}",
            e.kind
        );
        assert!(
            !matches!(e.backend, protocol_catalog::Backend::None),
            "{} already admitted must have a backend-selection conclusion",
            e.kind
        );
        assert_eq!(
            protocol_catalog::admission(e.kind),
            protocol_catalog::Admission::Admitted(e),
            "{} admission decision is stable",
            e.kind
        );
    }
    // Hysteria v1 specifics (RIL-109): in-tree implementation + UDP datagram carriage
    let hy = protocol_catalog::entry_for("hysteria").expect("catalogued");
    assert!(hy.udp, "RIL-109 datagram surface is carried");
    assert!(
        matches!(
            hy.backend,
            protocol_catalog::Backend::InTree {
                path: "crates/rillane-protocols/src/outbound/hysteria.rs"
            }
        ),
        "hysteria backend = in-tree: {:?}",
        hy.backend
    );
    // shadow-tls combo specifics (RIL-110): in-tree implementation + carrier has no UDP surface (combo judged negative)
    let st = protocol_catalog::entry_for("shadowsocks-shadow-tls").expect("catalogued");
    assert!(
        !st.udp,
        "RIL-110 carrier and inner SS combo both lack a UDP surface"
    );
    assert!(
        matches!(
            st.backend,
            protocol_catalog::Backend::InTree {
                path: "crates/rillane-protocols/src/outbound/shadowtls.rs"
            }
        ),
        "shadow-tls combo backend = in-tree: {:?}",
        st.backend
    );
    // snell specifics (RIL-111): in-tree implementation + no UDP surface (datagram surface not delivered)
    let sn = protocol_catalog::entry_for("snell").expect("catalogued");
    assert!(
        !sn.udp,
        "RIL-111 TCP segment in-tree; UDP datagram surface not delivered"
    );
    assert!(
        matches!(
            sn.backend,
            protocol_catalog::Backend::InTree {
                path: "crates/rillane-protocols/src/outbound/snell.rs"
            }
        ),
        "snell backend = in-tree: {:?}",
        sn.backend
    );
    // ssh specifics (RIL-113): russh carrier + no UDP surface (direct-tcpip is TCP only)
    let ssh = protocol_catalog::entry_for("ssh").expect("catalogued");
    assert!(
        !ssh.udp,
        "RIL-113 direct-tcpip is TCP-only; UDP surface not delivered"
    );
    assert!(
        matches!(
            ssh.backend,
            protocol_catalog::Backend::Library {
                crate_name: "russh",
                version_req: "0.65",
                license: "Apache-2.0"
            }
        ),
        "ssh backend = russh library carrier: {:?}",
        ssh.backend
    );
    // tor specifics (RIL-114): arti-client carrier + no UDP surface (client streams are TCP only)
    let tor = protocol_catalog::entry_for("tor").expect("catalogued");
    assert!(
        !tor.udp,
        "RIL-114 client egress streams are TCP only; UDP surface not delivered"
    );
    assert!(
        matches!(
            tor.backend,
            protocol_catalog::Backend::Library {
                crate_name: "arti-client",
                version_req: "0.48",
                license: "MIT OR Apache-2.0"
            }
        ),
        "tor backend = arti-client library carrier: {:?}",
        tor.backend
    );
    // shadowquic specifics (RIL-118): shadowquic library carrier + no UDP surface
    // (neither over-datagram nor over-stream UDP relay surface is delivered)
    let sq = protocol_catalog::entry_for("shadowquic").expect("catalogued");
    assert!(
        !sq.udp,
        "RIL-118 library-carried TCP surface; neither UDP relay surface delivered"
    );
    assert!(
        matches!(
            sq.backend,
            protocol_catalog::Backend::Library {
                crate_name: "shadowquic",
                version_req: "0.4.12",
                license: "MIT"
            }
        ),
        "shadowquic backend = shadowquic library carrier: {:?}",
        sq.backend
    );
    // masque specifics (RIL-120): RFC 9298 CONNECT-UDP in-tree client surface
    // (TCP + UDP surfaces delivered; connection reuse pool and mihomo key-tunnel surface not delivered)
    let mq = protocol_catalog::entry_for("masque").expect("catalogued");
    assert!(mq.udp, "RIL-120 CONNECT-UDP datagram surface delivered");
    assert!(
        matches!(
            mq.backend,
            protocol_catalog::Backend::InTree {
                path: "crates/rillane-protocols/src/outbound/masque.rs"
            }
        ),
        "masque backend = in-tree: {:?}",
        mq.backend
    );
    // cloudflared specifics (RIL-128): in-tree client surface (WS-over-TLS dialing the CF tunnel public
    // hostname; carrier libcfd 0.2.0 is only a dev-dependency for the acceptance gate)
    // + no UDP surface
    let cf = protocol_catalog::entry_for("cloudflared").expect("catalogued");
    assert!(
        !cf.udp,
        "RIL-128 client surface is TCP streams only; UDP surface not delivered"
    );
    assert!(
        matches!(
            cf.backend,
            protocol_catalog::Backend::InTree {
                path: "crates/rillane-protocols/src/outbound/cloudflared.rs"
            }
        ),
        "cloudflared backend = in-tree: {:?}",
        cf.backend
    );
    for unknown in ["ss", ""] {
        assert_eq!(
            protocol_catalog::admission(unknown),
            protocol_catalog::Admission::Unknown,
            "out-of-catalog type {unknown} should be Unknown"
        );
    }
}

/// Hysteria v1 assembly surface (RIL-109): the basic combination assembles successfully as the default (all
/// TCP factory variants exhaustively covered — compile-time fallback after the hysteria arm was added); with UDP
/// enabled the basic combination assembles a datagram connector successfully, while carrier-negative combinations
/// (obfs packet-layer transport) are named by the build-time capability scan.
#[test]
fn hysteria_assembly_carrier_gate() {
    // Positive: default=hy1-node (basic combination, default rates) → assembles successfully (assembly only, no start)
    let cfg = shell(vec![direct_node(), hysteria_node()], "hy1-node", false);
    let _ok_runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("hysteria basic combination assembled successfully (RIL-109 in-tree surface)");

    // Positive: UDP on + hysteria (catalog udp=true) → datagram connector registered, assembly succeeds
    let cfg = shell(vec![direct_node(), hysteria_node()], "hy1-node", true);
    let _ok_runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("hysteria UDP datagram surface assembled successfully");

    // Negative: UDP on + obfs packet-layer transport (replaces the whole QUIC payload) → capability scan names and rejects
    let obfs_node = hysteria_node_params("hy1-obfs", "udp", Some("salamander"), None, None);
    let cfg = shell(vec![direct_node(), obfs_node], "hy1-obfs", true);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!(
            "a packet-layer transport node in the UDP-reachable set must be rejected at build time"
        );
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("do not support UDP forwarding"),
        "capability scan named: {rendered}"
    );
    assert!(rendered.contains("hy1-obfs"), "named node: {rendered}");

    // Negative: UDP on + protocol other than "udp" (no QUIC carrier) → capability scan names and rejects
    let faketcp_node = hysteria_node_params("hy1-faketcp", "faketcp", None, None, None);
    let cfg = shell(vec![direct_node(), faketcp_node], "hy1-faketcp", true);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("a non-QUIC carrier node in the UDP-reachable set must be rejected at build time");
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("do not support UDP forwarding"),
        "capability scan named: {rendered}"
    );
    assert!(rendered.contains("hy1-faketcp"), "named node: {rendered}");
}

/// HTTP proxy node (catalog udp=false — CONNECT is tunnel-only)
fn http_node() -> EgressDescriptor {
    EgressDescriptor {
        name: "http-out".to_string(),
        spec: EgressConfig::Http {
            server: "203.0.113.10".to_string(),
            port: 8080,
            username: None,
            password: None,
            tls: false,
            skip_cert_verify: false,
            sni: None,
            tls_fingerprint: None,
        },
    }
}

/// Catalog UDP capability column matches the build-time scan: hysteria2 is admitted and its UDP datagram
/// surface ships with RIL-133 (catalog udp=true) — the basic combination (no obfs) assembles successfully as the
/// default; with UDP enabled, a type without UDP (http, catalog udp=false) is still named and rejected
/// (the scan judges by capability, not by a blanket rule).
#[test]
fn catalog_udp_column_matches_build_scan() {
    let entry = protocol_catalog::entry_for("hysteria2").expect("catalogued");
    assert!(
        entry.udp,
        "hysteria2 UDP datagram surface carried (RIL-133 catalog semantics)"
    );

    // Positive: default=hy2-out (basic combination) → produces a UDP connector, assembly succeeds (assembly
    // only, no start — no network-surface dependency)
    let cfg = shell(vec![direct_node(), hysteria2_node()], "hy2-out", true);
    let _ok_runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("hysteria2 basic combination assembled successfully (RIL-133 datagram surface)");

    // Negative: UDP on + http (catalog udp=false) → capability scan names and rejects
    let cfg = shell(vec![direct_node(), http_node()], "http-out", true);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("a node without UDP in the UDP-reachable set must be rejected at build time");
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("do not support UDP forwarding"),
        "capability scan named: {rendered}"
    );
    assert!(rendered.contains("http-out"), "named node: {rendered}");
    assert!(rendered.contains("http"), "named type: {rendered}");

    // Positive control: UDP on + direct only (catalog udp=true) assembles successfully
    let cfg = shell(vec![direct_node()], "direct-out", true);
    let _ok_runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("type with catalog UDP column true assembled successfully");
}

/// vless node (RIL-130: packet-encoding allowlist validated at build time; tcp plaintext —
/// packet encoding applies only to the UDP surface, unrelated to TLS)
fn vless_packet_node(encoding: Option<&str>) -> EgressDescriptor {
    EgressDescriptor {
        name: "vl-packet".to_string(),
        spec: EgressConfig::Vless {
            server: "127.0.0.1".to_string(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            flow: None,
            reality: None,
            network: "tcp".to_string(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            packet_encoding: encoding.map(str::to_string),
            tls: false,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        },
    }
}

#[test]
fn vless_packet_encoding_whitelist_enforced_at_build() {
    // Negative: out-of-allowlist value named and rejected at build time (same semantics as xhttp mode)
    let cfg = shell(
        vec![direct_node(), vless_packet_node(Some("smux"))],
        "direct-out",
        false,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("out-of-allowlist packet encoding must be rejected at build time");
    };
    let rendered = format!("{err:#}");
    assert!(rendered.contains("raw/xudp/packetaddr"), "{rendered}");
    assert!(rendered.contains("smux"), "named current value: {rendered}");
    assert!(rendered.contains("vl-packet"), "named egress: {rendered}");

    // Positive: in-allowlist values (raw/xudp/packetaddr) and absence all assemble
    for enc in [None, Some("raw"), Some("xudp"), Some("packetaddr")] {
        let cfg = shell(
            vec![direct_node(), vless_packet_node(enc)],
            "direct-out",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|err| panic!("in-allowlist value {enc:?} must assemble: {err:#}"));
    }
}

// ---------- grpc-opts stream-reuse knob key admission (RIL-130) ----------

fn grpc_reuse_knobs() -> Option<rillane_config::GrpcReuseConfig> {
    Some(rillane_config::GrpcReuseConfig {
        max_connections: Some(2),
        min_streams: Some(1),
        max_streams: Some(4),
    })
}

/// vmess/vless/trojan family nodes: network and grpc_reuse knobs are parameterized
fn gun_knob_node(
    proto: &str,
    network: &str,
    reuse: Option<rillane_config::GrpcReuseConfig>,
) -> EgressDescriptor {
    let name = format!("gr-{proto}");
    let spec = match proto {
        "vmess" => EgressConfig::Vmess {
            server: "127.0.0.1".to_string(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            alter_id: 0,
            security: "auto".to_string(),
            network: network.to_string(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".to_string()),
            grpc_reuse: reuse,
            tls: true,
            skip_cert_verify: false,
            sni: Some("localhost".to_string()),
            alpn: None,
            tls_fingerprint: None,
        },
        "vless" => EgressConfig::Vless {
            server: "127.0.0.1".to_string(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            flow: None,
            reality: None,
            network: network.to_string(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".to_string()),
            grpc_reuse: reuse,
            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: Some("localhost".to_string()),
            alpn: None,
            tls_fingerprint: None,
        },
        _ => EgressConfig::Trojan {
            server: "127.0.0.1".to_string(),
            port: 443,
            password: "gr-acceptance".to_string(),
            network: network.to_string(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".to_string()),
            grpc_reuse: reuse,
            tls: true,
            skip_cert_verify: false,
            sni: Some("localhost".to_string()),
            alpn: None,
            tls_fingerprint: None,
        },
    };
    EgressDescriptor { name, spec }
}

#[test]
fn grpc_reuse_knobs_refused_on_non_grpc_network_at_build() {
    // Negative: knob key present on a non-grpc transport → named rejection at build time (three families × tcp/ws)
    for proto in ["vmess", "vless", "trojan"] {
        for network in ["tcp", "ws"] {
            let cfg = shell(
                vec![
                    direct_node(),
                    gun_knob_node(proto, network, grpc_reuse_knobs()),
                ],
                "direct-out",
                false,
            );
            let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
                panic!(
                    "{proto}/{network} carrying a stream-reuse knob must be rejected at build time"
                );
            };
            let rendered = format!("{err:#}");
            assert!(
                rendered.contains("may be carried only on network=grpc"),
                "{proto}/{network}: {rendered}"
            );
            assert!(
                rendered.contains(network),
                "named current transport: {rendered}"
            );
            assert!(
                rendered.contains(&format!("gr-{proto}")),
                "named egress: {rendered}"
            );
        }
    }

    // Additional negative: with the knob absent (None), non-grpc networks still assemble (no false positives)
    for proto in ["vmess", "vless", "trojan"] {
        let cfg = shell(
            vec![direct_node(), gun_knob_node(proto, "tcp", None)],
            "direct-out",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|err| panic!("{proto}/tcp without a knob must assemble: {err:#}"));
    }
}

#[test]
fn grpc_reuse_knobs_assemble_on_grpc_network() {
    // Positive: network=grpc + knob assembles for all three families (the build-time check only validates key
    // placement; knob semantics are consumed by the connector gun surface — covered by grpc_gun_contract with a real peer)
    for proto in ["vmess", "vless", "trojan"] {
        let cfg = shell(
            vec![
                direct_node(),
                gun_knob_node(proto, "grpc", grpc_reuse_knobs()),
            ],
            "direct-out",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|err| panic!("{proto}/grpc + knob must assemble: {err:#}"));
    }
}

// ---------- RIL-134: Shadowsocks ingress assembly surface ----------

fn ss_ingress_shell(
    ingress: Vec<IngressDescriptor>,
    default_node: &str,
    udp_enabled: bool,
) -> RillaneConfig {
    let mut cfg = shell(vec![direct_node()], default_node, udp_enabled);
    cfg.ingress = ingress;
    cfg
}

fn ss_ingress_node(method: &str, password: &str, udp_enabled: Option<bool>) -> IngressDescriptor {
    IngressDescriptor {
        name: "ss-in".to_string(),
        spec: IngressConfig::Shadowsocks {
            bind: "127.0.0.1:0".to_string(),
            method: method.to_string(),
            password: password.to_string(),
            udp_enabled,
        },
    }
}

/// Build-time named rejections (same semantics as egress): none is not admitted, uncompiled method names are
/// rejected, and SS2022 password shape (base64/exact key length) is rejected
#[test]
fn shadowsocks_ingress_refused_at_assembly_for_bad_method() {
    let cases = [
        ("none", "whatever", "no encryption"),
        ("rc4-md5", "whatever", "unsupported encryption method"),
        ("2022-blake3-aes-128-gcm", "not-base64!!", "base64"),
    ];
    for (method, password, expect) in cases {
        let cfg = ss_ingress_shell(
            vec![ss_ingress_node(method, password, None)],
            "direct-main",
            true,
        );
        let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
            panic!("method={method} with a bad shape must be rejected at assembly time");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expect),
            "method={method} should contain '{expect}': {msg}"
        );
    }
}

/// SS2022 wrong key length (aes-128 needs 16B, given 32B) rejected at assembly time
#[test]
fn shadowsocks_ingress_refused_at_assembly_for_ss2022_key_length() {
    use base64::Engine as _;
    let long = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let cfg = ss_ingress_shell(
        vec![ss_ingress_node("2022-blake3-aes-128-gcm", &long, None)],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("SS2022 wrong length must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("key length must be 16"),
        "should name the key length: {msg}"
    );
}

/// Positive control: valid method/password assembles successfully — includes the WARN combination of
/// udp_enabled: Some(true) with global udp.enabled=false (ingress-level UDP gate semantics match socks5)
#[test]
fn shadowsocks_ingress_assembles_with_valid_credentials() {
    use base64::Engine as _;
    let key = base64::engine::general_purpose::STANDARD.encode([9u8; 16]);
    for (method, password) in [
        ("aes-256-gcm", "valid-sample-password"),
        ("2022-blake3-aes-128-gcm", key.as_str()),
    ] {
        let cfg = ss_ingress_shell(
            vec![ss_ingress_node(method, password, Some(true))],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| panic!("method={method} must assemble successfully: {e}"));
    }
}

// ---------- RIL-135: Trojan ingress assembly surface ----------

fn trojan_ingress_node(
    bind: &str,
    password: &str,
    cert: &str,
    cert_key: &str,
    udp_enabled: Option<bool>,
) -> IngressDescriptor {
    IngressDescriptor {
        name: "tj-in".to_string(),
        spec: IngressConfig::Trojan {
            bind: bind.to_string(),
            password: password.to_string(),
            cert: cert.to_string(),
            cert_key: cert_key.to_string(),
            udp_enabled,
        },
    }
}

/// rcgen self-signed TLS material (SAN=localhost; client skip_cert_verify does not check the chain)
fn self_signed_tls_material() -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen self-signed");
    (certified.cert.pem(), certified.key_pair.serialize_pem())
}

/// Build-time named rejection (empty password / garbage PEM TLS material) — exposed at startup
#[test]
fn trojan_ingress_refused_at_assembly_for_bad_material() {
    let cfg = ss_ingress_shell(
        vec![trojan_ingress_node(
            "127.0.0.1:0",
            "",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("empty password must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("password must not be empty"),
        "should name the empty password: {msg}"
    );

    let cfg = ss_ingress_shell(
        vec![trojan_ingress_node(
            "127.0.0.1:0",
            "pw",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("garbage TLS material must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PEM"),
        "should name the material parse failure: {msg}"
    );
}

/// Positive control: valid TLS material + password assemble successfully — includes the WARN combination of
/// udp_enabled: Some(true) with global udp.enabled=false (ingress-level UDP gate semantics match socks5)
#[test]
fn trojan_ingress_assembles_with_valid_credentials() {
    let (cert, key) = self_signed_tls_material();
    for (password, udp) in [("tj-valid-password", Some(true)), ("tj-min", None)] {
        let cfg = ss_ingress_shell(
            vec![trojan_ingress_node(
                "127.0.0.1:0",
                password,
                &cert,
                &key,
                udp,
            )],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| panic!("password={password} must assemble successfully: {e}"));
    }
}

/// RIL-136 VLESS ingress descriptor (assembly surface: bind/uuid/cert/cert_key/udp_enabled)
fn vless_ingress_node(
    bind: &str,
    uuid: &str,
    cert: &str,
    cert_key: &str,
    udp_enabled: Option<bool>,
) -> IngressDescriptor {
    IngressDescriptor {
        name: "vl-in".to_string(),
        spec: IngressConfig::Vless {
            bind: bind.to_string(),
            uuid: uuid.to_string(),
            cert: cert.to_string(),
            cert_key: cert_key.to_string(),
            udp_enabled,
        },
    }
}

/// Build-time named rejection (invalid uuid / garbage PEM TLS material) — exposed at startup
#[test]
fn vless_ingress_refused_at_assembly_for_bad_material() {
    let cfg = ss_ingress_shell(
        vec![vless_ingress_node(
            "127.0.0.1:0",
            "not-a-uuid",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("invalid uuid must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("uuid"), "should name uuid: {msg}");

    let cfg = ss_ingress_shell(
        vec![vless_ingress_node(
            "127.0.0.1:0",
            "b831381d-6324-4d2a-b1e7-1bf75a1db7b3",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("garbage TLS material must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PEM"),
        "should name the material parse failure: {msg}"
    );
}

/// Positive control: valid TLS material + uuid assemble successfully — includes the WARN combination of
/// udp_enabled: Some(true) with global udp.enabled=false (ingress-level UDP gate semantics match socks5/trojan)
#[test]
fn vless_ingress_assembles_with_valid_credentials() {
    let (cert, key) = self_signed_tls_material();
    for (uuid, udp) in [
        ("b831381d-6324-4d2a-b1e7-1bf75a1db7b3", Some(true)),
        ("47840d09-1911-4ef9-b5e3-30687d1f532f", None),
    ] {
        let cfg = ss_ingress_shell(
            vec![vless_ingress_node("127.0.0.1:0", uuid, &cert, &key, udp)],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| panic!("uuid={uuid} must assemble successfully: {e}"));
    }
}

/// RIL-137 VMess ingress descriptor (assembly surface: bind/uuid/udp_enabled; bare TCP carriage,
/// no TLS material — the AEAD header is the authentication surface)
#[allow(clippy::too_many_arguments)]
fn vmess_ingress_node(bind: &str, uuid: &str, udp_enabled: Option<bool>) -> IngressDescriptor {
    IngressDescriptor {
        name: "vm-in".to_string(),
        spec: IngressConfig::Vmess {
            bind: bind.to_string(),
            uuid: uuid.to_string(),
            udp_enabled,
        },
    }
}

/// Build-time named rejection (invalid uuid) — exposed at startup
#[test]
fn vmess_ingress_refused_at_assembly_for_bad_uuid() {
    let cfg = ss_ingress_shell(
        vec![vmess_ingress_node("127.0.0.1:0", "not-a-uuid", None)],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("invalid uuid must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("uuid"), "should name uuid: {msg}");
}

/// Positive control: valid uuid assembles successfully — includes the WARN combination of
/// udp_enabled: Some(true) with global udp.enabled=false (ingress-level UDP gate semantics match socks5/trojan/vless)
#[test]
fn vmess_ingress_assembles_with_valid_credentials() {
    for (uuid, udp) in [
        ("b831381d-6324-4d2a-b1e7-1bf75a1db7b3", Some(true)),
        ("47840d09-1911-4ef9-b5e3-30687d1f532f", None),
    ] {
        let cfg = ss_ingress_shell(
            vec![vmess_ingress_node("127.0.0.1:0", uuid, udp)],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| panic!("uuid={uuid} must assemble successfully: {e}"));
    }
}

/// RIL-138 Hysteria2 ingress descriptor (assembly surface: bind/password/cert/cert_key/
/// udp_enabled; the QUIC endpoint is the listener, ALPN is always h3)
#[allow(clippy::too_many_arguments)]
fn hysteria2_ingress_node(
    bind: &str,
    password: &str,
    cert: &str,
    cert_key: &str,
    udp_enabled: Option<bool>,
) -> IngressDescriptor {
    IngressDescriptor {
        name: "hy-in".to_string(),
        spec: IngressConfig::Hysteria2 {
            bind: bind.to_string(),
            password: password.to_string(),
            cert: cert.to_string(),
            cert_key: cert_key.to_string(),
            udp_enabled,
        },
    }
}

/// Build-time named rejection (empty password / garbage TLS material) — exposed at startup
#[test]
fn hysteria2_ingress_refused_at_assembly_for_bad_material() {
    let (cert, key) = self_signed_tls_material();

    // Empty password: the authentication surface must be non-empty
    let cfg = ss_ingress_shell(
        vec![hysteria2_ingress_node(
            "127.0.0.1:0",
            "   ",
            &cert,
            &key,
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("empty password must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("password"), "should name password: {msg}");

    // Garbage PEM: TLS material parsed at assembly time
    let cfg = ss_ingress_shell(
        vec![hysteria2_ingress_node(
            "127.0.0.1:0",
            "hy-pass",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("garbage TLS material must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PEM"),
        "should name the material parse failure: {msg}"
    );
}

/// Positive control: valid TLS material + non-empty password assemble successfully — includes the WARN
/// combination of udp_enabled: Some(true) with global udp.enabled=false (ingress-level UDP gate semantics match
/// socks5/trojan/vless/vmess)
#[test]
fn hysteria2_ingress_assembles_with_valid_credentials() {
    let (cert, key) = self_signed_tls_material();
    for udp in [Some(true), None] {
        let cfg = ss_ingress_shell(
            vec![hysteria2_ingress_node(
                "127.0.0.1:0",
                "hy-pass-2026",
                &cert,
                &key,
                udp,
            )],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| panic!("udp={udp:?} must assemble successfully: {e}"));
    }
}

// ---------- RIL-109: Hysteria v1 ingress assembly surface ----------

/// Hysteria v1 ingress descriptor (assembly surface: bind/password/cert/cert_key/up_mbps/
/// down_mbps/udp_enabled; the QUIC endpoint is the listener, ALPN is always "hysteria")
#[allow(clippy::too_many_arguments)]
fn hysteria_ingress_node(
    bind: &str,
    password: &str,
    cert: &str,
    cert_key: &str,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    udp_enabled: Option<bool>,
) -> IngressDescriptor {
    IngressDescriptor {
        name: "hy1-in".to_string(),
        spec: IngressConfig::Hysteria {
            bind: bind.to_string(),
            password: password.to_string(),
            cert: cert.to_string(),
            cert_key: cert_key.to_string(),
            up_mbps,
            down_mbps,
            udp_enabled,
        },
    }
}

/// Build-time named rejection (empty password / zero rate / garbage TLS material / invalid bind) —
/// exposed at startup (None = no cap; 0 is named and rejected)
#[test]
fn hysteria_ingress_refused_at_assembly_for_bad_material() {
    let (cert, key) = self_signed_tls_material();

    // Empty password: the authentication surface must be non-empty
    let cfg = ss_ingress_shell(
        vec![hysteria_ingress_node(
            "127.0.0.1:0",
            "   ",
            &cert,
            &key,
            None,
            None,
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("empty password must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("password"), "should name password: {msg}");

    // Zero rate: no cap is expressed with None; Some(0) is named and rejected (both up/down directions)
    for (up, down) in [(Some(0), None), (None, Some(0)), (Some(0), Some(0))] {
        let cfg = ss_ingress_shell(
            vec![hysteria_ingress_node(
                "127.0.0.1:0",
                "hy-pass",
                &cert,
                &key,
                up,
                down,
                None,
            )],
            "direct-main",
            true,
        );
        let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
            panic!("rate {up:?}/{down:?} of 0 must be rejected at assembly time");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("use None to express no cap"),
            "{up:?}/{down:?}: {msg}"
        );
    }

    // Garbage PEM: TLS material parsed at assembly time
    let cfg = ss_ingress_shell(
        vec![hysteria_ingress_node(
            "127.0.0.1:0",
            "hy-pass",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
            None,
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("garbage TLS material must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PEM"),
        "should name the material parse failure: {msg}"
    );

    // Invalid bind: QUIC endpoint listener parsed at assembly time
    let cfg = ss_ingress_shell(
        vec![hysteria_ingress_node(
            "not-an-addr",
            "hy-pass",
            &cert,
            &key,
            None,
            None,
            None,
        )],
        "direct-main",
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("invalid bind must be rejected at assembly time");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("bind"), "should name bind: {msg}");
}

/// Positive control: valid TLS material + non-empty password assemble successfully — covers legal rate-cap
/// combinations (None = no cap; Some = positive integer cap) and both udp_enabled states
#[test]
fn hysteria_ingress_assembles_with_valid_credentials() {
    let (cert, key) = self_signed_tls_material();
    for (up, down, udp) in [
        (None, None, Some(true)),
        (Some(100), Some(50), None),
        (Some(200), None, Some(false)),
    ] {
        let cfg = ss_ingress_shell(
            vec![hysteria_ingress_node(
                "127.0.0.1:0",
                "hy-pass-2026",
                &cert,
                &key,
                up,
                down,
                udp,
            )],
            "direct-main",
            false,
        );
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts())
            .build()
            .unwrap_or_else(|e| {
                panic!("rate {up:?}/{down:?} udp={udp:?} must assemble successfully: {e}")
            });
    }
}
