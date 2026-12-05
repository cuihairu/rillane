//! Runtime-builder test fixtures shared by the split test sub-files
//! (mark_lock serialization, config/egress/group builders). Split from
//! the tests module in the over-2000-line redline batch (2026-12-05);
//! helpers moved verbatim.

//! Runtime builder
//!
//! Integrates config, routing, network virtualization and Mesh/subscription components,
//! constructing a runnable Rillane runtime.
//! Supports multi-hop chain building and failover.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use dashmap::DashMap;
use tokio::sync::Mutex;

use rillane_config::{
    EgressConfig, EgressDescriptor, GroupMember, IngressConfig, IngressDescriptor, PolicyGroup,
    RillaneConfig, RoutingConfig, UdpConfig,
};
// TUN assembly block specific (RIL-044: Linux + Windows faces)
#[cfg(any(target_os = "linux", target_os = "windows"))]
use rillane_config::MatchCondition;
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::streaming::{ProbeVerdict, SwitchDecision};
use rillane_core::{Flow, FlowOutput, FlowReport, MiddlewareChain, RouteDecision};
use rillane_mesh::MeshRegistry;
use rillane_platform::network::NetworkMode;

use rillane_protocols::{TlsFingerprint, TransportKey};

use super::*;
use crate::mesh_transport::UdpFaceSnapshot;
use rillane_config::{RouteRule, Strategy};

/// Serialize the process-level egress fwmark global across tests that
/// build runtimes wiring it (same discipline as the net_mark unit tests'
/// mark_lock): set→assert→reset windows race otherwise under cargo's
/// default parallel execution.
/// Captured = the annotation snapshot channel captured by CaptureOutput (tamed for clippy type_complexity).
type Captured = Arc<Mutex<Option<std::collections::BTreeMap<String, String>>>>;

fn mark_lock() -> std::sync::MutexGuard<'static, ()> {
    static MARK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    MARK_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct DummyIo;

impl AsyncRead for DummyIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DummyIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct CaptureOutput {
    annotations: Arc<Mutex<Option<std::collections::BTreeMap<String, String>>>>,
}

#[async_trait]
impl FlowOutput for CaptureOutput {
    async fn forward(&self, _decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        let mut guard = self.annotations.lock().await;
        *guard = Some(flow.metadata.annotations);
        Ok(FlowReport::default())
    }
}

fn router_with_chain(middleware_chain: MiddlewareChain) -> (FlowOutputRouter, Captured) {
    let annotations = Arc::new(Mutex::new(None));
    let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
    outputs.insert(
        "direct".to_string(),
        Arc::new(CaptureOutput {
            annotations: annotations.clone(),
        }),
    );
    let (tx, _rx) = tokio::sync::broadcast::channel(16);
    (
        FlowOutputRouter::new(
            Arc::new(RwLock::new(outputs)),
            None,
            None,
            None,
            None,
            tx,
            None,
            middleware_chain,
        ),
        annotations,
    )
}

fn mid_test_flow() -> Flow {
    Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(DummyIo),
        metadata: rillane_core::FlowMetadata::default(),
    }
}

fn mid_chain_decision() -> RouteDecision {
    let hops = vec![
        rillane_core::RouteHop {
            node: "direct".to_string(),
            hop_type: rillane_core::HopType::Ingress,
        },
        rillane_core::RouteHop {
            node: "exit1".to_string(),
            hop_type: rillane_core::HopType::Egress,
        },
    ];
    RouteDecision::chain(hops)
}

fn mid_padding_chain() -> MiddlewareChain {
    use rillane_core::{PaddingMode, PaddingSpec};
    use rillane_protocols::middleware::PaddingMiddleware;
    MiddlewareChain::new(vec![Arc::new(PaddingMiddleware::new(
        PaddingSpec {
            mode: PaddingMode::Fixed,
            target: 512,
            buckets: vec![],
            min: 0,
            max: 0,
            max_overhead_ratio: 0.5,
        },
        // The selector always matches: isolate and verify (1) injection and (2) execution -- the two wiring phases themselves
        Box::new(|_kind, _egress| true),
    ))])
}

/// P2 (2026-11-03) regression: two disjoint concurrent merge_config_delta deltas must both be preserved.
/// Previously config was read outside the lock -- two concurrent parties read the same base state, later writer overwrote the earlier delta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_merge_config_delta_keeps_both_deltas() {
    let cfg = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime"),
    );

    let mk_delta = |name: &str| RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![],
        egress: vec![EgressDescriptor {
            name: name.to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };

    let d1 = mk_delta("n1");
    let d2 = mk_delta("n2");
    let r1 = runtime.clone();
    let r2 = runtime.clone();
    let (res1, res2) = tokio::join!(
        tokio::spawn(async move { r1.merge_config_delta(&d1).await }),
        tokio::spawn(async move { r2.merge_config_delta(&d2).await }),
    );
    res1.expect("task1 no panic").expect("merge1 success");
    res2.expect("task2 no panic").expect("merge2 success");

    let connectors = runtime.get_egress_connectors();
    assert!(
        connectors.contains_key("n1"),
        "concurrent merge must not lose delta n1"
    );
    assert!(
        connectors.contains_key("n2"),
        "concurrent merge must not lose delta n2"
    );
}

// ---- RIL-064 diagnostic retention face ----

/// Construct a minimal config for source-merge tests
fn source_test_config(
    control_bind: &str,
    egress: Vec<EgressDescriptor>,
    groups: Vec<PolicyGroup>,
    rules: Vec<RouteRule>,
) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: control_bind.to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress,
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups,
            rules,
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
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

fn socks(name: &str, port: u16) -> EgressDescriptor {
    EgressDescriptor {
        name: name.to_string(),
        spec: EgressConfig::Socks5 {
            server: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
        },
    }
}

fn node_group(name: &str, member: &str) -> PolicyGroup {
    PolicyGroup {
        name: name.to_string(),
        strategy: Strategy::Fixed,
        members: vec![GroupMember::Node {
            name: member.to_string(),
        }],
        slo: None,
        url_test: None,
    }
}

fn host_rule(name: &str, target: &str) -> RouteRule {
    RouteRule {
        name: name.to_string(),
        matches: vec![rillane_config::MatchCondition::DomainSuffix {
            values: vec!["example.com".to_string()],
        }],
        target: target.to_string(),
    }
}

fn s5_udp_config(udp_enabled: bool) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig {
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

fn s5_runtime_config(enable_chain: bool, udp_allow_plaintext: bool) -> RuntimeConfig {
    RuntimeConfig {
        enable_mesh: true,
        enable_chain,
        enable_hot_reload: false,
        mesh_config: Some(MeshConfig {
            node_id: "s5-client".into(),
            role: "client".into(),
            listen_address: "127.0.0.1:19091".parse().unwrap(),
            allow_plaintext_data_plane: true, // TCP-face gate bypass (this group tests only the UDP gate)
            udp_allow_plaintext_data_plane: udp_allow_plaintext,
            ..MeshConfig::default()
        }),
        ..RuntimeConfig::default()
    }
}

fn node(name: &str, spec: EgressConfig) -> EgressDescriptor {
    EgressDescriptor {
        name: name.to_string(),
        spec,
    }
}

fn group(name: &str, members: &[(&str, u32)]) -> PolicyGroup {
    PolicyGroup {
        name: name.to_string(),
        strategy: Strategy::Weighted,
        members: members
            .iter()
            .map(|(n, w)| GroupMember::WeightedNode {
                name: n.to_string(),
                weight: *w,
            })
            .collect(),
        slo: None,
        url_test: None,
    }
}

fn rule(name: &str, target: &str) -> RouteRule {
    RouteRule {
        name: name.to_string(),
        matches: vec![MatchCondition::DomainSuffix {
            values: vec!["test".into()],
        }],
        target: target.to_string(),
    }
}

fn ss_spec() -> EgressConfig {
    EgressConfig::Shadowsocks {
        server: "127.0.0.1".into(),
        port: 8388,
        method: "aes-256-gcm".into(),
        password: "pw".into(),
        plugin: None,
        plugin_opts: None,
    }
}

fn vmess_spec() -> EgressConfig {
    EgressConfig::Vmess {
        server: "127.0.0.1".into(),
        port: 443,
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        alter_id: 0,
        security: "auto".into(),
        network: "tcp".into(),
        path: None,
        host: None,
        grpc_service_name: None,
        grpc_reuse: None,
        tls: false,
        skip_cert_verify: false,
        sni: None,
        alpn: None,
        tls_fingerprint: None,
    }
}

fn trojan_spec() -> EgressConfig {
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
    }
}

fn vless_spec() -> EgressConfig {
    EgressConfig::Vless {
        server: "127.0.0.1".into(),
        port: 443,
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        flow: None,
        reality: None,
        network: "tcp".into(),
        path: None,
        host: None,
        grpc_service_name: None,
        grpc_reuse: None,
        xhttp_mode: None,
        packet_encoding: None,
        tls: false,
        skip_cert_verify: false,
        sni: None,
        alpn: None,
        tls_fingerprint: None,
    }
}

/// Find a free port (bind-then-drop has a race window, sufficient in the test environment)
fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("127.0.0.1:{}", l.local_addr().unwrap().port())
}

fn s2_config(
    udp: UdpConfig,
    socks_udp_enabled: Option<bool>,
    mixed_udp_enabled: Option<bool>,
) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![
            IngressDescriptor {
                name: "s2-socks".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: free_bind(),
                    auth: None,
                    udp_enabled: socks_udp_enabled,
                },
            },
            IngressDescriptor {
                name: "s2-mixed".to_string(),
                spec: IngressConfig::Mixed {
                    bind: free_bind(),
                    auth: None,
                    udp_enabled: mixed_udp_enabled,
                    bearer_tokens: None,
                },
            },
        ],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp,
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

fn s2_runtime_config() -> RuntimeConfig {
    RuntimeConfig {
        enable_hot_reload: false,
        ..RuntimeConfig::default()
    }
}

/// Do a SOCKS5 no-auth handshake + CMD 0x03 against the given bind, return the REP code
async fn associate_rep(bind: &str) -> u8 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The ingress bind in start() happens asynchronously -- retry and wait for the listener to be ready
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut s = None;
    while s.is_none() {
        match tokio::net::TcpStream::connect(bind).await {
            Ok(stream) => s = Some(stream),
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            Err(e) => panic!("connect {bind} failed: {e}"),
        }
    }
    let mut s = s.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method[0], 0x05);
    // Request frame: VER CMD(0x03) RSV ATYP=0x01 DST=0.0.0.0:0 (all-zero IPv4)
    s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    reply[1]
}

fn socks_bind(cfg: &RillaneConfig) -> String {
    match &cfg.ingress[0].spec {
        IngressConfig::Socks5 { bind, .. } => bind.clone(),
        _ => unreachable!(),
    }
}

fn mixed_bind(cfg: &RillaneConfig) -> String {
    match &cfg.ingress[1].spec {
        IngressConfig::Mixed { bind, .. } => bind.clone(),
        _ => unreachable!(),
    }
}

/// s2 group mutual exclusion: free_bind's "probe port -> release -> rebind" window can be
/// stolen by another test in the same group under parallelism (TOCTOU -- the port returns to the kernel's free pool before rebind), so the group
/// serializes to make bind/probe timing deterministic and replayable
static S2_BIND_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn pool_assembly_config(egress_pool: Option<rillane_config::EgressPoolBlock>) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![
            EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            },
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
        ],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        egress_pool,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        probe: None,
        streaming: None,
    }
}

fn pool_block(yaml: &str) -> rillane_config::EgressPoolBlock {
    serde_yaml::from_str(yaml).expect("egress_pool block parses")
}

mod build;
mod flow;
mod wiring;
