use super::*;
use rillane_config::{
    EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig, UdpConfig,
};
use rillane_runtime::{MeshConfig, RuntimeBuilder, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{header::CONTENT_TYPE, Method, Request, Response, StatusCode};
use rillane_core::{
    ProbeExecError, ProbeExecutor, ProbeLimits, ProbeOutcome, ProbeService, ProbeTarget,
    TargetScope, CODE_PROBE_EXEC_FAILED, CODE_PROBE_JOB_UNKNOWN,
};
use rillane_runtime::{FlowStatItem, Runtime};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

mod config_ai;
mod mtls_mesh;
mod probe_face;
mod stats_contract;
mod trace_explain;
mod tun_udp;
mod ui_panel;

/// Env-setting guard: restores original values at test end (parallel tests do not
/// contaminate each other). Specific to the P2-7 M0 §4.3 cases (mTLS assembly reads only
/// from env).
struct EnvGuard(Vec<(&'static str, Option<String>)>);

impl EnvGuard {
    fn set(key: &'static str, value: Option<&str>) -> Self {
        let old = std::env::var(key).ok();
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        Self(vec![(key, old)])
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in &self.0 {
            match old {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

/// Self-signed test certificates (P2-7 M0 §4.3: plane construction only loads PEM, no
/// handshake, so self-signed is fine). is_ca → BasicConstraints CA (required by rustls
/// WebPkiClientVerifier root parsing).
fn gen_test_cert(cn: &str, is_ca: bool) -> (String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["rillane".to_string()]).unwrap();
    params.is_ca = if is_ca {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::NoCa
    };
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

async fn build_runtime(mesh: bool, chain: bool) -> Arc<Runtime> {
    // All mesh+chain builds are serialized with the mTLS env snapshot test window
    // (MESH_MTLS_ENV_TEST_LOCK note): build()'s enable_mesh branch unconditionally injects
    // from_env_strict() when RILLANE_MESH_MTLS=1 (runtime_builder.rs), so any concurrent build
    // could absorb another test's env — locking the whole build sequence makes the window
    // disjoint from callers (the zero-difference path no longer bets on timing)
    let _env_serial = MESH_MTLS_ENV_TEST_LOCK.lock().await;
    let cfg_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
    let cfg = RillaneConfig::load_from_path(cfg_path).unwrap();
    let rt_cfg = RuntimeConfig {
        enable_mesh: mesh,
        enable_chain: chain,
        mesh_config: if mesh {
            Some(MeshConfig {
                allow_plaintext_data_plane: true,
                // default()'s data_plane_tls=from_env() would absorb another test's
                // RILLANE_MESH_MTLS_* (the mTLS snapshot test's temp files) inside a concurrent
                // test window; start()'s late file read ENOENTs — pin None explicitly to
                // remove the randomness
                data_plane_tls: None,
                ..MeshConfig::default()
            })
        } else {
            None
        },
        ..RuntimeConfig::default()
    };
    Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(rt_cfg)
            .build()
            .unwrap(),
    )
}

/// P2-7 R3 test consolidation: RILLANE_MESH_MTLS_* is a **process-level global** — this test's
/// env window leaks into udp_stats_endpoint_shape (also running `start()` concurrently in the
/// same process: build()'s data_plane_tls injection reads env: the path exists inside the
/// window but the cert file is not finished writing → start()'s load_cert_chain ENOENTs late).
/// Both tests hold the same lock and serialize; the ambiguity is removed deterministically.
static MESH_MTLS_ENV_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Find a free port (bind-then-drop has a race window, good enough for the test
/// environment — same method as the runtime_builder tests)
fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("127.0.0.1:{}", l.local_addr().unwrap().port())
}

/// Minimal config with a socks5 ingress + direct egress + udp.enabled (for real socket round
/// trips)
fn s4_udp_config() -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: true,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "s4-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: free_bind(),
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
        udp: UdpConfig {
            enabled: true,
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

/// P1-5 §6 test config: socks5 ingress + trojan(TLS) egress + enabled egress_pool block
/// (all subfields defaulted — verifies the default surface enabled=true/tls_resumption=true)
fn pool_enabled_config() -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: true,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "pool-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: free_bind(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "trojan-out".to_string(),
            spec: EgressConfig::Trojan {
                server: "127.0.0.1".to_string(),
                port: 1,
                password: "pool-test".to_string(),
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
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "trojan-out".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: UdpConfig {
            enabled: false,
            ..Default::default()
        },
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: Some(rillane_config::EgressPoolBlock {
            enabled: true,
            tls_resumption: None,
            max_idle_per_key: None,
            max_idle_global: None,
            low_watermark: None,
            idle_timeout_secs: None,
            dial_timeout_secs: None,
            session_cache_size: None,
            pre_dial_direct: None,
        }),
        probe: None,
        streaming: None,
    }
}

/// Extract the value of a given series (with labels) from the /metrics text
fn metric_value(body: &str, series: &str) -> Option<f64> {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix(series) {
            if let Some(v) = rest.strip_prefix(' ') {
                if let Ok(n) = v.trim().parse::<f64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

async fn get_body(cp: &ControlPlane, path: &str) -> String {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(RespBody::new(Bytes::new()))
        .unwrap();
    let resp = cp.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

/// RIL-083 control-plane DTO contract (contracts/schema_v1/control_face_v1.json):
/// the key sets of /runtime/stats, /dns/stats, /dns/resolvers are pinned **exactly** —
/// cross-language consumers (FFI mobile / MCP tools / scripts) consume by field name, and
/// adding or removing a key requires an explicit gate (the README's schema_v2 catalog
/// transaction). shared_stats_subset is the common required subset with FFI stats_json —
/// either surface narrowing the subset fails (the two are not fully equal; differing keys are
/// honestly documented in the README).
fn assert_exact_keys(v: &serde_json::Value, face: &serde_json::Value, face_id: &str) {
    let declared = face["keys"].as_object().expect("keys object");
    let obj = v
        .as_object()
        .unwrap_or_else(|| panic!("surface {face_id}: actual projection is not an object"));
    let declared_keys: std::collections::BTreeSet<&str> =
        declared.keys().map(String::as_str).collect();
    let actual_keys: std::collections::BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let missing: Vec<&str> = declared_keys.difference(&actual_keys).copied().collect();
    let extra: Vec<&str> = actual_keys.difference(&declared_keys).copied().collect();
    assert!(
        missing.is_empty(),
        "control plane drift @ {face_id}: missing keys {missing:?} (removing keys breaks compatibility, requires a schema_v2 transaction)"
    );
    assert!(
        extra.is_empty(),
        "control plane drift @ {face_id}: extra keys {extra:?} (adding keys changes the frozen shape, requires updating the face with a named rationale)"
    );
}

/// Loopback UDP echo (isomorphic with the P0-2 integration precedent)
async fn spawn_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// ASSOCIATE handshake (with listen-ready retries); the control connection lives as long as the
/// return value (EOF revokes the session)
async fn associate_relay_port(bind: &str) -> (tokio::net::TcpStream, u16) {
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
    // Request frame: VER CMD(0x03) RSV ATYP=0x01 DST=0.0.0.0:0 (all-zero IPv4)
    s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "ASSOCIATE should succeed");
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    assert_ne!(port, 0, "BND.PORT must be real");
    (s, port)
}

/// network-route.md §7.1 endpoint test base: Tun-mode runtime (build without start — the
/// device is not created, the interface name is injected by the test, the device I/O surface
/// is never touched)
#[cfg(target_os = "linux")]
async fn build_tun_runtime() -> Arc<Runtime> {
    let rc = RuntimeConfig {
        enable_network_virtualization: true,
        network_config: Some(rillane_platform::network::NetworkConfig {
            mode: rillane_runtime::NetworkMode::Tun,
            tun: Some(rillane_platform::network::TunConfig {
                name: Some("rillaneR2ep".into()),
                ipv4_addr: Some("10.198.0.1".parse().unwrap()),
                ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
                mtu: 1400,
                ..Default::default()
            }),
            routing: Some(rillane_platform::network::RoutingConfig {
                enabled: true,
                rules: vec![rillane_platform::network::RouteRule::new(
                    "include[0]".into(),
                    rillane_platform::network::RouteDestination::ipv4(
                        "203.0.113.0".parse().unwrap(),
                        24,
                    )
                    .unwrap(),
                )],
                ..Default::default()
            }),
            filtering: None,
            dns: None,
        }),
        ..RuntimeConfig::default()
    };
    Arc::new(
        RuntimeBuilder::new(s4_udp_config())
            .with_runtime_config(rc)
            .build()
            .unwrap(),
    )
}

/// POST JSON → Response (for route endpoint tests)
async fn post_json(cp: &ControlPlane, path: &str, body: &str) -> Response<RespBody> {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .body(RespBody::from(body.to_string()))
        .unwrap();
    cp.handle(req).await
}

/// 2xx response body → JSON (the caller asserts the status code first)
// Consumed only by route endpoint tests (Linux-gated surface, platform-packaging.md)
#[cfg(target_os = "linux")]
async fn resp_json(resp: Response<RespBody>) -> serde_json::Value {
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

/// step JSON → argv string table
#[cfg(target_os = "linux")]
fn step_argv(step: &serde_json::Value) -> Vec<String> {
    step["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap_or_default().to_string())
        .collect()
}

/// Invalid-parameter requests (400/404 etc.): isomorphic with get_body but does not assert 200
async fn get_status_and_body(cp: &ControlPlane, path: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(RespBody::new(Bytes::new()))
        .unwrap();
    let resp = cp.handle(req).await;
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Metric label hygiene check (RIL-064): label keys must be in the registered allowlist (a new
/// key must revise this list for review); values must not be ip:port / bare-address forms
/// (per-connection high-cardinality identity must not enter labels). Returns the first
/// violation (None = clean).
fn metrics_label_hygiene_violation(body: &str) -> Option<String> {
    const ALLOWED: [&str; 14] = [
        "direction",
        "egress",
        "from",
        "ingress",
        "mode",
        "name",
        "origin",
        "quantile",
        "reason",
        "result",
        "source",
        "subscription",
        "to",
        "type",
    ];
    for line in body.lines() {
        let Some((metric, rest)) = line.split_once('{') else {
            continue;
        };
        let labels = rest.split('}').next().unwrap_or("");
        for pair in labels.split(',') {
            let Some((key, value)) = pair.split_once('=') else {
                return Some(format!("invalid label form: {line}"));
            };
            let key = key.trim();
            if !ALLOWED.contains(&key) {
                return Some(format!("unregistered label key {key} ({metric})"));
            }
            let value = value.trim().trim_matches('"');
            if value.parse::<std::net::SocketAddr>().is_ok()
                || value.parse::<std::net::IpAddr>().is_ok()
            {
                return Some(format!("label value carries an address form (high-cardinality identity): {key}={value}"));
            }
        }
    }
    None
}

/// Fixed measurement stub: UDP echo sent=3 / replies=1 / rtt=9 — used to assert the loss-ratio
/// flag
struct FixedEcho;

#[async_trait::async_trait]
impl ProbeExecutor for FixedEcho {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: std::time::Instant,
        _cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        Ok(ProbeOutcome::UdpEcho {
            sent: 3,
            replies: 1,
            payload_len: 64,
            rtt_ms: Some(9),
        })
    }
}

fn probe_service_for(addrs: &[SocketAddr], executor: Arc<dyn ProbeExecutor>) -> Arc<ProbeService> {
    let mut scope = TargetScope::empty();
    for a in addrs {
        scope.allow_addr(*a);
    }
    let limits = ProbeLimits {
        max_active: 2,
        ..ProbeLimits::default()
    };
    Arc::new(ProbeService::new(
        scope,
        limits,
        executor,
        Arc::new(|| 1_760_000_000_000),
    ))
}

async fn post_probe(cp: &ControlPlane, path: &str, body: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .body(RespBody::new(Bytes::from(body.to_string())))
        .unwrap();
    let resp = cp.handle(req).await;
    let status = resp.status();
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    (status, text)
}

async fn poll_probe_result(cp: &ControlPlane, id: u64, want_state: &str) -> serde_json::Value {
    for _ in 0..500 {
        let (_, body) = get_status_and_body(cp, &format!("/probe/result?id={id}")).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        if v["job"]["state"] == serde_json::json!(want_state) {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("job {id} did not reach {want_state}");
}

/// Assemble a control plane with the config transaction service (config shares the same source
/// as build_runtime — the same config/rillane.yaml; admin_token optional).
async fn cp_with_config_tx(admin_token: Option<&str>) -> ControlPlane {
    let runtime = build_runtime(false, false).await;
    let cfg_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
    let cfg = RillaneConfig::load_from_path(cfg_path).unwrap();
    ControlPlane::new(runtime, admin_token.map(str::to_string), true).with_config_service(Some(
        Arc::new(crate::config_tx::ConfigTxService::new(
            cfg,
            rillane_config::CapabilitySet::full(),
        )),
    ))
}

async fn post_config(cp: &ControlPlane, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
    send_config(cp, Method::POST, path, body).await
}

async fn send_config(
    cp: &ControlPlane,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .body(RespBody::new(Bytes::from(body.to_string())))
        .unwrap();
    let resp = cp.handle(req).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, v)
}

async fn get_config(cp: &ControlPlane, path: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(RespBody::new(Bytes::new()))
        .unwrap();
    let resp = cp.handle(req).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, v)
}
