//! Optional Mesh/plugin assembly acceptance (RIL-050 / builds on RIL-040 tier trimming + RIL-022
//! session anchoring): standard subscription products work with extensions off (mesh/chain/plugins all off —
//! ordinary subscription output is really taken over and forwarded, with no mesh registry or UDP surface);
//! managed capability negotiation (only managed-channel declarations may negotiate, the version intersection
//! takes the greatest common version, missing capabilities fall back conservatively and explicitly without
//! fail-open, decision core lives in rillane-mesh); plugin isolation (the extension surface does not touch the
//! policy surface — isomorphic configs differing only in `obfuscation.plugins` make identical per-flow routing
//! decisions, and a real wasm plugin in place neither changes routes nor breaks standard forwarding); UDP Mesh
//! without completed secure carriage is explicitly rejected (the plaintext gate is off by default, complete TLS
//! is admitted, the explicit plaintext switch is a dev surface — no plaintext bypass in a release).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor,
    ObfsPluginConfig, ObfuscationConfig, RillaneConfig, RoutingConfig, TelemetryConfig, UdpConfig,
};
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, TargetProto};
use rillane_mesh::{negotiate, CapabilityOffer, NegotiationError, PeerHello, PeerTrust};
use rillane_runtime::mesh_transport::{MeshTlsConfig, MeshUdpGate};
use rillane_runtime::{Runtime, RuntimeBuilder, RuntimeConfig};
use rillane_subscription::ClashConverter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------
// Samples and assembly helpers (same discipline as RIL-095 takeover acceptance)
// ---------------------------------------------------------------------------

/// Subscription sample (redacted): trojan + ss nodes, select + url-test groups, rules + MATCH
const SAMPLE: &str = r#"
mixed-port: 7890
proxies:
  - name: a-tro
    type: trojan
    server: 203.0.113.10
    port: 443
    password: "REDACTED-SAMPLE"
    sni: a-tro.example.com
    udp: true
  - name: a-ss
    type: ss
    server: 203.0.113.11
    port: 8388
    cipher: aes-256-gcm
    password: "REDACTED-SAMPLE"
    udp: true
proxy-groups:
  - name: A-PROXY
    type: select
    proxies:
      - a-tro
      - a-ss
rules:
  - DOMAIN-SUFFIX,example.net,A-PROXY
  - MATCH,A-PROXY
"#;

static BIND_GUARD: Mutex<()> = Mutex::const_new(());

fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    format!("127.0.0.1:{}", l.local_addr().expect("port").port())
}

async fn spawn_echo_server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo listener");
    let port = l.local_addr().expect("port").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Sample IR → runnable config: merge local fallback (strip subscription catch-all — RIL-016)
fn merge_local_takeover(ir: RillaneConfig) -> RillaneConfig {
    let mut merged = ir;
    merged.egress.push(EgressDescriptor {
        name: "local-direct".to_string(),
        spec: EgressConfig::Direct,
    });
    merged.routing.default_node = "local-direct".to_string();
    merged.routing.rules.retain(|r| !r.matches.is_empty());
    merged
}

/// Runtime shell for the runnable config; `obfuscation` is injected by the caller (None = all extensions off)
fn runtime_shell(
    socks_bind: String,
    routing: RoutingConfig,
    egress: Vec<EgressDescriptor>,
    obfuscation: Option<ObfuscationConfig>,
) -> RillaneConfig {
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
            name: "assembly-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: socks_bind,
                auth: None,
                udp_enabled: Some(false),
            },
        }],
        egress,
        routing,
        udp: UdpConfig {
            enabled: false,
            ..Default::default()
        },
        network: None,
        obfuscation,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    }
}

fn extensions_off() -> RuntimeConfig {
    RuntimeConfig {
        enable_hot_reload: false,
        // Explicitly disabled surfaces: mesh / chain both default to false — ordinary subscription products do not depend on Mesh
        enable_mesh: false,
        enable_chain: false,
        ..RuntimeConfig::default()
    }
}

async fn socks5_roundtrip(bind: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async move {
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
        let mut s = s.expect("connect ingress");
        s.write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("method negotiation");
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.expect("method reply");
        assert_eq!(method[1], 0x00, "no-auth should be selected");
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req).await.expect("CONNECT request");
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.expect("CONNECT reply");
        assert_eq!(
            reply[1], 0x00,
            "CONNECT should succeed (loopback direct connection)"
        );
        s.write_all(payload).await.expect("payload send");
        let mut echoed = vec![0u8; payload.len()];
        s.read_exact(&mut echoed).await.expect("payload echo");
        echoed
    })
    .await
    .expect("forwarding round trip completed within 5s")
}

async fn start_with(cfg: RillaneConfig, opts: RuntimeConfig) -> (String, Arc<Runtime>) {
    let _guard = BIND_GUARD.lock().await;
    let socks_bind = match &cfg.ingress[0].spec {
        IngressConfig::Socks5 { bind, .. } => bind.clone(),
        _ => unreachable!(),
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(opts)
            .build()
            .expect("runtime assembly"),
    );
    let _tasks = runtime.start().await.expect("start");
    drop(_guard);
    (socks_bind, runtime)
}

/// Routing input flow context (TCP shape)
fn flow_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    }
}

// ---------------------------------------------------------------------------
// Contract tests
// ---------------------------------------------------------------------------

/// Ordinary subscription product works with extensions off: sample converted → local fallback merged →
/// runtime (mesh/chain/plugins all off) really takes over and forwards; the runtime has no mesh registry and
/// no UDP mesh surface (absent extensions are not a hidden degradation — the assembly surface reports their
/// true absence).
#[tokio::test]
async fn subscription_product_works_with_extensions_off() {
    let ir = {
        let converter = ClashConverter::new();
        let clash = converter.parse(SAMPLE).expect("sample parsed");
        converter
            .convert_to_rillane(&clash)
            .expect("sample converted")
    };
    let merged = merge_local_takeover(ir);
    let cfg = runtime_shell(
        free_bind(),
        merged.routing,
        merged.egress,
        None, // all extensions off: obfuscation absent
    );
    let (bind, runtime) = start_with(cfg, extensions_off()).await;

    // Assembly surface reports true absence: if an optional capability is off there is no surface — not "on but idle"
    assert!(
        runtime.get_mesh_registry().is_none(),
        "registry absent when mesh is off"
    );
    assert!(
        runtime.get_mesh_udp_snapshot().is_none(),
        "UDP surface absent when mesh is off"
    );

    // Standard subscription product still forwards for real (text + binary payload)
    let echo_port = spawn_echo_server().await;
    let echoed = socks5_roundtrip(&bind, echo_port, b"no-mesh-e2e").await;
    assert_eq!(
        echoed, b"no-mesh-e2e",
        "forwards normally with extensions off"
    );
    let echoed = socks5_roundtrip(&bind, echo_port, &[0u8, 9, 255]).await;
    assert_eq!(echoed, [0u8, 9, 255], "binary payload forwarded verbatim");
    runtime.stop().await.expect("stop");
}

/// Plugin isolation: a runtime with a real wasm plugin (inline wat compiled to disk) versus an isomorphic
/// plugin-free runtime — per-flow routing decisions are identical (the extension surface does not touch the
/// policy surface); standard forwarding in the plugin runtime still works (the plugin only transforms bytes,
/// never intercepts or redirects traffic).
#[tokio::test]
async fn plugins_do_not_alter_policy_or_standard_path() {
    // Minimal wasm plugin (same ABI surface as rillane-plugins §1.2): on_flow writes an allow decision JSON
    // per §1.3 (18 bytes) — empty output would fail decision parsing and blow up the flow (this is the first
    // wasm plugin on a real traffic path, unlike chain assembly unit tests that assemble but never forward)
    let wat = r#"(module
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 1024))
        (data (i32.const 0) "assembly-test-plugin\00")
        (data (i32.const 512) "{\"action\":\"allow\"}")
        (func (export "alloc") (param $size i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $heap))
            (global.set $heap (i32.add (local.get $p) (i32.add (local.get $size) (i32.const 7))))
            (local.get $p))
        (func (export "plugin_name") (result i32) (i32.const 0))
        (func (export "wants_payload") (result i32) (i32.const 0))
        (func (export "on_flow") (param $ctx_ptr i32) (param $ctx_len i32)
            (param $out_ptr i32) (param $out_cap i32) (result i32)
            (local $i i32)
            (local.set $i (i32.const 0))
            (block $done
                (loop $copy
                    (br_if $done (i32.ge_u (local.get $i) (i32.const 18)))
                    (i32.store8
                        (i32.add (local.get $out_ptr) (local.get $i))
                        (i32.load8_u (i32.add (i32.const 512) (local.get $i))))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br $copy)))
            (i32.const 18))
    )"#;
    let dir = std::env::temp_dir().join(format!("rillane-assembly-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("plugin temp directory");
    let wasm_path = dir.join("assembly-test.wasm");
    std::fs::write(&wasm_path, wat::parse_str(wat).expect("wat compiled"))
        .expect("written to disk");

    let ir = {
        let converter = ClashConverter::new();
        let clash = converter.parse(SAMPLE).expect("sample parsed");
        converter
            .convert_to_rillane(&clash)
            .expect("sample converted")
    };
    let merged = merge_local_takeover(ir);

    // Isomorphic configs: differ only in obfuscation.plugins
    let plain = runtime_shell(
        free_bind(),
        merged.routing.clone(),
        merged.egress.clone(),
        None,
    );
    let with_plugin = runtime_shell(
        free_bind(),
        merged.routing,
        merged.egress,
        Some(ObfuscationConfig {
            enabled: true,
            plugins: vec![ObfsPluginConfig {
                path: PathBuf::from(&wasm_path),
                fuel: None,
            }],
            ..ObfuscationConfig::default()
        }),
    );

    let (_plain_bind, plain_runtime) = start_with(plain, extensions_off()).await;
    let (plugin_bind, plugin_runtime) = start_with(with_plugin, extensions_off()).await;

    // Policy surface identical per flow: the same set of flows gets identical decisions in both runtimes (extensions do not change routes)
    let flows = [
        ("www.example.net", 443), // matches the subscription DOMAIN-SUFFIX rule
        ("other.example.org", 80),
        ("203.0.113.9", 8080),
    ];
    for (host, port) in flows {
        let a = plain_runtime
            .flow_router()
            .route(flow_ctx(host, port))
            .await
            .expect("plain decision");
        let b = plugin_runtime
            .flow_router()
            .route(flow_ctx(host, port))
            .await
            .expect("plugin decision");
        assert_eq!(
            a.final_node(),
            b.final_node(),
            "plugin presence does not change routing decision: {host}:{port}"
        );
    }

    // Standard path intact: the plugin runtime still forwards for real
    let echo_port = spawn_echo_server().await;
    let echoed = socks5_roundtrip(&plugin_bind, echo_port, b"plugin-must-not-intercept").await;
    assert_eq!(
        echoed, b"plugin-must-not-intercept",
        "plugin only transforms bytes, does not intercept standard forwarding"
    );

    plain_runtime.stop().await.expect("stop");
    plugin_runtime.stop().await.expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

/// UDP Mesh secure-carriage gate and managed negotiation: the default plaintext gate rejects (TLS absent
/// and no explicit opt-in → rejection names plaintext); complete TLS is admitted; the explicit plaintext switch
/// is a dev surface, not the default; if either side of a managed negotiation has not completed secure
/// carriage → udp_mesh_allowed=false plus a reason (no plaintext bypass in a release); unmanaged declarations
/// are always rejected (the capability surface does not accept anonymous claims).
#[test]
fn udp_mesh_and_capability_negotiation_refuse_incomplete_security() {
    // Default plaintext gate: TLS absent + no explicit opt-in → reject (names plaintext and the env switch)
    let gate = MeshUdpGate::new(false);
    let err = gate
        .ensure_usable(None)
        .expect_err("no encryption configured and no explicit plaintext opt-in must be rejected");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("plaintext"),
        "rejection reason names plaintext: {rendered}"
    );

    // Complete TLS: the same gate admits (secure carriage present)
    let tls = MeshTlsConfig {
        ca_cert_path: PathBuf::from("/tmp/rillane-acceptance-ca.pem"),
        cert_path: PathBuf::from("/tmp/rillane-acceptance-cert.pem"),
        key_path: PathBuf::from("/tmp/rillane-acceptance-key.pem"),
        server_name: "mesh-acceptance".to_string(),
        require_client_auth: true,
        verify_peer_node_id: true,
        allow_unknown_peers: false,
        revoked_node_ids: Vec::new(),
        revoked_nodes_path: None,
    };
    gate.ensure_usable(Some(&tls))
        .expect("complete TLS should be admitted");

    // dev plaintext surface: entered only via an explicit switch (explicit new(true)); the default surface is
    // gate(false) — the product default is rejection, not a silent bypass
    let explicit_dev = MeshUdpGate::new(true);
    explicit_dev
        .ensure_usable(None)
        .expect("explicit plaintext switch is a dev surface — only explicit opt-in is admitted");

    // Managed negotiation: secure carriage incomplete on either side → explicit rejection + reason (auditable, no fail-open)
    let ready = CapabilityOffer {
        envelope_versions: vec![1, 2],
        padding: true,
        udp_secure_carriage: true,
    };
    let half = CapabilityOffer {
        envelope_versions: vec![2],
        padding: true,
        udp_secure_carriage: false,
    };
    let out = negotiate(
        &ready,
        &PeerHello {
            peer: "peer-1".to_string(),
            offer: half,
            trust: PeerTrust::Managed,
        },
    )
    .expect("managed offer can be negotiated");
    assert!(
        !out.udp_mesh_allowed,
        "peer has not completed secure carriage → UDP mesh rejected"
    );
    assert!(
        out.notes.iter().any(|n| n.contains("cleartext")),
        "rejection reason explicitly recorded: {:?}",
        out.notes
    );

    // Unmanaged declarations always rejected: the capability surface does not accept anonymous claims (stable reason code)
    let err = negotiate(
        &ready,
        &PeerHello {
            peer: "stranger".to_string(),
            offer: ready.clone(),
            trust: PeerTrust::Untrusted,
        },
    )
    .expect_err("unmanaged offer must be rejected");
    let NegotiationError::Untrusted(peer) = &err else {
        panic!("expected Untrusted: {err:?}");
    };
    assert_eq!(peer, "stranger");
}
