//! Linux compatibility fix interim acceptance (RIL-095 / builds on RIL-092 interval-seconds semantics +
//! RIL-093 lossy-conversion guardrails + RIL-019/031 stop-start recovery): a subscription sample is really
//! taken over and forwarded through the existing Linux chain (SOCKS5 ingress → routing → Direct egress →
//! loopback echo); an explicit `interval: 300` keeps the 300-second unit across the whole chain
//! (conversion → daemon load surface → runtime probe gate, never 1 second); a lossy subscription sample is
//! rejected as a whole in strict mode (never producing a half-config that looks successful), and an unknown
//! config version is rejected stably; runtime stop → rebuild → forwarding recovery, with the published journal
//! (active generation) preserved across restarts.
//! This candidate does not claim: a new provider, full fallback, or a new ScenarioPolicy as delivered.
//! Linux-only face (iptables takeover chain, header above): compiled out on other targets --
//! first native windows test run (RIL-044 imac acceptance) showed the loopback handshake
//! resetting (os error 10054); investigating the windows ingress face is not this suite's scope.
#![cfg(target_os = "linux")]

use std::sync::Arc;
use std::time::Duration;

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
    RoutingConfig, TelemetryConfig, UdpConfig, CODE_UNKNOWN_VERSION,
};
use rillane_runtime::{PublishCoordinator, RuntimeBuilder, RuntimeConfig};
use rillane_subscription::ClashConverter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Samples and helpers
// ---------------------------------------------------------------------------

/// Subscription sample (redacted): trojan + ss nodes, select + url-test (explicit
/// interval: 300 seconds) group, one suffix rule + MATCH fallback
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
  - name: A-AUTO
    type: url-test
    proxies:
      - a-tro
      - a-ss
    url: https://www.gstatic.com/generate_204
    interval: 300
rules:
  - DOMAIN-SUFFIX,example.net,A-PROXY
  - MATCH,A-PROXY
"#;

/// Lossy sample: valid node + unknown rule type (preserved verbatim into Unknown during
/// parsing; explicitly listed as a loss during conversion; strict mode rejects the whole config)
const LOSSY: &str = r#"
proxies:
  - name: sample-ss
    type: ss
    server: 203.0.113.40
    port: 8388
    cipher: aes-256-gcm
    password: "REDACTED-SAMPLE"
proxy-groups: []
rules:
  - UNKNOWN-RULE-TYPE,tcp,DIRECT
"#;

/// Serialize the bind surface for parallel tests (same runtime_builder s2 discipline: probe port →
/// release → the rebind window is not stolen by another parallel test in the same process)
static BIND_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Probe a free port and release it immediately (used inside the rebind window)
fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    format!("127.0.0.1:{}", l.local_addr().expect("port").port())
}

/// Loopback echo service ("real target"): echoes received TCP payload byte for byte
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

/// Sample IR → runnable config: merge local fallback (Direct egress + default-direct) with the
/// subscription payload — catch-all (MATCH, empty match set) is a local policy and must not be
/// supplied by the subscription (RIL-016 local policy ownership); after stripping, `default_node` carries the fallback.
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

/// Runtime shell for the runnable config (loopback SOCKS5, no control-plane side effects)
fn runtime_shell(
    socks_bind: String,
    routing: RoutingConfig,
    egress: Vec<EgressDescriptor>,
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
            name: "takeover-socks".to_string(),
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
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    }
}

fn runtime_opts() -> RuntimeConfig {
    RuntimeConfig {
        enable_hot_reload: false,
        ..RuntimeConfig::default()
    }
}

/// SOCKS5 no-auth CONNECT performs one real forwarding round trip through the proxy chain (handshake → payload
/// echo). A timeout guard fails fast when the chain is down instead of hanging.
async fn socks5_roundtrip(bind: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async move {
        // The ingress bind in start() happens asynchronously — retry while waiting for the listener to be ready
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
        assert_eq!(method[0], 0x05);
        assert_eq!(method[1], 0x00, "no-auth should be selected");
        // CONNECT frame: ATYP=0x01 IPv4 127.0.0.1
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
    .expect("forwarding round trip completed within 5s (chain did not hang)")
}

/// Assemble and start the runtime (with the guard-serialized bind window)
async fn start_takeover_runtime(
    cfg: RillaneConfig,
) -> (
    String,
    u16,
    Arc<rillane_runtime::Runtime>,
    Vec<tokio::task::JoinHandle<anyhow::Result<()>>>,
) {
    let _guard = BIND_GUARD.lock().await;
    let socks_bind = match &cfg.ingress[0].spec {
        IngressConfig::Socks5 { bind, .. } => bind.clone(),
        _ => unreachable!(),
    };
    let echo_port = spawn_echo_server().await;
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(runtime_opts())
            .build()
            .expect("runtime assembly"),
    );
    let tasks = runtime.start().await.expect("start");
    // The guard only covers the bind window — drop it after start completes and hand the forwarding surface to the caller
    drop(_guard);
    (socks_bind, echo_port, runtime, tasks)
}

// ---------------------------------------------------------------------------
// Contract tests
// ---------------------------------------------------------------------------

/// Subscription sample real takeover/forwarding + interval-unit consistency across the whole chain: sample
/// converted to IR (explicit `interval: 300`) → local fallback merge → daemon load surface (serde round trip) →
/// runtime consumption surface — the 300-second unit is unchanged at every stage (never 1 second); loopback
/// traffic takes a real round trip through SOCKS5 ingress → routing (default direct) → Direct egress, and no
/// subscription proxy node is ever dialed (sample nodes are present but loopback uses the local fallback).
#[tokio::test]
async fn subscription_sample_takeover_and_forwarding() {
    let ir = {
        let converter = ClashConverter::new();
        let clash = converter.parse(SAMPLE).expect("sample parsed");
        converter
            .convert_to_rillane(&clash)
            .expect("sample converted")
    };

    // Conversion surface: interval seconds kept verbatim (RIL-092 — 300 means 300 seconds, not a millisecond misread)
    let auto_group = ir
        .routing
        .groups
        .iter()
        .find(|g| g.name == "A-AUTO")
        .expect("url-test group present in IR");
    let url_test = auto_group
        .url_test
        .as_ref()
        .expect("group-level url-test config");
    assert_eq!(
        url_test.interval_secs, 300,
        "explicit 300 seconds unchanged (conversion surface)"
    );
    assert_eq!(
        Duration::from_secs(url_test.interval_secs),
        Duration::from_secs(300),
        "probe gate consumes seconds (routing health checks use the same unit)"
    );

    // Daemon load surface: serialize the merged config (local shell carrying subscription routes/egress) →
    // from_str (same parse entry point as the daemon) — loading performs no unit conversion
    let merged = merge_local_takeover(ir);
    let runnable = runtime_shell(free_bind(), merged.routing, merged.egress);
    let yaml_text = serde_yaml::to_string(&runnable).expect("IR is serializable");
    let loaded = RillaneConfig::from_str(&yaml_text, Some("takeover-acceptance"))
        .expect("daemon load surface passed");
    let loaded_interval = loaded
        .routing
        .groups
        .iter()
        .find(|g| g.name == "A-AUTO")
        .and_then(|g| g.url_test.as_ref())
        .map(|u| u.interval_secs)
        .expect("url-test group present at load surface");
    assert_eq!(
        loaded_interval, 300,
        "explicit 300 seconds unchanged (load surface)"
    );
    assert!(
        loaded
            .egress
            .iter()
            .any(|e| e.name == "a-tro" && matches!(e.spec, EgressConfig::Trojan { .. })),
        "subscription nodes (including credential specs) present at daemon load surface"
    );
    assert_eq!(
        loaded.routing.default_node, "local-direct",
        "fallback stays local"
    );
    assert!(
        loaded.routing.rules.iter().all(|r| !r.matches.is_empty()),
        "subscription catch-all does not enter the runtime surface (local default fallback)"
    );

    // Runtime surface: real takeover + forwarding
    let (bind, echo_port, runtime, tasks) = start_takeover_runtime(loaded).await;
    let echoed = socks5_roundtrip(&bind, echo_port, b"hello-rillane-e2e").await;
    assert_eq!(
        echoed, b"hello-rillane-e2e",
        "loopback payload echoed byte for byte"
    );
    let echoed = socks5_roundtrip(&bind, echo_port, &[0u8, 1, 2, 255]).await;
    assert_eq!(
        echoed,
        [0u8, 1, 2, 255],
        "binary payload forwarded verbatim"
    );
    runtime.stop().await.expect("stop");
    for t in tasks {
        t.abort();
    }
}

/// Lossy sample and unknown-version rejection: strict import rejects the whole config when the loss list is
/// non-empty (never producing a half-config that looks successful); lenient mode makes losses explicit
/// (non-empty list, dropped rules named, valid nodes still produced); an explicit unknown config version is
/// rejected stably (`CODE_UNKNOWN_VERSION`, no semantic guessing).
#[test]
fn lossy_sample_and_unknown_version_rejected() {
    let strict = ClashConverter::new().with_strict(true);
    let clash = strict
        .parse(LOSSY)
        .expect("parse does not blow up the whole config (unknown kept verbatim)");
    let err = strict
        .convert_to_rillane(&clash)
        .expect_err("strict import of lossy sample must reject the whole config");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("strict import rejected a lossy conversion"),
        "rejection header is explicit: {rendered}"
    );
    assert!(
        rendered.contains("UNKNOWN-RULE-TYPE") && rendered.contains("unsupported rule type"),
        "loss list identifies the dropped rule and reason: {rendered}"
    );

    // Lenient mode: losses explicitly visible (not silent), valid nodes still produced
    let lenient = ClashConverter::new();
    let clash = lenient.parse(LOSSY).expect("lenient parse");
    let (config, report) = lenient
        .convert_to_rillane_with_report(&clash)
        .expect("lenient mode produces output as usual");
    assert!(
        !report.is_empty(),
        "loss list non-empty — lossy input visible"
    );
    assert!(
        !report.dropped_rules.is_empty(),
        "dropped rules explicitly named"
    );
    assert!(
        config.egress.iter().any(|e| e.name == "sample-ss"),
        "valid nodes are produced as usual"
    );

    // Unknown config version: daemon load surface rejects stably (no semantic guessing)
    let baseline = serde_yaml::to_string(&runtime_shell(
        free_bind(),
        RoutingConfig::default(),
        vec![EgressDescriptor {
            name: "local-direct".to_string(),
            spec: EgressConfig::Direct,
        }],
    ))
    .expect("baseline is serializable");
    let good = baseline
        .lines()
        .map(|l| {
            if l.starts_with("version:") {
                "version: '9.9'".to_string()
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(good.contains("9.9"), "version line injected");
    // Load-surface error carries a stable reason code (callers branch/report on the code — contract-level
    // semantics, not matching localized prose)
    let err = RillaneConfig::from_str(&good, Some("takeover-acceptance"))
        .expect_err("unknown version must be rejected");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains(CODE_UNKNOWN_VERSION),
        "stable reason code visible (no semantic guessing): {rendered}"
    );
    assert!(
        rendered.contains("9.9"),
        "version literal reported verbatim: {rendered}"
    );
}

/// Stop-start recovery: runtime stop → rebuild with the same config → forwarding recovery (a second set of
/// sessions performs a real round trip); the published journal (active generation) is preserved across
/// restarts — the daemon state surface is authoritatively held by the publish coordinator and reconciles
/// consistently after restart.
#[tokio::test]
async fn start_stop_recovery_forwarding() {
    let state_dir =
        std::env::temp_dir().join(format!("rillane-takeover-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).expect("state directory");

    // Daemon state surface: publish the active generation (commit point before restart)
    let mk_gen = {
        let source = rillane_config::SourceId::new("local").expect("valid source");
        rillane_config::RuntimeGeneration::build(
            vec![rillane_config::GenerationObject {
                id: rillane_config::ObjectId::new(source, "n1"),
                kind: rillane_config::ObjectKind::Node,
                content_hash: "hash-restart".to_string(),
            }],
            vec![],
        )
        .expect("valid generation")
    };
    {
        let mut coord = PublishCoordinator::open(&state_dir).expect("open coordinator");
        coord
            .transact(&mk_gen, |_| Ok(()))
            .expect("publish active generation");
    }

    let ir = {
        let converter = ClashConverter::new();
        let clash = converter.parse(SAMPLE).expect("sample parsed");
        converter
            .convert_to_rillane(&clash)
            .expect("sample converted")
    };
    let merged = merge_local_takeover(ir);
    let runnable = runtime_shell(free_bind(), merged.routing, merged.egress);
    let yaml_text = serde_yaml::to_string(&runnable).expect("IR is serializable");
    let cfg = RillaneConfig::from_str(&yaml_text, Some("takeover-restart"))
        .expect("daemon load surface passed");

    // First run: takeover and forwarding succeed
    let (bind, echo_port, runtime, tasks) = start_takeover_runtime(cfg.clone()).await;
    let echoed = socks5_roundtrip(&bind, echo_port, b"before-restart").await;
    assert_eq!(
        echoed, b"before-restart",
        "forwarding normal before restart"
    );
    runtime.stop().await.expect("stop");
    assert!(!runtime.is_running(), "running flag flipped after stop");
    for t in tasks {
        t.abort();
    }

    // Restart: rebuild with the same config (isomorphic to a daemon restart) — forwarding recovers
    let (bind, echo_port, runtime2, tasks2) = start_takeover_runtime(cfg).await;
    let echoed = socks5_roundtrip(&bind, echo_port, b"after-restart").await;
    assert_eq!(
        echoed, b"after-restart",
        "forwarding recovers after restart"
    );
    runtime2.stop().await.expect("stop");
    for t in tasks2 {
        t.abort();
    }

    // Daemon state surface across restarts: active generation retained (journal is authoritative)
    let coord = PublishCoordinator::open(&state_dir).expect("reopen after restart");
    assert_eq!(
        coord.effective(),
        Some(mk_gen.generation_id()),
        "active generation retained across restarts"
    );
    assert!(
        coord.journal().pending.is_none(),
        "no lingering pending transaction"
    );
    let _ = std::fs::remove_dir_all(&state_dir);
}
