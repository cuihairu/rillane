//! RIL-086 part 2: real acceptance of dual-stack concurrent forwarding on Linux (same day/same instance).
//!
//! one runtime instance (SOCKS5 ingress -> direct egress) carries IPv4 and IPv6
//! loopback connections concurrently: SOCKS5 requests specify targets with ATYP=0x01 / ATYP=0x04,
//! each stream echoes byte for byte. This moves Linux `dual_stack` in the matrix from 'config-only
//! tests' (partial) to real concurrent dual-stack forwarding (verified_local), without
//! claiming the real websites/QUIC+games matrix (core scenario still partial).
//!
//! Scope: no v6 default route on this host, only ::1 loopback; external v6 reachability is not tested.

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
    RoutingConfig, TelemetryConfig, UdpConfig,
};
use rillane_runtime::{Runtime, RuntimeBuilder, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// Serializes port binding for parallel tests (probe -> release -> rebind window cannot be stolen by another test).
static BIND_GUARD: Mutex<()> = Mutex::const_new(());

const PAYLOAD: usize = 64 * 1024;

fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("port probe");
    format!("127.0.0.1:{}", l.local_addr().expect("port").port())
}

/// loopback echo service (one each for IPv4/IPv6).
async fn spawn_echo(bind: &str) -> u16 {
    let l = tokio::net::TcpListener::bind(bind)
        .await
        .expect("echo listener");
    let port = l.local_addr().expect("port").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    port
}

fn runtime_config(socks_bind: String) -> RillaneConfig {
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
            name: "dual-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: socks_bind,
                auth: None,
                udp_enabled: Some(false),
            },
        }],
        egress: vec![EgressDescriptor {
            name: "local-direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: RoutingConfig {
            default_node: "local-direct".to_string(),
            ..RoutingConfig::default()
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
        egress_pool: None,
        probe: None,
        streaming: None,
    }
}

async fn start_runtime() -> (String, Arc<Runtime>) {
    let _guard = BIND_GUARD.lock().await;
    let socks_bind = free_bind();
    let runtime = Arc::new(
        RuntimeBuilder::new(runtime_config(socks_bind.clone()))
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("runtime assembly"),
    );
    let _tasks = runtime.start().await.expect("start");
    drop(_guard);
    (socks_bind, runtime)
}

#[derive(Clone, Copy)]
enum Target {
    V4(u16),
    V6(u16),
}

/// SOCKS5 no-auth CONNECT to the given stack target (IPv4 ATYP=0x01 / IPv6 ATYP=0x04).
async fn socks5_connect(bind: &str, target: Target) -> tokio::net::TcpStream {
    tokio::time::timeout(Duration::from_secs(10), async move {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut s = None;
        while s.is_none() {
            match tokio::net::TcpStream::connect(bind).await {
                Ok(stream) => s = Some(stream),
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(e) => panic!("connect {bind} failed: {e}"),
            }
        }
        let mut s = s.expect("ingress connection");
        s.write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("method negotiation");
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.expect("method response");
        assert_eq!(method, [0x05, 0x00], "no-auth should be selected");

        let mut req = vec![0x05, 0x01, 0x00];
        match target {
            Target::V4(port) => {
                req.push(0x01);
                req.extend_from_slice(&[127, 0, 0, 1]);
                req.extend_from_slice(&port.to_be_bytes());
            }
            Target::V6(port) => {
                req.push(0x04);
                req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                req.extend_from_slice(&port.to_be_bytes());
            }
        }
        s.write_all(&req).await.expect("CONNECT request");
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.expect("CONNECT response");
        assert_eq!(
            reply[1], 0x00,
            "dual-stack CONNECT should succeed, got {reply:?}"
        );
        s
    })
    .await
    .expect("connection established within 10s")
}

async fn roundtrip(bind: &str, target: Target, seed: u8) -> usize {
    let s = socks5_connect(bind, target).await;
    let payload: Vec<u8> = (0..PAYLOAD).map(|i| seed.wrapping_add(i as u8)).collect();
    let (mut rd, mut wr) = tokio::io::split(s);
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&to_send).await.expect("write");
        wr.shutdown().await.expect("half-close");
    });
    let mut got = vec![0u8; PAYLOAD];
    let mut read = 0;
    while read < PAYLOAD {
        let n = tokio::time::timeout(Duration::from_secs(10), rd.read(&mut got[read..]))
            .await
            .expect("read back within 10s")
            .expect("read back");
        assert_ne!(n, 0, "peer closed early");
        read += n;
    }
    writer.await.expect("writer completed");
    assert_eq!(
        got, payload,
        "dual-stack round trip must match byte for byte"
    );
    drop(rd);
    read
}

/// Same instance, same direct egress, IPv4 and IPv6 streams forwarded **concurrently** for real.
#[tokio::test]
async fn dual_stack_targets_forward_concurrently() {
    let (socks_bind, _runtime) = start_runtime().await;
    let v4_port = spawn_echo("127.0.0.1:0").await;
    let v6_port = spawn_echo("[::1]:0").await;

    let (v4, v6) = tokio::join!(
        roundtrip(&socks_bind, Target::V4(v4_port), 0x11),
        roundtrip(&socks_bind, Target::V6(v6_port), 0xA7),
    );
    assert_eq!(v4, PAYLOAD, "full IPv4 round trip");
    assert_eq!(v6, PAYLOAD, "full IPv6 round trip");
}

/// Ingress can also be dual-stack: the same instance binds IPv4 and IPv6 SOCKS5 ingresses,
/// each carrying a real stream forwarded to ::1.
#[tokio::test]
async fn dual_stack_ingress_bindings_forward() {
    let (v4_bind, v6_bind) = {
        let _guard = BIND_GUARD.lock().await;
        let v4 = free_bind();
        let probe = std::net::TcpListener::bind("[::1]:0").expect("probe v6 port");
        let v6 = format!("[::1]:{}", probe.local_addr().expect("v6 port").port());
        drop(probe);
        (v4, v6)
    };
    let mut cfg = runtime_config(v4_bind.clone());
    cfg.ingress.push(IngressDescriptor {
        name: "dual-socks-v6".to_string(),
        spec: IngressConfig::Socks5 {
            bind: v6_bind.clone(),
            auth: None,
            udp_enabled: Some(false),
        },
    });
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("dual-ingress assembly"),
    );
    let _tasks = runtime.start().await.expect("start");
    let v6_port = spawn_echo("[::1]:0").await;

    let (a, b) = tokio::join!(
        roundtrip(&v4_bind, Target::V6(v6_port), 0x01),
        roundtrip(&v6_bind, Target::V6(v6_port), 0x02),
    );
    assert_eq!(a, PAYLOAD, "full IPv4 ingress -> IPv6 target round trip");
    assert_eq!(b, PAYLOAD, "full IPv6 ingress -> IPv6 target round trip");
}
