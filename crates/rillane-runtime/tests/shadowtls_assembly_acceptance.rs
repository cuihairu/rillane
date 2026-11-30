//! RIL-110 assembly-surface acceptance: the shadowsocks-shadow-tls combined outbound and the ShadowTLS
//! ingress carrier are assembled through RuntimeBuilder (assembly only, no start). Acceptance surfaces:
//! version gate — None/Some(2) assemble successfully, Some(1)/Some(3) are named and rejected at assembly
//!       time (no silent downgrade);
//! UDP negative — with udp.enabled the combo node is named by the build-time capability scan (carrier has no UDP
//!       surface);
//! ingress assembly — the ShadowTls ingress assembles normally; empty password/invalid address rejected at assembly.

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
    RoutingConfig, ShadowTlsEgressConfig, TelemetryConfig, UdpConfig,
};
use rillane_runtime::{RuntimeBuilder, RuntimeConfig};

/// Assemblable config shell (independent of subscription output — this acceptance writes the IR surface by hand)
fn shell(
    ingress: Vec<IngressDescriptor>,
    egress: Vec<EgressDescriptor>,
    udp_enabled: bool,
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
        ingress,
        egress,
        routing: RoutingConfig {
            default_node: "stls-node".to_string(),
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

fn socks_ingress() -> IngressDescriptor {
    IngressDescriptor {
        name: "asm-socks".to_string(),
        spec: IngressConfig::Socks5 {
            bind: "127.0.0.1:0".to_string(),
            auth: None,
            udp_enabled: Some(false),
        },
    }
}

fn direct_node() -> EgressDescriptor {
    EgressDescriptor {
        name: "direct-out".to_string(),
        spec: EgressConfig::Direct,
    }
}

/// shadowsocks-shadow-tls combo node (version passed through — version-gate samples supplied by the caller)
fn combo_node(version: Option<u8>) -> EgressDescriptor {
    EgressDescriptor {
        name: "stls-node".to_string(),
        spec: EgressConfig::ShadowsocksShadowTls {
            server: "203.0.113.9".to_string(),
            port: 443,
            method: "aes-128-gcm".to_string(),
            password: "inner-ss-password".to_string(),
            shadow_tls: ShadowTlsEgressConfig {
                host: "camo.example.test".to_string(),
                password: "carrier-password".to_string(),
                version,
                skip_cert_verify: false,
            },
        },
    }
}

/// ShadowTLS ingress carrier (handshake/target passed through — assembly-validation samples supplied by the caller)
fn shadowtls_ingress(password: &str, handshake_addr: &str, target_addr: &str) -> IngressDescriptor {
    IngressDescriptor {
        name: "stls-in".to_string(),
        spec: IngressConfig::ShadowTls {
            bind: "127.0.0.1:0".to_string(),
            password: password.to_string(),
            handshake_addr: handshake_addr.to_string(),
            target_addr: target_addr.to_string(),
        },
    }
}

// ---------- Version gate: only v2 assembles, v1/v3 named and rejected ----------

#[test]
fn combo_version_gate_admits_only_v2() {
    // None = 2 (default is v2): assembles successfully (assembly only, no start)
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(None)],
        false,
    );
    let _ok = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("default version (=v2) assembled successfully");

    // Explicit Some(2): assembles successfully
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(Some(2))],
        false,
    );
    let _ok = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("explicit v2 assembled successfully");

    // v1: officially dead, no active-probe defense — named and rejected at assembly time
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(Some(1))],
        false,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("shadowtls v1 must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("v1") && err.to_string().contains("v2 only"),
        "v1 rejection must name the version criterion: {err}"
    );

    // v3: session-hijack-surface machinery not delivered — named and rejected at assembly time
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(Some(3))],
        false,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("shadowtls v3 must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("v3") && err.to_string().contains("v2 only"),
        "v3 rejection must name the version criterion: {err}"
    );

    // Unknown version: named and rejected at assembly time
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(Some(9))],
        false,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("shadowtls unknown version must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("9"),
        "unknown-version rejection must carry the value: {err}"
    );
}

// ---------- UDP negative: named by the build-time capability scan ----------

#[test]
fn combo_node_offends_udp_capability_scan() {
    // udp.enabled + combo node as default (in the reachable set) → capability scan names and rejects
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(None)],
        true,
    );
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("the combo node under udp.enabled must be rejected at build time (carrier has no UDP surface)");
    };
    let msg = err.to_string();
    assert!(
        msg.contains("shadowsocks-shadow-tls"),
        "negative list must name the combo node by catalog type: {msg}"
    );

    // the same node assembles with udp.enabled=false (the rejection applies only when UDP is required)
    let cfg = shell(
        vec![socks_ingress()],
        vec![direct_node(), combo_node(None)],
        false,
    );
    let _ok = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("combo node assembles successfully with UDP off");
}

// ---------- Ingress assembly: construction-time validation rejections land at assembly time ----------

#[test]
fn shadowtls_ingress_assembles_and_refuses_bad_material() {
    // Positive: ingress + inner SS ingress (data server points at its bind) assembles successfully
    let ingress = vec![
        socks_ingress(),
        shadowtls_ingress("carrier-password", "203.0.113.10:443", "127.0.0.1:21051"),
    ];
    let cfg = shell(ingress, vec![direct_node()], false);
    let _ok = RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .expect("ShadowTLS ingress assembled successfully");

    // Negative: empty password — rejected at assembly time
    let ingress = vec![shadowtls_ingress("", "203.0.113.10:443", "127.0.0.1:21051")];
    let cfg = shell(ingress, vec![direct_node()], false);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("empty carrier password must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("password"),
        "empty-password rejection must name password: {err}"
    );

    // Negative: invalid handshake site address — rejected at assembly time
    let ingress = vec![shadowtls_ingress("pw", "nope", "127.0.0.1:21051")];
    let cfg = shell(ingress, vec![direct_node()], false);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("invalid handshake site address must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("handshake site address"),
        "address rejection must name the handshake site: {err}"
    );

    // Negative: invalid data server address — rejected at assembly time
    let ingress = vec![shadowtls_ingress("pw", "203.0.113.10:443", "nope")];
    let cfg = shell(ingress, vec![direct_node()], false);
    let Err(err) = RuntimeBuilder::new(cfg).with_runtime_config(opts()).build() else {
        panic!("invalid data server address must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("data server address"),
        "address rejection must name the data server: {err}"
    );
}
