//! RIL-140 assembly-surface acceptance: egress assembly gate for unified selection modes (rule/global/direct).
//! Acceptance surfaces:
//! rule mode (default) assembles with zero differences;
//! global-mode egress must reference a declared group or declared egress (including reject egress); an
//!       undeclared reference is named and rejected at assembly time, a missing declaration (global_node absent)
//!       is named and rejected during config validation;
//! direct-mode egress must be a Direct-type egress node — a proxy-type egress or a missing node is named and
//!       rejected at assembly time (no silent direct fallback: a bad reference does not survive until connect time).

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
    RoutingConfig, SelectionMode, TelemetryConfig, UdpConfig,
};
use rillane_runtime::{RuntimeBuilder, RuntimeConfig};

/// Assemblable config shell (independent of subscription output — this acceptance writes the IR surface by hand)
fn shell(
    mode: SelectionMode,
    global_node: Option<&str>,
    direct_node: Option<&str>,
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
            name: "mode-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: Some(false),
            },
        }],
        egress: vec![
            EgressDescriptor {
                name: "direct-out".to_string(),
                spec: EgressConfig::Direct,
            },
            EgressDescriptor {
                name: "proxy-out".to_string(),
                spec: EgressConfig::Socks5 {
                    server: "203.0.113.20".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                },
            },
            EgressDescriptor {
                name: "reject-out".to_string(),
                spec: EgressConfig::Reject,
            },
        ],
        routing: RoutingConfig {
            default_node: "direct-out".to_string(),
            mode,
            global_node: global_node.map(str::to_string),
            direct_node: direct_node.map(str::to_string),
            groups: vec![rillane_config::PolicyGroup {
                name: "global-group".to_string(),
                strategy: rillane_config::Strategy::Fixed,
                members: vec![rillane_config::GroupMember::Node {
                    name: "proxy-out".to_string(),
                }],
                slo: None,
                url_test: None,
            }],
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

fn build(cfg: RillaneConfig) -> Result<(), anyhow::Error> {
    RuntimeBuilder::new(cfg)
        .with_runtime_config(opts())
        .build()
        .map(|_| ())
}

// ---------- rule mode (default): assembles unchanged ----------

#[test]
fn rule_mode_assembles_unchanged() {
    build(shell(SelectionMode::Rule, None, None))
        .expect("rule mode (default) assembled successfully");
}

// ---------- global mode: egress existence ----------

#[test]
fn global_mode_assembles_with_declared_targets() {
    // global egress = declared group
    build(shell(SelectionMode::Global, Some("global-group"), None))
        .expect("global egress pointing at a declared group assembled successfully");
    // global egress = declared egress node (including reject egress)
    build(shell(SelectionMode::Global, Some("proxy-out"), None))
        .expect("global egress pointing at a declared egress assembled successfully");
    build(shell(SelectionMode::Global, Some("reject-out"), None))
        .expect("global egress pointing at a reject egress assembled successfully");
}

#[test]
fn global_mode_refuses_undeclared_target() {
    let Err(err) = build(shell(SelectionMode::Global, Some("ghost-node"), None)) else {
        panic!("undeclared global egress must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("is undeclared"),
        "rejection must name the undeclared egress: {err}"
    );
}

#[test]
fn global_mode_refuses_missing_target() {
    let Err(err) = build(shell(SelectionMode::Global, None, None)) else {
        panic!("global mode missing global_node must be rejected");
    };
    assert!(
        err.to_string().contains("global_node"),
        "rejection must name the global_node field: {err}"
    );
}

// ---------- direct mode: existence + Direct-type check ----------

#[test]
fn direct_mode_assembles_with_direct_egress() {
    build(shell(SelectionMode::Direct, None, Some("direct-out")))
        .expect("direct egress pointing at a Direct egress assembled successfully");
}

#[test]
fn direct_mode_refuses_proxy_egress() {
    // proxy-out is a socks5 proxy egress — direct mode must name the type mismatch
    let Err(err) = build(shell(SelectionMode::Direct, None, Some("proxy-out"))) else {
        panic!("direct egress pointing at a proxy egress must be rejected at assembly time");
    };
    assert!(
        err.to_string().contains("Direct-type"),
        "rejection must name the Direct-type requirement: {err}"
    );
}

#[test]
fn direct_mode_refuses_missing_target() {
    let Err(err) = build(shell(SelectionMode::Direct, None, None)) else {
        panic!("direct mode missing direct_node must be rejected");
    };
    assert!(
        err.to_string().contains("direct_node"),
        "rejection must name the direct_node field: {err}"
    );
}
