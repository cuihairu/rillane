//! Subscription format converter

use anyhow::{anyhow, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use tracing::{debug, info, warn};
use url::Url;

use crate::clash::{
    ClashConfig, ClashConverter, ClashProxy, ClashProxyGroup, ClashProxyGroupType, ClashProxyType,
    ClashRealityOpts, ClashRule,
};
use crate::rillane_dsl::RillaneDslConverter;
use crate::{Subscription, SubscriptionType};

mod entry;
mod formats;
mod nodes;
mod v2ray;

/// General-purpose converter
pub struct SubscriptionConverter {
    /// Clash converter
    clash_converter: ClashConverter,
    /// Rillane DSL converter
    rillane_converter: RillaneDslConverter,
    /// Conversion options
    options: ConversionOptions,
}

/// Subscription import mode (RIL-016 local policy ownership). FullPolicy = take the
/// whole policy as-is (legacy behavior); NodesOnly = take egress nodes only —
/// groups, rules, rule sets/provider declarations, and the user-selection face are
/// all dropped (split-routing policy and game rules belong to the user's local
/// config; the subscription only supplies nodes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportMode {
    #[default]
    FullPolicy,
    NodesOnly,
}

/// Conversion options
#[derive(Debug, Clone)]
pub struct ConversionOptions {
    /// Import mode (RIL-016): defaults to FullPolicy (zero diff vs legacy behavior)
    pub import_mode: ImportMode,
    /// Whether to normalize node names
    pub normalize_node_names: bool,
    /// Whether to filter invalid nodes
    pub filter_invalid_nodes: bool,
    /// Whether to filter duplicate nodes
    pub filter_duplicate_nodes: bool,
    /// Whether to normalize group names
    pub normalize_group_names: bool,
    /// Whether to preserve original names
    pub preserve_original_names: bool,
    /// Custom node name prefix
    pub node_name_prefix: String,
    /// Custom group name prefix
    pub group_name_prefix: String,
    /// Custom rule name prefix
    pub rule_name_prefix: String,
    /// Max node count
    pub max_nodes: Option<usize>,
    /// Max group count
    pub max_groups: Option<usize>,
    /// Strict import: any semantic loss (unsupported node types/groups/rules,
    /// invalid nodes) rejects the whole import instead of producing half a config;
    /// lenient (default) keeps importing but the loss list goes into warnings
    /// (RIL-093)
    pub strict_import: bool,
}

impl Default for ConversionOptions {
    fn default() -> Self {
        Self {
            import_mode: ImportMode::FullPolicy,
            normalize_node_names: true,
            filter_invalid_nodes: true,
            filter_duplicate_nodes: true,
            normalize_group_names: true,
            preserve_original_names: false,
            node_name_prefix: String::new(),
            group_name_prefix: String::new(),
            rule_name_prefix: String::new(),
            max_nodes: None,
            max_groups: None,
            strict_import: false,
        }
    }
}

/// Conversion result
#[derive(Debug, Clone)]
pub struct ConversionResult {
    /// Converted config
    pub config: rillane_config::RillaneConfig,
    /// Conversion stats
    pub stats: ConversionStats,
    /// Conversion warnings
    pub warnings: Vec<String>,
}

/// Conversion stats
#[derive(Debug, Clone, Default)]
pub struct ConversionStats {
    /// Input stats
    pub input: InputStats,
    /// Output stats
    pub output: OutputStats,
}

/// Input stats
#[derive(Debug, Clone, Default)]
pub struct InputStats {
    /// Subscription type
    pub subscription_type: Option<SubscriptionType>,
    /// Original node count
    pub original_nodes: usize,
    /// Original group count
    pub original_groups: usize,
    /// Original rule count
    pub original_rules: usize,
    /// Original config size (bytes)
    pub original_size_bytes: usize,
}

/// Output stats
#[derive(Debug, Clone, Default)]
pub struct OutputStats {
    /// Valid node count
    pub valid_nodes: usize,
    /// Filtered node count
    pub filtered_nodes: usize,
    /// Duplicate node count
    pub duplicate_nodes: usize,
    /// Converted group count
    pub converted_groups: usize,
    /// Converted rule count
    pub converted_rules: usize,
    /// Generated config size (bytes)
    pub converted_size_bytes: usize,
    /// Conversion duration (ms)
    pub conversion_duration_ms: u64,
}

fn split_fragment(input: &str) -> (&str, Option<String>) {
    match input.split_once('#') {
        Some((base, frag)) => (base, Some(percent_decode(frag))),
        None => (input, None),
    }
}

fn split_query(input: &str) -> (&str, Option<&str>) {
    match input.split_once('?') {
        Some((base, q)) => (base, Some(q)),
        None => (input, None),
    }
}

fn query_map(url: &Url) -> std::collections::HashMap<String, String> {
    url.query_pairs()
        .into_owned()
        .collect::<std::collections::HashMap<_, _>>()
}

fn parse_alpn(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = from_hex(bytes[i + 1]);
                let lo = from_hex(bytes[i + 2]);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

fn parse_host_port(input: &str) -> Result<(String, u16)> {
    let s = input.trim();
    if s.is_empty() {
        return Err(anyhow!("empty host:port"));
    }

    // Strip query if present (ss links sometimes carry plugin params).
    let (s, _q) = split_query(s);

    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("IPv6 address missing ]"))?;
        let tail = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("missing port"))?;
        let port: u16 = tail.parse().context("invalid port")?;
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = s.rsplit_once(':').ok_or_else(|| anyhow!("missing port"))?;
    let port: u16 = port_str.parse().context("invalid port")?;
    Ok((host.to_string(), port))
}

/// Performance report
#[derive(Debug, Clone)]
pub struct PerformanceReport {
    /// Successful conversion count
    pub successful_conversions: usize,
    /// Failed conversion count
    pub failed_conversions: usize,
    /// Total input size (bytes)
    pub total_input_size: usize,
    /// Total output size (bytes)
    pub total_output_size: usize,
    /// Compression ratio
    pub compression_ratio: f64,
    /// Total nodes processed
    pub total_nodes_processed: usize,
    /// Total nodes filtered
    pub total_nodes_filtered: usize,
    /// Total duration (ms)
    pub total_duration_ms: u64,
    /// Average conversion duration (ms)
    pub average_conversion_duration_ms: u64,
    /// Total warning count
    pub total_warnings: usize,
    /// Performance grade
    pub performance_grade: char,
}

impl Default for SubscriptionConverter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::EgressConfig;

    #[test]
    fn test_subscription_type_detection() {
        let converter = SubscriptionConverter::new();

        // Clash config
        let clash_content = r#"
proxies:
  - name: test
    type: ss
proxy-groups:
  - name: auto
    type: select
rules:
  - MATCH,auto
        "#;
        assert_eq!(
            converter.detect_subscription_type(clash_content),
            SubscriptionType::Clash
        );

        // Rillane DSL
        let rillane_content = r#"
version: "1.0"
nodes:
  - name: test
    type: direct
rules:
  - type: match
    target: direct
        "#;
        assert_eq!(
            converter.detect_subscription_type(rillane_content),
            SubscriptionType::Rillane
        );

        // V2Ray subscription
        let v2ray_content = r#"
vmess://eyJ2IjogIjIiLCAicHMiOiAiIn0=
vless://eyJ2IjogIjIiLCAicHMiOiAiIn0=
        "#;
        assert_eq!(
            converter.detect_subscription_type(v2ray_content),
            SubscriptionType::V2Ray
        );

        // Custom
        let custom_content = r#"Just some random text"#;
        assert_eq!(
            converter.detect_subscription_type(custom_content),
            SubscriptionType::Custom
        );
    }

    #[test]
    fn test_parse_v2ray_links() {
        use base64::{
            engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
            Engine,
        };

        let converter = SubscriptionConverter::new();

        // SS (userinfo: method:password)
        let ss1 = "ss://aes-256-gcm:pass@example.com:8388#ss-plain";
        let p = converter.parse_v2ray_link(ss1).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Ss);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 8388);
        assert_eq!(p.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.name, "ss-plain");

        // SS (userinfo: base64(method:password))
        let ui = URL_SAFE_NO_PAD.encode("aes-256-gcm:pass");
        let ss2 = format!("ss://{}@example.com:8388#ss-b64", ui);
        let p = converter.parse_v2ray_link(&ss2).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Ss);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 8388);
        assert_eq!(p.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.name, "ss-b64");

        // SS (legacy: base64(method:password@host:port))
        let legacy = STANDARD_NO_PAD.encode("aes-256-gcm:pass@example.com:8388");
        let ss3 = format!("ss://{}#ss-legacy", legacy);
        let p = converter.parse_v2ray_link(&ss3).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Ss);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 8388);
        assert_eq!(p.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.name, "ss-legacy");

        // SOCKS5
        let socks5 = "socks5://user:pass@example.com:1080#socks5";
        let p = converter.parse_v2ray_link(socks5).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Socks5);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username.as_deref(), Some("user"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.name, "socks5");

        // HTTP/HTTPS
        let http = "http://user:pass@example.com:3128#http";
        let p = converter.parse_v2ray_link(http).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Http);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 3128);
        assert_eq!(p.username.as_deref(), Some("user"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert!(!p.tls);

        let https = "https://user:pass@example.com:443#https";
        let p = converter.parse_v2ray_link(https).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Https);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.username.as_deref(), Some("user"));
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert!(p.tls);

        // Trojan
        let trojan = "trojan://pass@example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&path=%2Fws&host=cdn.example.com&alpn=h2,http/1.1#trojan";
        let p = converter.parse_v2ray_link(trojan).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Trojan);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.network.as_deref(), Some("ws"));
        assert_eq!(p.path.as_deref(), Some("/ws"));
        assert_eq!(p.host.as_deref(), Some("cdn.example.com"));
        assert_eq!(p.servername.as_deref(), Some("sni.example.com"));
        assert!(p.skip_cert_verify);
        assert!(p.alpn.iter().any(|a| a == "h2"));
        assert!(p.tls);

        // VLESS
        let uuid = "11111111-2222-3333-4444-555555555555";
        let vless = format!(
            "vless://{}@example.com:443?security=tls&type=ws&path=%2Fvless&host=cdn.example.com&sni=sni.example.com&alpn=h2,http/1.1&allowInsecure=true#vless",
            uuid
        );
        let p = converter.parse_v2ray_link(&vless).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Vless);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.uuid.as_deref(), Some(uuid));
        assert_eq!(p.network.as_deref(), Some("ws"));
        assert_eq!(p.path.as_deref(), Some("/vless"));
        assert_eq!(p.host.as_deref(), Some("cdn.example.com"));
        assert_eq!(p.servername.as_deref(), Some("sni.example.com"));
        assert!(p.tls);
        assert!(p.skip_cert_verify);

        // VMess
        let vmess_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let vmess_json = format!(
            "{{\"v\":\"2\",\"ps\":\"vmess\",\"add\":\"example.com\",\"port\":\"443\",\"id\":\"{}\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"host\":\"cdn.example.com\",\"path\":\"/ws\",\"tls\":\"tls\",\"sni\":\"sni.example.com\",\"alpn\":\"h2,http/1.1\",\"allowInsecure\":\"1\"}}",
            vmess_uuid
        );
        let vmess_b64 = STANDARD_NO_PAD.encode(vmess_json.as_bytes());
        let vmess = format!("vmess://{}", vmess_b64);
        let p = converter.parse_v2ray_link(&vmess).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Vmess);
        assert_eq!(p.name, "vmess");
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.uuid.as_deref(), Some(vmess_uuid));
        assert_eq!(p.network.as_deref(), Some("ws"));
        assert_eq!(p.path.as_deref(), Some("/ws"));
        assert_eq!(p.host.as_deref(), Some("cdn.example.com"));
        assert_eq!(p.servername.as_deref(), Some("sni.example.com"));
        assert!(p.skip_cert_verify);
        assert!(p.tls);

        // Hysteria2
        let hy2 = "hysteria2://pass@example.com:443?insecure=1&sni=sni.example.com&mport=20000-30000&obfs=salamander&obfs-password=ob&alpn=h3#hy2";
        let p = converter.parse_v2ray_link(hy2).unwrap();
        assert_eq!(p.proxy_type, ClashProxyType::Hysteria2);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.password.as_deref(), Some("pass"));
        assert_eq!(p.mport.as_deref(), Some("20000-30000"));
        assert_eq!(p.obfs.as_deref(), Some("salamander"));
        assert_eq!(p.obfs_param.as_deref(), Some("ob"));
        assert_eq!(p.servername.as_deref(), Some("sni.example.com"));
        assert!(p.skip_cert_verify);
        assert!(p.alpn.iter().any(|i| i == "h3"));
    }

    #[test]
    fn test_expand_v2ray_payload_base64_blob() {
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};

        let converter = SubscriptionConverter::new();
        let raw = "ss://aes-256-gcm:pass@example.com:8388#n1\ntrojan://pass@example.com:443#n2\n";
        let blob = STANDARD_NO_PAD.encode(raw.as_bytes());
        let mut warnings = Vec::new();
        let lines = converter.expand_v2ray_payload(&blob, &mut warnings);
        assert!(warnings.is_empty());
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("ss://"));
        assert!(lines[1].starts_with("trojan://"));
    }

    #[test]
    fn test_content_cleaning() {
        let converter = SubscriptionConverter::new();

        let content = r#"
# This is a comment
# Another comment

proxies:
  - name: test

# Final comment
        "#;

        let cleaned = converter.clean_content(content);
        assert!(!cleaned.contains('#'));
        assert!(!cleaned.contains("\n\n"));
        assert!(cleaned.contains("proxies:"));
        assert!(cleaned.contains("- name: test"));
    }

    #[test]
    fn test_base64_detection() {
        let converter = SubscriptionConverter::new();

        // Valid Base64
        assert!(converter.looks_like_base64("SGVsbG8gV29ybGQ="));
        assert!(converter.looks_like_base64("eyJ2IjogIjIiLCAicHMiOiAiIn0="));

        // Invalid Base64
        assert!(!converter.looks_like_base64("Hello World"));
        assert!(!converter.looks_like_base64("Hello@World"));
        assert!(!converter.looks_like_base64("short"));
    }

    #[test]
    fn test_node_name_normalization() {
        let converter = SubscriptionConverter::with_options(ConversionOptions {
            preserve_original_names: false,
            ..Default::default()
        });

        assert_eq!(converter.normalize_node_name("Test Node"), "Test_Node");
        assert_eq!(
            converter.normalize_node_name("Test@Node#123"),
            "Test_Node_123"
        );
        assert_eq!(converter.normalize_node_name("___Test___"), "Test");
        assert_eq!(converter.normalize_node_name(""), "node");

        let preserve_converter = SubscriptionConverter::with_options(ConversionOptions {
            preserve_original_names: true,
            ..Default::default()
        });

        assert_eq!(
            preserve_converter.normalize_node_name("Test@Node"),
            "Test@Node"
        );
    }

    #[test]
    fn test_performance_report() {
        let converter = SubscriptionConverter::new();

        let result1 = ConversionResult {
            config: rillane_config::RillaneConfig {
                version: rillane_config::ConfigVersion::default(),
                streaming: None,
                control: rillane_config::ControlConfig {
                    api_bind: "127.0.0.1:9090".to_string(),
                    uds_path: None,
                    admin_token: Some("rillane".to_string()),
                },
                telemetry: rillane_config::TelemetryConfig {
                    log_level: "info".to_string(),
                    enable_metrics: true,
                    enable_tracing: false,
                },
                ingress: vec![],
                egress: vec![],
                routing: rillane_config::RoutingConfig {
                    default_node: "direct".to_string(),
                    scenarios: Vec::new(),
                    groups: vec![],
                    rules: vec![],
                    geoip_db: None,
                    geosite_db: None,
                    ..rillane_config::RoutingConfig::default()
                },
                udp: rillane_config::UdpConfig::default(),
                network: None,
                obfuscation: None,
                profile: None,
                scenarios: Default::default(),
                performance: None,
                egress_pool: None,
                probe: None,
            },
            stats: ConversionStats {
                input: InputStats {
                    subscription_type: Some(SubscriptionType::Clash),
                    original_nodes: 10,
                    original_groups: 2,
                    original_rules: 5,
                    original_size_bytes: 1000,
                },
                output: OutputStats {
                    valid_nodes: 8,
                    filtered_nodes: 2,
                    duplicate_nodes: 0,
                    converted_groups: 1,
                    converted_rules: 3,
                    converted_size_bytes: 800,
                    conversion_duration_ms: 500,
                },
            },
            warnings: vec!["Test warning".to_string()],
        };

        let report = converter.generate_performance_report(&[result1]);

        assert_eq!(report.successful_conversions, 1);
        assert_eq!(report.total_input_size, 1000);
        assert_eq!(report.total_output_size, 800);
        assert_eq!(report.compression_ratio, 0.8);
        assert_eq!(report.total_nodes_processed, 8);
        assert_eq!(report.total_nodes_filtered, 2);
        assert_eq!(report.total_duration_ms, 500);
        assert_eq!(report.average_conversion_duration_ms, 500);
        assert_eq!(report.total_warnings, 1);
        assert!(['A', 'B', 'C'].contains(&report.performance_grade));
    }

    /// G1-6 REALITY link-param capture: vless:// pbk/sid/flow (and
    /// security=reality) must land in ClashProxy fields; the bulk import path
    /// follows the prior convention of warn + skip for that line and never
    /// silently downgrades to plain TLS VLESS.
    #[test]
    fn test_vless_reality_link_params_captured() {
        let converter = SubscriptionConverter::new();
        let link = "vless://b831381d-6324-4d2a-b1e7-1bf75a1db7b3@example.com:443?security=reality&pbk=PBQh7j2tWxQmZHVub3RUYXJnZXQ&sid=0123ac&flow=xtls-rprx-vision&sni=www.apple.com&fp=chrome#vl-r";
        let p = converter.parse_v2ray_link(link).unwrap();
        assert!(
            p.reality_opts.is_some(),
            "pbk/sid should land in reality_opts"
        );
        assert_eq!(p.flow.as_deref(), Some("xtls-rprx-vision"));

        // A plain link without pbk and without security=reality does not trigger capture
        let plain = converter
            .parse_v2ray_link(
                "vless://b831381d-6324-4d2a-b1e7-1bf75a1db7b3@example.com:443?security=tls&sni=a.com#vl-plain",
            )
            .unwrap();
        assert!(plain.reality_opts.is_none());
        assert!(plain.flow.is_none());
    }

    /// G1-6 bulk v2ray import (2026-11-10 decision, switched to the M1 reject
    /// policy): REALITY lines import as usual with pbk/sid/flow kept on the node,
    /// no skip warnings; rejection happens by name at dial time only.
    #[tokio::test]
    async fn test_v2ray_bulk_import_preserves_reality_line() {
        let converter = SubscriptionConverter::new();
        let content = "vless://b831381d-6324-4d2a-b1e7-1bf75a1db7b3@example.com:443?security=reality&pbk=PBQh7j2tWxQmZHVub3RUYXJnZXQ&sid=0123ac&flow=xtls-rprx-vision&sni=www.apple.com#vl-r\nvless://b831381d-6324-4d2a-b1e7-1bf75a1db7b3@plain.example.com:443?security=tls&sni=a.com#vl-plain\n";
        let sub = Subscription {
            name: "test".to_string(),
            url: "unused".to_string(),
            r#type: Some(SubscriptionType::V2Ray),
            enabled: true,
            refresh_interval: 0,
            timeout: 5,
            headers: std::collections::HashMap::new(),
            user_agent: None,
            last_updated: None,
            last_error: None,
            etag: None,
            content_hash: None,
            last_modified: None,
        };
        // G1-6 (switched to the M1 reject policy): REALITY lines import as usual
        // with pbk/sid/flow kept on the node (rejection happens by name at dial
        // time); a node-level failure does not drag down the whole bulk subscription
        let result = converter.auto_convert(&sub, content).await.unwrap();
        let names: Vec<&str> = result
            .config
            .egress
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert!(
            names.contains(&"vl-r"),
            "REALITY line should import as usual"
        );
        assert!(names.contains(&"vl-plain"), "plain line imports as usual");
        assert!(
            result.warnings.is_empty(),
            "no skip warnings expected: {:?}",
            result.warnings
        );
        let vl_r = result
            .config
            .egress
            .iter()
            .find(|e| e.name == "vl-r")
            .expect("vl-r egress should exist");
        match &vl_r.spec {
            EgressConfig::Vless { reality, flow, .. } => {
                let r = reality.as_ref().expect("reality should be preserved");
                assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
                assert_eq!(r.short_id.as_deref(), Some("0123ac"));
                assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
            }
            other => panic!("expected Vless: {other:?}"),
        }
    }
}
