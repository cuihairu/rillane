//! Rillane → Clash re-export (fulfills the second boundary clause of subscription.md §7).
//!
//! Direction mirrors [`crate::clash`] (Clash → Rillane import): egress/policy-groups/rules
//! of `rillane.yaml` map to Clash `proxies`/`proxy-groups`/`rules` YAML for Clash-family
//! clients. Mapping policy (non-linearizable spots are faithfully logged into
//! [`ClashExportReport::skipped`], never silently dropped):
//!
//! - **Rules**: rillane `RouteRule.matches` is AND semantics (rillane-routing
//!   `matches.iter().all`), Clash rules are a first-match-stops OR list —
//!   single-condition rules expand per value into Clash rule strings;
//!   multi-condition rules are skipped and logged.
//! - **Group strategies**: `Fixed`→select; `Latency`→url-test; `Fallback`→fallback
//!   (same-semantics round trip since RIL-012, url/interval included); `RoundRobin`/
//!   `Random`/`Bandwidth`/`Weighted`→load-balance(round-robin),
//!   `ConsistentHash`→load-balance(consistent-hashing) (Random/Weighted/
//!   Bandwidth have no exact counterpart, logged as degradation).
//! - **direct egress**: produces no proxy; group/rule targets map to the Clash built-in `DIRECT`.
//! - **Field degradation**: rillane-only fields (vmess/vless `tls_fingerprint`, http `sni`,
//!   group member weights, non-standard hy1 `protocol/up/down` values, etc.) do not block
//!   export when Clash has no counterpart; logged into skipped.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use rillane_config::{
    EgressConfig, GroupMember, GrpcReuseConfig, MatchCondition, RillaneConfig as ProjectConfig,
    Strategy,
};
use serde::Serialize;
use serde_yaml::{Mapping, Value};

use crate::clash::{ClashProxyGroup, ClashProxyGroupType};

/// Re-export artifact + per-item log (non-empty skipped = lossy export, caller should present)
#[derive(Debug, Clone, Default)]
pub struct ClashExportReport {
    pub exported_proxies: Vec<String>,
    pub exported_groups: Vec<String>,
    pub exported_rules: usize,
    /// Skipped/degraded entries ("object: reason"), never silent
    pub skipped: Vec<String>,
}

/// Re-export document root (proxies use a raw Mapping — Clash canonical keys are
/// kebab-case `skip-cert-verify`/`alterId` etc., decoupled from the import-side
/// `ClashProxy` snake serialization face, guaranteeing the output is Clash-readable
/// as written)
#[derive(Debug, Serialize)]
struct ClashExportDoc {
    #[serde(rename = "mixed-port", skip_serializing_if = "Option::is_none")]
    mixed_port: Option<u16>,
    proxies: Vec<Value>,
    #[serde(rename = "proxy-groups")]
    proxy_groups: Vec<ClashProxyGroup>,
    #[serde(rename = "rule-providers", skip_serializing_if = "BTreeMap::is_empty")]
    rule_providers: BTreeMap<String, RuleProviderExport>,
    rules: Vec<String>,
}

/// rule-provider declaration re-export (RIL-014): the `routing.rule_providers`
/// declaration face is written with Clash canonical keys (interval in seconds
/// round-trips as-is), so RULE-SET references remain traceable by Clash/re-import
/// after re-export.
#[derive(Debug, Serialize)]
struct RuleProviderExport {
    #[serde(rename = "type")]
    provider_type: String,
    behavior: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(rename = "interval", skip_serializing_if = "Option::is_none")]
    interval: Option<u64>,
}

/// Rillane → Clash re-exporter (stateless; `export` is a pure function)
#[derive(Debug, Clone, Copy, Default)]
pub struct ClashExporter;

impl ClashExporter {
    /// Export as Clash YAML text + log report
    pub fn export(&self, config: &ProjectConfig) -> Result<(String, ClashExportReport)> {
        let mut report = ClashExportReport::default();
        let mut proxies = Vec::new();
        // direct egress name set (for mapping group/rule targets to DIRECT)
        let direct_names: Vec<String> = config
            .egress
            .iter()
            .filter(|e| matches!(e.spec, EgressConfig::Direct))
            .map(|e| e.name.clone())
            .collect();

        for egress in &config.egress {
            if let Some(map) = proxy_mapping(&egress.name, &egress.spec, &mut report) {
                proxies.push(Value::Mapping(map));
                report.exported_proxies.push(egress.name.clone());
            }
        }

        let mut groups = Vec::new();
        for group in &config.routing.groups {
            // strategies without an exact counterpart are logged as degraded (see module notes)
            if matches!(
                group.strategy,
                Strategy::Random | Strategy::Weighted | Strategy::Bandwidth
            ) {
                report.skipped.push(format!(
                    "group {}: strategy {:?} has no exact Clash counterpart, degraded to load-balance(round-robin)",
                    group.name, group.strategy
                ));
            }
            // RIL-009 round trip: provider members go back to Clash `use:` references
            // (not names from the proxies list — a provider is a source, not a node);
            // remaining members map directly by name
            let mut members = Vec::new();
            let mut use_providers = Vec::new();
            for m in &group.members {
                match m {
                    GroupMember::Provider { name } => use_providers.push(name.clone()),
                    _ => members.push(member_name(m, &direct_names)),
                }
            }
            groups.push(ClashProxyGroup {
                name: group.name.clone(),
                group_type: group_type(&group.strategy),
                proxies: members,
                use_providers,
                url: url_test_url(&group.strategy),
                interval: interval_secs(&group.strategy),
                strategy: load_balance_strategy(&group.strategy),
            });
            report.exported_groups.push(group.name.clone());
        }

        let mut rules = Vec::new();
        for rule in &config.routing.rules {
            if rule.matches.len() != 1 {
                report.skipped.push(format!(
                    "rule {}: rillane multi-condition AND semantics ({} conditions) cannot linearize into a Clash first-match-stops list",
                    rule.name,
                    rule.matches.len()
                ));
                continue;
            }
            let target = target_name(&rule.target, &direct_names);
            let before = rules.len();
            let mut local_skipped = Vec::new();
            condition_to_rules(&rule.matches[0], &target, &mut rules, &mut local_skipped);
            let produced = rules.len() - before;
            if produced == 0 && local_skipped.is_empty() {
                // condition produced no rules and there is no concrete skip reason:
                // Any/Not logical conditions cannot linearize into a Clash
                // first-match-stops list. If local_skipped is non-empty (e.g. a
                // comma-containing regex skipped whole), the rule already has a
                // concrete reason logged; do not add the misleading
                // "Any/Not logical conditions not exported yet" entry.
                report.skipped.push(format!(
                    "rule {}: Any/Not logical conditions not exported to Clash yet",
                    rule.name
                ));
            } else {
                report.skipped.extend(local_skipped);
                report.exported_rules += produced;
            }
        }
        // default route → MATCH (maps to DIRECT when default_node points at a direct egress)
        rules.push(format!(
            "MATCH,{}",
            target_name(&config.routing.default_node, &direct_names)
        ));

        // rule-providers declaration re-export (RIL-014): RULE-SET references need
        // a declaration face to stay traceable on the Clash side / on re-import;
        // interval in seconds round-trips as-is
        let mut rule_providers = BTreeMap::new();
        for (name, decl) in &config.routing.rule_providers {
            rule_providers.insert(
                name.clone(),
                RuleProviderExport {
                    provider_type: decl.provider_type.clone(),
                    behavior: decl.behavior.clone(),
                    format: decl.format.clone(),
                    url: decl.url.clone(),
                    path: decl.path.clone(),
                    interval: decl.interval_secs,
                },
            );
        }

        let doc = ClashExportDoc {
            mixed_port: None,
            proxies,
            proxy_groups: groups,
            rule_providers,
            rules,
        };
        let yaml = serde_yaml::to_string(&doc).context("failed to serialize Clash document")?;
        Ok((yaml, report))
    }
}

/// Single egress → Clash proxy Mapping; Direct returns None (built-in DIRECT, not produced)
fn proxy_mapping(
    name: &str,
    spec: &EgressConfig,
    report: &mut ClashExportReport,
) -> Option<Mapping> {
    let mut m = Mapping::new();
    ins(&mut m, "name", name);
    match spec {
        EgressConfig::Reject => {
            report.skipped.push(format!(
                "egress {name}: reject has no Clash counterpart, skipped"
            ));
            None
        }
        EgressConfig::Direct => None,
        EgressConfig::Socks5 {
            server,
            port,
            username,
            password,
        } => {
            ins(&mut m, "type", "socks5");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            if let Some(u) = username {
                ins(&mut m, "username", u);
            }
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            Some(m)
        }
        EgressConfig::Http {
            server,
            port,
            username,
            password,
            tls,
            skip_cert_verify,
            sni,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", if *tls { "https" } else { "http" });
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            if let Some(u) = username {
                ins(&mut m, "username", u);
            }
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            degrade(
                report,
                name,
                sni.is_some(),
                "http.sni has no Clash counterpart",
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "http.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Shadowsocks {
            server,
            port,
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            ins(&mut m, "type", "ss");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            // The SIP003 plugin face has no Clash-equivalent expression (the Clash-side
            // plugin-opts is a map; semantic conversion deferred to a later batch):
            // plugin fields degraded, not exported
            degrade(
                report,
                name,
                plugin.is_some() || plugin_opts.is_some(),
                "shadowsocks.plugin/plugin_opts has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::ShadowsocksShadowTls {
            server,
            port,
            method,
            password,
            shadow_tls,
        } => {
            // mihomo same shape: shadow-tls is an SS plugin (TCP face); carrier params
            // go through plugin-opts (host/password/version/skip-cert-verify)
            ins(&mut m, "type", "ss");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            ins(&mut m, "plugin", "shadow-tls");
            let mut opts = Mapping::new();
            ins(&mut opts, "host", &shadow_tls.host);
            ins(&mut opts, "password", &shadow_tls.password);
            ins(&mut opts, "version", shadow_tls.version.unwrap_or(2) as u64);
            if shadow_tls.skip_cert_verify {
                ins(&mut opts, "skip-cert-verify", true);
            }
            ins(&mut m, "plugin-opts", opts);
            Some(m)
        }
        EgressConfig::Vmess {
            server,
            port,
            uuid,
            alter_id,
            security,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", "vmess");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            ins(&mut m, "alterId", *alter_id as u64);
            ins(&mut m, "cipher", security);
            if *tls {
                ins(&mut m, "tls", true);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "servername", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            h2_opts(&mut m, network, path.as_deref(), host.as_deref());
            httpupgrade_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "vmess.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Vless {
            server,
            port,
            uuid,
            flow,
            reality,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            xhttp_mode,
            packet_encoding,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            ins(&mut m, "type", "vless");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            if let Some(f) = flow {
                ins(&mut m, "flow", f);
            }
            // G1-6: REALITY options exported as reality-opts (Clash keys); config not lost
            if let Some(r) = reality {
                let mut ropts = Mapping::new();
                ins(&mut ropts, "public-key", r.public_key.as_str());
                if let Some(sid) = &r.short_id {
                    ins(&mut ropts, "short-id", sid.as_str());
                }
                ins(&mut m, "reality-opts", ropts);
            }
            if *tls {
                ins(&mut m, "tls", true);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "servername", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            h2_opts(&mut m, network, path.as_deref(), host.as_deref());
            httpupgrade_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            // RIL-129: XHTTP options exported as xhttp-opts (mihomo keys); the network
            // key + mode/path/host not lost (lets mihomo read back the carrier and its params)
            if network == "xhttp" {
                ins(&mut m, "network", "xhttp");
                let mut xopts = Mapping::new();
                if let Some(mode) = xhttp_mode {
                    ins(&mut xopts, "mode", mode.as_str());
                }
                if let Some(p) = path {
                    ins(&mut xopts, "path", p.as_str());
                }
                if let Some(h) = host {
                    if !h.is_empty() {
                        ins(&mut xopts, "host", h.clone());
                    }
                }
                ins(&mut m, "xhttp-opts", xopts);
            }
            // RIL-130: UDP packet encoding exported as packet-encoding (mihomo keys);
            // default raw (None) writes no key — the Clash default is the raw encoding
            if let Some(enc) = packet_encoding {
                ins(&mut m, "packet-encoding", enc.as_str());
            }
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "vless.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Trojan {
            server,
            port,
            password,
            network,
            path,
            host,
            grpc_service_name,
            grpc_reuse,
            tls: _,
            skip_cert_verify,
            sni,
            alpn,
            tls_fingerprint,
        } => {
            // rillane trojan defaults to tls=true; Clash trojan is always TLS, tls field not exported
            ins(&mut m, "type", "trojan");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            ws_opts(&mut m, network, path.as_deref(), host.as_deref());
            grpc_opts(
                &mut m,
                network,
                grpc_service_name.as_deref(),
                grpc_reuse.as_ref(),
            );
            degrade(
                report,
                name,
                tls_fingerprint.is_some(),
                "trojan.tls_fingerprint has no Clash counterpart",
            );
            Some(m)
        }
        EgressConfig::Anytls {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
        } => {
            ins(&mut m, "type", "anytls");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            Some(m)
        }
        EgressConfig::Hysteria {
            server,
            port,
            password,
            protocol,
            up_mbps,
            down_mbps,
            auth,
            auth_str,
            obfs,
            obfs_param,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "hysteria");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "protocol", protocol);
            // Auth-face keys map one-to-one to IR fields: only an explicit auth_str/auth
            // writes auth-str (the import side reads back the same field); pure-password
            // nodes write the password key — no longer collapsed into auth-str (otherwise
            // re-import copies password into auth_str and the round trip stops being
            // field-for-field identical)
            if let Some(a) = auth_str.clone().or_else(|| auth.clone()) {
                ins(&mut m, "auth-str", a);
            } else {
                ins(&mut m, "password", password);
            }
            if let Some(u) = up_mbps {
                ins(&mut m, "up", *u as u64);
            }
            if let Some(d) = down_mbps {
                ins(&mut m, "down", *d as u64);
            }
            if let Some(o) = obfs {
                ins(&mut m, "obfs", o);
            }
            if let Some(op) = obfs_param {
                ins(&mut m, "obfs-param", op);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Hysteria2 {
            server,
            port,
            password,
            mport,
            obfs,
            obfs_param,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "hysteria2");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "password", password);
            if let Some(mp) = mport {
                ins(&mut m, "ports", mp);
            }
            if let Some(o) = obfs {
                ins(&mut m, "obfs", o);
            }
            if let Some(op) = obfs_param {
                ins(&mut m, "obfs-password", op);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Tuic {
            server,
            port,
            uuid,
            password,
            congestion_controller,
            server_name,
            skip_cert_verify,
            alpn,
        } => {
            ins(&mut m, "type", "tuic");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "uuid", uuid);
            ins(&mut m, "password", password);
            if let Some(cc) = congestion_controller {
                ins(&mut m, "congestion-controller", cc);
            }
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            Some(m)
        }
        EgressConfig::Snell { server, port, psk } => {
            // Snell v4 (RIL-111): version explicitly written as 4 (this repo only ships
            // v4; the clash schema also accepts v3 — hardcode to avoid default drift)
            ins(&mut m, "type", "snell");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "psk", psk);
            ins(&mut m, "version", 4);
            Some(m)
        }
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
            // ShadowQUIC (RIL-118): key shape follows the mihomo schema (kebab canonical
            // keys; mihomo reads both spellings of congestion-controller, the canonical
            // form is written).
            // zero-rtt only written when explicitly true (mihomo default false, same
            // policy — writing false by default would add noise for older parsers that
            // lack the key); udp-over-stream only written when explicitly true (the UDP
            // face is not shipped; explicit true records user intent, absent by default);
            // sni falls back to server by default, the fallback value writes no key
            // (equivalent default);
            // alpn defaults to [h3], no key written (same as the mihomo default policy)
            ins(&mut m, "type", "shadowquic");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            if let Some(s) = server_name {
                ins(&mut m, "sni", s);
            }
            if let Some(a) = alpn {
                ins(&mut m, "alpn", a.clone());
            }
            if let Some(cc) = congestion_controller {
                ins(&mut m, "congestion-controller", cc);
            }
            if zero_rtt.unwrap_or(false) {
                ins(&mut m, "zero-rtt", true);
            }
            if udp_over_stream.unwrap_or(false) {
                ins(&mut m, "udp-over-stream", true);
            }
            Some(m)
        }
        EgressConfig::Mieru {
            server,
            port,
            username,
            password,
        } => {
            // Mieru (RIL-116): key shape follows the mihomo mieru schema. transport is
            // written explicitly as "tcp" (this repo only ships the TCP carrier — writing
            // the default-shaped key leaves an explicit record);
            // multiplexing writes no key (this repo ships the same shape as the official
            // MULTIPLEXING_OFF default, the reuse face is not shipped, absent equals
            // default); udp writes no key (the UDP carrier is not shipped)
            ins(&mut m, "type", "mieru");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            ins(&mut m, "transport", "tcp");
            Some(m)
        }
        EgressConfig::Shadowsocksr {
            server,
            port,
            method,
            password,
            protocol,
            obfs,
            obfs_param,
            protocol_param,
        } => {
            // SSR (RIL-115): key shape follows the mihomo ssr schema (cipher/protocol/obfs/
            // obfs-param/protocol-param; cipher is the mihomo ssr key name, distinct from
            // the Shadowsocks cipher of the same name whose semantics are the encryption method)
            ins(&mut m, "type", "ssr");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "cipher", method);
            ins(&mut m, "password", password);
            ins(&mut m, "protocol", protocol);
            ins(&mut m, "obfs", obfs);
            if let Some(o) = obfs_param {
                ins(&mut m, "obfs-param", o);
            }
            if let Some(p) = protocol_param {
                ins(&mut m, "protocol-param", p);
            }
            Some(m)
        }
        EgressConfig::TrustTunnel {
            server,
            port,
            username,
            password,
            sni,
            skip_cert_verify,
            tls_fingerprint,
        } => {
            // TrustTunnel (RIL-119): key shape follows the mihomo trusttunnel schema.
            // quic writes no key (default false, same shape — the H3/QUIC carrier is not
            // shipped); udp writes no key (the UDP face ships per routing needs; a
            // node-level udp toggle is not an IR field);
            // the three reuse keys/health-check write no key (single connection per flow =
            // the mihomo reuse-off default, same shape); name-cert-verify writes no key
            // (this repo always true = default)
            ins(&mut m, "type", "trusttunnel");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            ins(&mut m, "password", password);
            if let Some(s) = sni {
                ins(&mut m, "sni", s);
            }
            if *skip_cert_verify {
                ins(&mut m, "skip-cert-verify", true);
            }
            if let Some(fp) = tls_fingerprint {
                ins(&mut m, "client-fingerprint", fp);
            }
            Some(m)
        }
        EgressConfig::Ssh {
            server,
            port,
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
        } => {
            // SSH-2 (RIL-113): the auth face writes exactly one present value (password or
            // private-key + private-key-passphrase); host_key is always written with the
            // `SHA256:` prefix (same shape as the mihomo schema)
            ins(&mut m, "type", "ssh");
            ins(&mut m, "server", server);
            ins(&mut m, "port", *port as u64);
            ins(&mut m, "username", username);
            if let Some(p) = password {
                ins(&mut m, "password", p);
            }
            if let Some(k) = private_key {
                ins(&mut m, "private-key", k);
            }
            if let Some(pp) = private_key_passphrase {
                ins(&mut m, "private-key-passphrase", pp);
            }
            ins(&mut m, "host-key", format!("SHA256:{host_key}"));
            Some(m)
        }
        EgressConfig::Tor { .. } => {
            // Tor (RIL-114): the mihomo outbound schema has no tor type (sing-box
            // likewise has no tor outbound — both ecosystems consume Tor via a managed
            // tor process/external client), no writable key face, named skip same as Reject
            report.skipped.push(format!(
                "egress {name}: tor has no Clash counterpart, skipped"
            ));
            None
        }
        EgressConfig::Masque { .. } => {
            // MASQUE (RIL-120): mihomo `type: masque` is a key-based client tunnel
            // (CONNECT-IP/L4 proxy — private-key/public-key/ip/ipv6), a different protocol
            // family from this repo's RFC 9298 CONNECT-UDP proxy client face; no writable
            // key face (the same-named key family has opposite semantics), named skip same
            // as Reject (same boundary on the import side, see the rillane-subscription
            // conversion arm)
            report.skipped.push(format!(
                "egress {name}: masque is an RFC 9298 proxy client face, the mihomo same-named key family has opposite semantics, skipped"
            ));
            None
        }
        EgressConfig::OpenConnect { .. } => {
            // OpenConnect (RIL-121): the mihomo outbound schema has no openconnect
            // type (CSTP is Cisco AnyConnect's proprietary protocol; the Clash family has
            // no corresponding outbound face), no writable key face, named skip same as
            // Reject (the import side reports loss for out-of-catalog types under the
            // existing type-level unsupported policy — mihomo has no same-named type to reject)
            report.skipped.push(format!(
                "egress {name}: openconnect is a CSTP layer-3 VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::OpenVpn { .. } => {
            // OpenVPN (RIL-122): the mihomo outbound schema has no openvpn outbound
            // type (OpenVPN is a system-level VPN protocol; the Clash family builds no
            // outbound face), no writable key face, named skip same as openconnect (the
            // import side reports loss for out-of-catalog types under the existing
            // type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: openvpn is a layer-3 VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Tailscale { .. } => {
            // Tailscale (RIL-123): the mihomo outbound schema has no tailscale outbound
            // type (system-level mesh VPN; the Clash family builds no outbound face), no
            // writable key face, named skip same as openvpn (the import side reports loss
            // for out-of-catalog types under the existing type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: tailscale is a mesh VPN client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Tailcat { .. } => {
            // Tailcat (RIL-127): the mihomo outbound schema has no tailcat outbound
            // type (mesh transport face; the Clash family builds no outbound face), no
            // writable key face, named skip same as tailscale (the import side reports
            // loss for out-of-catalog types under the existing type-level unsupported policy)
            report.skipped.push(format!(
                "egress {name}: tailcat is a mesh transport client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Cloudflared { .. } => {
            // Cloudflared (RIL-128): the mihomo outbound schema has no cloudflared
            // outbound type (the Clash family does not model the Cloudflare Tunnel client
            // face), no writable key face, named skip same as tailcat (the import side
            // reports loss for out-of-catalog types under the existing type-level
            // unsupported policy)
            report.skipped.push(format!(
                "egress {name}: cloudflared is a tunnel client face, Clash has no corresponding outbound type, skipped"
            ));
            None
        }
        EgressConfig::Wireguard {
            endpoint,
            private_key,
            public_key,
            address,
            allowed_ips,
            preshared_key,
            persistent_keepalive,
            listen_port,
            mtu,
            dns,
        } => {
            // endpoint "host:port" (host allows IPv6 literals — split at the last colon from the right)
            let (server, port) = endpoint
                .rsplit_once(':')
                .map(|(h, p)| (h.to_string(), p.to_string()))
                .unwrap_or_else(|| (endpoint.clone(), String::new()));
            if port.is_empty() || port.parse::<u16>().is_err() {
                report.skipped.push(format!(
                    "egress {name}: wireguard.endpoint \"{endpoint}\" has a missing or invalid port"
                ));
                return None;
            }
            ins(&mut m, "type", "wireguard");
            ins(&mut m, "server", server);
            ins(&mut m, "port", port.parse::<u64>().unwrap_or(0));
            ins(&mut m, "private-key", private_key);
            ins(&mut m, "public-key", public_key);
            ins(&mut m, "ip", vec![address.clone()]);
            if let Some(a) = allowed_ips {
                ins(&mut m, "allowed-ips", a.clone());
            }
            if let Some(p) = preshared_key {
                ins(&mut m, "preshared-key", p);
            }
            if let Some(k) = persistent_keepalive {
                ins(&mut m, "persistent-keepalive", *k as u64);
            }
            if let Some(p) = listen_port {
                degrade(
                    report,
                    name,
                    true,
                    &format!(
                        "wireguard.listen_port={p} has no Clash counterpart (client picks its own)"
                    ),
                );
            }
            if let Some(mt) = mtu {
                ins(&mut m, "mtu", *mt as u64);
            }
            if let Some(d) = dns {
                ins(&mut m, "dns", d.clone());
            }
            Some(m)
        }
    }
}

/// ws transport face (shared by vmess/vless/trojan): when network=ws and path/host are
/// present, write the `ws-opts` block (Host takes the first value); network=tcp writes
/// no network key (the Clash default is tcp)
fn ws_opts(m: &mut Mapping, network: &str, path: Option<&str>, host: Option<&[String]>) {
    if network != "ws" {
        return;
    }
    ins(m, "network", "ws");
    let mut ws = Mapping::new();
    if let Some(p) = path {
        ins(&mut ws, "path", p);
    }
    if let Some(hosts) = host {
        if let Some(first) = hosts.first() {
            let mut headers = Mapping::new();
            ins(&mut headers, "Host", first);
            ins(&mut ws, "headers", headers);
        }
    }
    ins(m, "ws-opts", ws);
}

/// h2 transport export: `network: h2` + `h2-opts` block (host array + path).
/// trojan has no h2 transport (same policy as Clash); this helper is not called.
fn h2_opts(m: &mut Mapping, network: &str, path: Option<&str>, host: Option<&[String]>) {
    if network != "h2" {
        return;
    }
    ins(m, "network", "h2");
    let mut h = Mapping::new();
    if let Some(p) = path {
        ins(&mut h, "path", p);
    }
    if let Some(hosts) = host {
        if !hosts.is_empty() {
            ins(&mut h, "host", hosts.to_vec());
        }
    }
    ins(m, "h2-opts", h);
}

/// httpupgrade transport export (vmess/vless): `network: httpupgrade` +
/// `httpupgrade-opts` block (path + headers.Host disguise slot — same shape as the
/// import-side ClashHttpUpgradeOpts, i.e. the ws-opts isomorphic policy). trojan has
/// no httpupgrade transport (outside the whitelist); this helper is not called.
fn httpupgrade_opts(m: &mut Mapping, network: &str, path: Option<&str>, host: Option<&[String]>) {
    if network != "httpupgrade" {
        return;
    }
    ins(m, "network", "httpupgrade");
    let mut h = Mapping::new();
    if let Some(p) = path {
        ins(&mut h, "path", p);
    }
    if let Some(hosts) = host {
        if let Some(first) = hosts.first() {
            let mut headers = Mapping::new();
            ins(&mut headers, "Host", first);
            ins(&mut h, "headers", headers);
        }
    }
    ins(m, "httpupgrade-opts", h);
}

/// gRPC transport export (RIL-130): the `network` key + service name + gun stream-reuse
/// knobs are all written (mihomo keys max-connections/min-streams/max-streams);
/// knobs at default (None) write no key — the Clash default is full reuse on a single
/// connection. The `network` key must be written: the import side defaults to tcp, and
/// omitting it would silently downgrade grpc nodes to tcp (carrier info lost).
fn grpc_opts(
    m: &mut Mapping,
    network: &str,
    service: Option<&str>,
    reuse: Option<&GrpcReuseConfig>,
) {
    if network != "grpc" {
        return;
    }
    ins(m, "network", "grpc");
    let mut g = Mapping::new();
    if let Some(svc) = service {
        ins(&mut g, "grpc-service-name", svc);
    }
    if let Some(r) = reuse {
        if let Some(mc) = r.max_connections {
            ins(&mut g, "max-connections", mc as u64);
        }
        if let Some(ms) = r.min_streams {
            ins(&mut g, "min-streams", ms as u64);
        }
        if let Some(mx) = r.max_streams {
            ins(&mut g, "max-streams", mx as u64);
        }
    }
    ins(m, "grpc-opts", g);
}

fn condition_to_rules(
    cond: &MatchCondition,
    target: &str,
    rules: &mut Vec<String>,
    skipped: &mut Vec<String>,
) {
    match cond {
        MatchCondition::Any { .. } | MatchCondition::Not { .. } => {}
        MatchCondition::DomainSuffix { values } => {
            for v in values {
                rules.push(format!("DOMAIN-SUFFIX,{v},{target}"));
            }
        }
        MatchCondition::DomainKeyword { values } => {
            for v in values {
                rules.push(format!("DOMAIN-KEYWORD,{v},{target}"));
            }
        }
        MatchCondition::DomainFull { values } => {
            for v in values {
                rules.push(format!("DOMAIN,{v},{target}"));
            }
        }
        MatchCondition::DomainRegex { patterns } => {
            for p in patterns {
                // Clash DOMAIN-REGEX rule strings split fields on commas (audit
                // finding 2026-11-04): a legal regex containing commas gets
                // field-split and truncated by the import side after export,
                // losing the round trip. This face produces no corrupted rules;
                // skip the whole entry and log it.
                if p.contains(',') {
                    skipped.push(format!(
                        "DOMAIN-REGEX,{p},{target} (regex contains a comma; Clash rule string field-splitting cannot round-trip)"
                    ));
                } else {
                    rules.push(format!("DOMAIN-REGEX,{p},{target}"));
                }
            }
        }
        MatchCondition::Geoip { country } => {
            rules.push(format!("GEOIP,{country},{target}"));
        }
        MatchCondition::GeoSite { category } => {
            rules.push(format!("GEOSITE,{category},{target}"));
        }
        MatchCondition::Network { cidrs } => {
            for c in cidrs {
                // IPv6 prefixes use IP-CIDR6 (the Clash canonical key); IPv4 uses IP-CIDR
                if c.contains(':') {
                    rules.push(format!("IP-CIDR6,{c},{target}"));
                } else {
                    rules.push(format!("IP-CIDR,{c},{target}"));
                }
            }
        }
        MatchCondition::IpCidr { cidrs } => {
            for c in cidrs {
                if c.contains(':') {
                    rules.push(format!("IP-CIDR6,{c},{target}"));
                } else {
                    rules.push(format!("IP-CIDR,{c},{target}"));
                }
            }
        }
        MatchCondition::Port { values } => {
            for p in values {
                rules.push(format!("DST-PORT,{p},{target}"));
            }
        }
        MatchCondition::Process { values } => {
            for v in values {
                rules.push(format!("PROCESS-NAME,{v},{target}"));
            }
        }
        // RIL-015: process path exported independently (semantics split from PROCESS-NAME)
        MatchCondition::ProcessPath { values } => {
            for v in values {
                rules.push(format!("PROCESS-PATH,{v},{target}"));
            }
        }
        // RIL-014: source port exported independently (semantics split from DST-PORT,
        // round-trip fidelity)
        MatchCondition::SrcPort { values } => {
            for p in values {
                rules.push(format!("SRC-PORT,{p},{target}"));
            }
        }
        // RIL-014: rule-set reference → RULE-SET (the declaration face is exported with
        // the document in the rule-providers block; references stay traceable after the
        // round trip)
        MatchCondition::RuleSetRef { name } => {
            rules.push(format!("RULE-SET,{name},{target}"));
        }
        // RIL-014: Proto exists only inside Clash logical-rule sub-conditions (NETWORK),
        // with no standalone rule form — produce nothing and log the concrete reason
        // (the misleading Any/Not wording would be the caller's fallback; here we give
        // the precise policy)
        MatchCondition::Proto { protocols } => {
            skipped.push(format!(
                "Proto condition ({protocols:?}) exists only inside Clash logical rules and cannot be exported standalone"
            ));
        }
    }
}

/// Group member name: members pointing at direct egresses map to the Clash built-in
/// DIRECT; weights are rillane-side selection semantics and Clash load-balance has no
/// weight face — export is not blocked
fn member_name(member: &GroupMember, direct_names: &[String]) -> String {
    let name = match member {
        GroupMember::Node { name } => name,
        GroupMember::Group { name } => name,
        GroupMember::WeightedNode { name, .. } => name,
        GroupMember::WeightedGroup { name, .. } => name,
        GroupMember::Provider { name } => name,
    };
    if direct_names.iter().any(|d| d == name) {
        "DIRECT".to_string()
    } else {
        name.clone()
    }
}

/// Rule/default-route target name (direct egress → DIRECT)
fn target_name(target: &str, direct_names: &[String]) -> String {
    if direct_names.iter().any(|d| d == target) {
        "DIRECT".to_string()
    } else {
        target.to_string()
    }
}

/// Group strategy → Clash group type (mapping policy in the module notes)
fn group_type(strategy: &Strategy) -> ClashProxyGroupType {
    match strategy {
        Strategy::Fixed => ClashProxyGroupType::Select,
        Strategy::Latency => ClashProxyGroupType::UrlTest,
        // RIL-012: fallback same-semantics round trip
        Strategy::Fallback => ClashProxyGroupType::Fallback,
        Strategy::Random
        | Strategy::Bandwidth
        | Strategy::Weighted
        | Strategy::RoundRobin
        | Strategy::ConsistentHash => ClashProxyGroupType::LoadBalance,
    }
}

/// Probe URL for url-test/fallback (generated for Latency and Fallback; since RIL-012
/// fallback groups also carry probe params, matching the Clash policy)
fn url_test_url(strategy: &Strategy) -> Option<String> {
    match strategy {
        Strategy::Latency | Strategy::Fallback => {
            Some("http://www.gstatic.com/generate_204".to_string())
        }
        _ => None,
    }
}

/// url-test probe interval (seconds). Clash/Mihomo's `interval` unit is seconds — the
/// old implementation wrote 300_000, making the exported config probe every 300000
/// seconds on Mihomo, equivalent to no probing (same-root defect as RIL-092; both the
/// import and export sides are unified to seconds).
fn interval_secs(strategy: &Strategy) -> Option<u64> {
    match strategy {
        Strategy::Latency | Strategy::Fallback => Some(300),
        _ => None,
    }
}

/// load-balance strategy sub-key
fn load_balance_strategy(strategy: &Strategy) -> Option<String> {
    match strategy {
        Strategy::ConsistentHash => Some("consistent-hashing".to_string()),
        Strategy::Random | Strategy::Bandwidth | Strategy::Weighted | Strategy::RoundRobin => {
            Some("round-robin".to_string())
        }
        Strategy::Fixed | Strategy::Latency | Strategy::Fallback => None,
    }
}

/// serde_yaml::Value lacks `From<&String>`: the export face has many borrow bindings,
/// unified here
trait IntoValue {
    fn into_value(self) -> Value;
}
impl IntoValue for Value {
    fn into_value(self) -> Value {
        self
    }
}
impl IntoValue for &str {
    fn into_value(self) -> Value {
        Value::String(self.into())
    }
}
impl IntoValue for &String {
    fn into_value(self) -> Value {
        Value::String(self.clone())
    }
}
impl IntoValue for String {
    fn into_value(self) -> Value {
        Value::String(self)
    }
}
impl IntoValue for bool {
    fn into_value(self) -> Value {
        Value::Bool(self)
    }
}
impl IntoValue for u64 {
    fn into_value(self) -> Value {
        Value::Number(self.into())
    }
}
impl IntoValue for Vec<String> {
    fn into_value(self) -> Value {
        self.into()
    }
}
impl IntoValue for Mapping {
    fn into_value(self) -> Value {
        Value::Mapping(self)
    }
}

/// Small key/value write helper (unified Value wrapping)
fn ins(m: &mut Mapping, key: &str, value: impl IntoValue) {
    m.insert(Value::String(key.to_string()), value.into_value());
}

/// Field degradation log (one entry when the field is present; export not blocked)
fn degrade(report: &mut ClashExportReport, node: &str, present: bool, reason: &str) {
    if present {
        report.skipped.push(format!(
            "egress {node}: {reason} (field degraded, not exported)"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::{ClashConverter, ClashRule};
    use rillane_config::{
        EgressDescriptor, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, Strategy,
    };

    fn sample_config() -> ProjectConfig {
        ProjectConfig {
            egress: vec![
                EgressDescriptor {
                    name: "direct-out".into(),
                    spec: EgressConfig::Direct,
                },
                EgressDescriptor {
                    name: "vm".into(),
                    spec: EgressConfig::Vmess {
                        server: "vm.example.com".into(),
                        port: 443,
                        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                        alter_id: 0,
                        security: "auto".into(),
                        network: "ws".into(),
                        path: Some("/ray".into()),
                        host: Some(vec!["cdn.example.com".into()]),
                        grpc_service_name: None,
                        grpc_reuse: None,
                        tls: true,
                        skip_cert_verify: false,
                        sni: Some("sni.example.com".into()),
                        alpn: Some(vec!["h2".into(), "http/1.1".into()]),
                        tls_fingerprint: None,
                    },
                },
                EgressDescriptor {
                    name: "ss".into(),
                    spec: EgressConfig::Shadowsocks {
                        server: "ss.example.com".into(),
                        port: 8388,
                        method: "aes-256-gcm".into(),
                        password: "pass-ss".into(),
                        plugin: None,
                        plugin_opts: None,
                    },
                },
                EgressDescriptor {
                    name: "hy2".into(),
                    spec: EgressConfig::Hysteria2 {
                        server: "hy.example.com".into(),
                        port: 36712,
                        password: "pass-hy2".into(),
                        mport: Some("36712-36720".into()),
                        obfs: Some("salamander".into()),
                        obfs_param: Some("obfs-pass".into()),
                        server_name: Some("hy-sni.example.com".into()),
                        skip_cert_verify: true,
                        alpn: None,
                    },
                },
                EgressDescriptor {
                    name: "wg".into(),
                    spec: EgressConfig::Wireguard {
                        endpoint: "wg.example.com:51820".into(),
                        private_key: "priv".into(),
                        public_key: "pub".into(),
                        address: "10.7.0.2/32".into(),
                        allowed_ips: Some(vec!["0.0.0.0/0".into()]),
                        preshared_key: None,
                        persistent_keepalive: Some(25),
                        listen_port: None,
                        mtu: Some(1420),
                        dns: None,
                    },
                },
            ],
            routing: RoutingConfig {
                default_node: "direct-out".into(),
                scenarios: Vec::new(),
                groups: vec![PolicyGroup {
                    name: "auto".into(),
                    strategy: Strategy::Latency,
                    members: vec![
                        GroupMember::Node { name: "vm".into() },
                        GroupMember::Node {
                            name: "direct-out".into(),
                        },
                    ],
                    slo: None,
                    url_test: None,
                }],
                rules: vec![
                    RouteRule {
                        name: "cn-direct".into(),
                        matches: vec![MatchCondition::DomainSuffix {
                            values: vec!["example.cn".into()],
                        }],
                        target: "direct-out".into(),
                    },
                    RouteRule {
                        name: "multi-cond".into(),
                        matches: vec![
                            MatchCondition::DomainSuffix {
                                values: vec!["a.com".into()],
                            },
                            MatchCondition::Port { values: vec![443] },
                        ],
                        target: "vm".into(),
                    },
                ],
                geoip_db: None,
                geosite_db: None,
                ..RoutingConfig::default()
            },
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        }
    }

    /// RIL-015 export face: Process / ProcessPath write back PROCESS-NAME /
    /// PROCESS-PATH respectively; the two semantics are never mixed.
    #[test]
    fn process_conditions_export_distinct_kinds() {
        let cond = MatchCondition::Process {
            values: vec!["game.exe".to_string()],
        };
        let mut rules = Vec::new();
        let mut skipped = Vec::new();
        condition_to_rules(&cond, "PROXY", &mut rules, &mut skipped);
        assert_eq!(rules, vec!["PROCESS-NAME,game.exe,PROXY"]);
        assert!(skipped.is_empty());

        let cond = MatchCondition::ProcessPath {
            values: vec!["/usr/bin/firefox".to_string()],
        };
        let mut rules = Vec::new();
        condition_to_rules(&cond, "PROXY", &mut rules, &mut skipped);
        assert_eq!(rules, vec!["PROCESS-PATH,/usr/bin/firefox,PROXY"]);
    }

    /// Full-type mapping + groups + rules + MATCH + DIRECT mapping, asserted item by item
    #[test]
    fn export_maps_proxies_groups_rules() {
        let (yaml, report) = ClashExporter.export(&sample_config()).unwrap();
        // export face: direct produces no proxy; vm/ss/hy2/wg four exported
        assert_eq!(report.exported_proxies, vec!["vm", "ss", "hy2", "wg"]);
        assert!(report.exported_groups == vec!["auto"]);
        assert_eq!(
            report.exported_rules, 1,
            "only the single-condition rule counts after the multi-condition rule is skipped"
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.contains("multi-cond") && s.contains("AND")),
            "multi-condition rule should be logged: {:?}",
            report.skipped
        );
        // MATCH lands on default_node (direct-out → DIRECT)
        assert!(yaml.contains("MATCH,DIRECT"), "{yaml}");
        // single-condition rule expanded per value + target direct mapping
        assert!(yaml.contains("DOMAIN-SUFFIX,example.cn,DIRECT"), "{yaml}");
        // vmess key shape (kebab/alterId/servername) and the ws-opts block
        assert!(
            yaml.contains("type: vmess") && yaml.contains("alterId: 0"),
            "{yaml}"
        );
        assert!(yaml.contains("servername: sni.example.com"), "{yaml}");
        assert!(
            yaml.contains("ws-opts:") && yaml.contains("path: /ray"),
            "{yaml}"
        );
        assert!(yaml.contains("Host: cdn.example.com"), "{yaml}");
        // hy2 mport→ports, obfs-param→obfs-password, skip-cert-verify kebab
        assert!(yaml.contains("ports: 36712-36720"), "{yaml}");
        assert!(yaml.contains("obfs-password: obfs-pass"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        // wireguard key shape and endpoint split
        assert!(
            yaml.contains("type: wireguard") && yaml.contains("private-key: priv"),
            "{yaml}"
        );
        assert!(
            yaml.contains("server: wg.example.com") && yaml.contains("port: 51820"),
            "{yaml}"
        );
        assert!(yaml.contains("persistent-keepalive: 25"), "{yaml}");
        // group: Latency → url-test + probe URL + direct member maps to DIRECT
        assert!(yaml.contains("type: url-test"), "{yaml}");
        assert!(yaml.contains("generate_204"), "{yaml}");
        assert!(yaml.contains("- DIRECT"), "{yaml}");
    }

    /// Read-back reconciliation: the exported YAML parses fully via the existing
    /// ClashConverter.parse; proxies/groups/rules counts match the export report
    /// (real round-trip evidence)
    #[test]
    fn exported_yaml_reparses_via_clash_converter() {
        let (yaml, report) = ClashExporter.export(&sample_config()).unwrap();
        let parsed = ClashConverter::new()
            .parse(&yaml)
            .expect("export should be parseable by the import side");
        assert_eq!(parsed.proxies.len(), report.exported_proxies.len());
        assert_eq!(parsed.proxy_groups.len(), report.exported_groups.len());
        assert_eq!(parsed.rules.len(), report.exported_rules + 1); // + MATCH
    }

    /// ShadowQUIC export round trip (RIL-118): the key shape lands in the mihomo schema
    /// (kebab canonical keys congestion-controller / zero-rtt / udp-over-stream), and the
    /// exported YAML re-parses via ClashConverter back to equal ShadowQuic IR fields
    /// (real round-trip evidence — the default face writes no key: sni falls back to
    /// server, alpn defaults to h3, zero-rtt/udp-over-stream false)
    #[test]
    fn shadowquic_export_roundtrips_via_reparse() {
        let cfg = ProjectConfig {
            egress: vec![
                EgressDescriptor {
                    name: "sq-rt".into(),
                    spec: EgressConfig::ShadowQuic {
                        server: "sq.example.com".into(),
                        port: 443,
                        username: "u".into(),
                        password: "pw".into(),
                        server_name: Some("camo.example.com".into()),
                        alpn: Some(vec!["h3".into()]),
                        congestion_controller: Some("new-reno".into()),
                        zero_rtt: Some(true),
                        udp_over_stream: Some(true),
                    },
                },
                EgressDescriptor {
                    name: "sq-def".into(),
                    spec: EgressConfig::ShadowQuic {
                        server: "sq2.example.com".into(),
                        port: 8443,
                        username: "u2".into(),
                        password: "pw2".into(),
                        server_name: None,
                        alpn: None,
                        congestion_controller: None,
                        zero_rtt: None,
                        udp_over_stream: None,
                    },
                },
            ],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(report.exported_proxies, vec!["sq-rt", "sq-def"], "{yaml}");
        // explicit-face key shape
        assert!(yaml.contains("type: shadowquic"), "{yaml}");
        assert!(yaml.contains("congestion-controller: new-reno"), "{yaml}");
        assert!(yaml.contains("zero-rtt: true"), "{yaml}");
        assert!(yaml.contains("udp-over-stream: true"), "{yaml}");
        assert!(yaml.contains("sni: camo.example.com"), "{yaml}");
        // default face writes no key (the sq2 segment has no sni/zero-rtt/udp-over-stream)
        let sq2 = yaml.split("name: sq-def").nth(1).expect("sq2 segment");
        assert!(
            !sq2.contains("sni:"),
            "default sni falls back to server, no key written: {sq2}"
        );
        assert!(!sq2.contains("zero-rtt"), "{sq2}");
        assert!(!sq2.contains("udp-over-stream"), "{sq2}");
        assert!(!sq2.contains("congestion-controller"), "{sq2}");

        // re-parse back to IR: field equality (real round trip)
        let parsed = ClashConverter::new().parse(&yaml).unwrap();
        let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
        let by_name = |n: &str| {
            rillane
                .egress
                .iter()
                .find(|e| e.name == n)
                .unwrap_or_else(|| panic!("egress {n} missing"))
                .spec
                .clone()
        };
        let expected = by_name("sq-rt");
        assert_eq!(
            expected,
            EgressConfig::ShadowQuic {
                server: "sq.example.com".into(),
                port: 443,
                username: "u".into(),
                password: "pw".into(),
                server_name: Some("camo.example.com".into()),
                alpn: Some(vec!["h3".into()]),
                congestion_controller: Some("new-reno".into()),
                zero_rtt: Some(true),
                udp_over_stream: Some(true),
            },
            "sq-rt round-trip equality"
        );
        let expected_def = by_name("sq-def");
        assert_eq!(
            expected_def,
            EgressConfig::ShadowQuic {
                server: "sq2.example.com".into(),
                port: 8443,
                username: "u2".into(),
                password: "pw2".into(),
                server_name: None,
                alpn: None,
                congestion_controller: None,
                zero_rtt: None,
                udp_over_stream: None,
            },
            "sq-def default-face round-trip equality"
        );
    }

    /// Mieru export round trip (RIL-116): the key shape lands in the mihomo mieru schema
    /// (transport explicit "tcp" — this repo only ships the TCP carrier), and the exported
    /// YAML re-parses via ClashConverter back to equal Mieru IR fields (real round-trip
    /// evidence — multiplexing/udp reuse and the UDP carrier face are not shipped,
    /// defaults write no key)
    #[test]
    fn mieru_export_roundtrips_via_reparse() {
        let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "mi-rt".into(),
                spec: EgressConfig::Mieru {
                    server: "mi.example.com".into(),
                    port: 23420,
                    username: "u".into(),
                    password: "pw".into(),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(report.exported_proxies, vec!["mi-rt"], "{yaml}");
        assert!(yaml.contains("type: mieru"), "{yaml}");
        assert!(yaml.contains("transport: tcp"), "{yaml}");
        assert!(
            !yaml.contains("multiplexing"),
            "reuse face not shipped, no key written: {yaml}"
        );
        assert!(
            !yaml.contains("udp"),
            "UDP carrier not shipped, no key written: {yaml}"
        );

        // re-parse back to IR: field equality (real round trip)
        let parsed = ClashConverter::new().parse(&yaml).unwrap();
        let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
        assert_eq!(
            rillane.egress[0].spec,
            EgressConfig::Mieru {
                server: "mi.example.com".into(),
                port: 23420,
                username: "u".into(),
                password: "pw".into(),
            },
            "mi-rt round-trip equality"
        );
    }

    /// TrustTunnel export round trip (RIL-119): the key shape lands in the mihomo
    /// trusttunnel schema (SNI/skip-cert-verify/client-fingerprint written at present
    /// values; quic/name-cert-verify/the three reuse keys write no key by default), and
    /// the exported YAML re-parses via ClashConverter back to equal TrustTunnel IR fields
    /// (real round-trip evidence — with the named import rejections of explicit quic:
    /// true and name-cert-verify: false as corroboration)
    #[test]
    fn trusttunnel_export_roundtrips_via_reparse() {
        let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "tt-rt".into(),
                spec: EgressConfig::TrustTunnel {
                    server: "tt.example.com".into(),
                    port: 443,
                    username: "u".into(),
                    password: "pw".into(),
                    sni: Some("camo.example.com".into()),
                    skip_cert_verify: true,
                    tls_fingerprint: Some("chrome".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(report.exported_proxies, vec!["tt-rt"], "{yaml}");
        assert!(yaml.contains("type: trusttunnel"), "{yaml}");
        assert!(yaml.contains("sni: camo.example.com"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: chrome"), "{yaml}");
        assert!(
            !yaml.contains("quic"),
            "QUIC carrier not shipped, no key written: {yaml}"
        );
        assert!(
            !yaml.contains("name-cert-verify"),
            "cert verification always on (default same shape), no key written: {yaml}"
        );
        assert!(
            !yaml.contains("max-connections"),
            "reuse face is single connection per flow (default same shape), no key written: {yaml}"
        );

        // re-parse back to IR: field equality (real round trip)
        let parsed = ClashConverter::new().parse(&yaml).unwrap();
        let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
        assert_eq!(
            rillane.egress[0].spec,
            EgressConfig::TrustTunnel {
                server: "tt.example.com".into(),
                port: 443,
                username: "u".into(),
                password: "pw".into(),
                sni: Some("camo.example.com".into()),
                skip_cert_verify: true,
                tls_fingerprint: Some("chrome".into()),
            },
            "tt-rt round-trip equality"
        );
    }

    /// TrustTunnel import boundary (RIL-119): quic: true (H3/QUIC carrier) and
    /// name-cert-verify: false (degraded, no verification) are named-rejected on
    /// import; alpn without h2 is named-rejected (the spec pins h2)
    #[test]
    fn trusttunnel_import_boundary_named_rejects() {
        let base = |extra: &str| {
            format!(
                "proxies:\n  - name: tt\n    type: trusttunnel\n    server: tt.example.com\n    port: 443\n    username: u\n    password: pw\n{extra}proxy-groups: []\nrules: []\n"
            )
        };
        for (yaml, needle) in [
            (base("    quic: true\n"), "quic"),
            (base("    name-cert-verify: false\n"), "name-cert-verify"),
            (base("    alpn:\n      - h3\n"), "alpn"),
        ] {
            let err = ClashConverter::new()
                .convert_to_rillane(&ClashConverter::new().parse(&yaml).unwrap())
                .expect_err(needle);
            assert!(
                format!("{err:#}").contains(needle),
                "named rejection should contain {needle}: {err:#}"
            );
        }
        // defaults (quic/name-cert-verify/alpn all default) and udp: true both pass through
        let ok = base("    udp: true\n");
        let rillane = ClashConverter::new()
            .convert_to_rillane(&ClashConverter::new().parse(&ok).unwrap())
            .expect("udp: true default face passes through");
        assert_eq!(
            rillane.egress[0].spec,
            EgressConfig::TrustTunnel {
                server: "tt.example.com".into(),
                port: 443,
                username: "u".into(),
                password: "pw".into(),
                sni: None,
                skip_cert_verify: false,
                tls_fingerprint: None,
            },
            "default face passes through"
        );
    }

    /// G0-2 domain regex export round trip: `DomainRegex` condition → `DOMAIN-REGEX`
    /// rule string, and the exported YAML re-parses via ClashConverter back to the
    /// `DomainRegex` variant (export → reparse real round-trip evidence).
    #[test]
    fn domain_regex_roundtrips_via_export_and_reparse() {
        let mut cfg = sample_config();
        cfg.routing.rules = vec![RouteRule {
            name: "ads-regex".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^ad\d+\.".into()],
            }],
            target: "vm".into(),
        }];
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert!(
            yaml.contains(r"DOMAIN-REGEX,^ad\d+\.,vm"),
            "DOMAIN-REGEX rule should be exported: {yaml}"
        );
        assert_eq!(report.exported_rules, 1);

        // rule strings produced by the export face should re-parse on the import side
        // as DomainRegex
        let parsed = ClashConverter::new()
            .parse(&yaml)
            .expect("export should be parseable by the import side");
        let regex_rule = parsed
            .rules
            .iter()
            .find(|r| matches!(r, ClashRule::DomainRegex { .. }))
            .expect("a DomainRegex rule should exist");
        match regex_rule {
            ClashRule::DomainRegex { patterns, .. } => {
                assert_eq!(patterns, &vec![r"^ad\d+\.".to_string()]);
            }
            other => panic!("should be DomainRegex: {other:?}"),
        }
    }

    /// Audit finding 2026-11-04: `^ad{1,3}\.com$` is a legal regex but contains commas;
    /// exported as `DOMAIN-REGEX,^ad{1,3}\.com$,vm` the import side field-splits on
    /// commas, truncating the regex and turning the target into `3}\.com$`. Regression:
    /// comma-containing patterns produce no corrupted rules; the whole entry is logged
    /// into skipped (the caller can present it) and no DOMAIN-REGEX line gets field-split
    /// by the import side.
    #[test]
    fn domain_regex_containing_comma_is_reported_not_corrupted() {
        let mut cfg = sample_config();
        cfg.routing.rules = vec![RouteRule {
            name: "comma-regex".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^ad{1,3}\.com$".into()],
            }],
            target: "vm".into(),
        }];
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(
            report.exported_rules, 0,
            "comma-containing regex should not be exported"
        );
        assert!(
            report.skipped.iter().any(|s| s.contains(
                "regex contains a comma; Clash rule string field-splitting cannot round-trip"
            )),
            "skip reason should be logged: {:?}",
            report.skipped
        );
        assert!(
            !yaml.contains("DOMAIN-REGEX"),
            "must not produce a rule string the import side would field-split: {yaml}"
        );
    }

    /// G0-2 regression: `DomainFull`/`GeoSite` export as Clash `DOMAIN`/
    /// `GEOSITE` lines and re-parse on the import side into the corresponding conditions
    /// (exact-domain/site-category semantics preserved, no longer degraded to a suffix
    /// superset or skipped).
    #[test]
    fn domain_full_and_geosite_roundtrip() {
        let mut cfg = sample_config();
        cfg.routing.rules = vec![
            RouteRule {
                name: "exact".into(),
                matches: vec![MatchCondition::DomainFull {
                    values: vec!["exact.org".into()],
                }],
                target: "vm".into(),
            },
            RouteRule {
                name: "sites".into(),
                matches: vec![MatchCondition::GeoSite {
                    category: "cn".into(),
                }],
                target: "direct-out".into(),
            },
        ];
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(report.exported_rules, 2, "{:?}", report.skipped);
        assert!(yaml.contains("DOMAIN,exact.org,vm"), "{yaml}");
        assert!(yaml.contains("GEOSITE,cn,DIRECT"), "{yaml}");

        let parsed = ClashConverter::new().parse(&yaml).unwrap_or_else(|e| {
            panic!("exported YAML should be parseable by the import side: {e:#}\n{yaml}")
        });
        assert!(parsed
            .rules
            .iter()
            .any(|rule| matches!(rule, ClashRule::Domain { domains, .. } if domains == &vec!["exact.org".to_string()])));
        assert!(parsed.rules.iter().any(
            |rule| matches!(rule, ClashRule::Geosite { country_code, .. } if country_code == "cn")
        ));
    }

    /// Audit finding 2026-11-05: when a comma-containing regex was skipped whole,
    /// clash_export still took the `rules.len()==before` branch and added a misleading
    /// "Any/Not logical conditions not exported to Clash yet" entry; the same rule was
    /// logged twice with a false second reason. Regression: when the skip reason already
    /// carries a concrete explanation, the generic Any/Not reason is no longer added
    /// (single log entry).
    #[test]
    fn comma_regex_rule_not_also_reported_as_any_not() {
        let mut cfg = sample_config();
        cfg.routing.rules = vec![RouteRule {
            name: "comma-regex".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^ad{1,3}\.com$".into()],
            }],
            target: "vm".into(),
        }];
        let (_, report) = ClashExporter.export(&cfg).unwrap();
        let comma_notes: Vec<&String> = report
            .skipped
            .iter()
            .filter(|s| {
                s.contains(
                    "regex contains a comma; Clash rule string field-splitting cannot round-trip",
                )
            })
            .collect();
        assert_eq!(
            comma_notes.len(),
            1,
            "comma-containing regex should log one concrete skip reason"
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.contains("Any/Not logical conditions not exported to Clash yet")),
            "the misleading generic Any/Not reason must not be added: {:?}",
            report.skipped
        );
    }

    /// Group strategy mapping policy: Fixed→select, ConsistentHash→consistent-hashing,
    /// Weighted→round-robin (degradation logged)
    #[test]
    fn strategy_mapping_and_degrade_notes() {
        assert!(matches!(
            group_type(&Strategy::Fixed),
            ClashProxyGroupType::Select
        ));
        assert_eq!(
            load_balance_strategy(&Strategy::ConsistentHash).as_deref(),
            Some("consistent-hashing")
        );
        assert_eq!(
            load_balance_strategy(&Strategy::Weighted).as_deref(),
            Some("round-robin")
        );
        assert!(group_type(&Strategy::Latency) == ClashProxyGroupType::UrlTest);

        let mut cfg = sample_config();
        cfg.routing.groups[0].strategy = Strategy::Weighted;
        cfg.routing.rules.clear();
        let (_, report) = ClashExporter.export(&cfg).unwrap();
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.contains("group auto") && s.contains("Weighted")),
            "Weighted degradation should be logged (member weight face): {:?}",
            report.skipped
        );
    }

    /// Multi-egress negative shape: an invalid endpoint is logged and no proxy is
    /// produced; vmess ws without host does not blow up
    #[test]
    fn export_rejects_bad_endpoint_and_tolerates_missing_host() {
        let mut cfg = sample_config();
        if let EgressConfig::Wireguard { endpoint, .. } = &mut cfg.egress[4].spec {
            *endpoint = "no-port-here".into();
        }
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.contains("wg") && s.contains("endpoint")),
            "invalid endpoint should be logged: {:?}",
            report.skipped
        );
        assert!(!yaml.contains("type: wireguard"));

        let mut cfg = sample_config();
        if let EgressConfig::Vmess { host, network, .. } = &mut cfg.egress[1].spec {
            *host = None;
            *network = "ws".into();
        }
        let (yaml, _) = ClashExporter.export(&cfg).unwrap();
        assert!(
            yaml.contains("path: /ray") && !yaml.contains("Host:"),
            "{yaml}"
        );
    }

    /// grpc node export: grpc-opts.grpc-service-name lands as a key inside the block;
    /// ws-opts is not produced
    #[test]
    fn grpc_opts_exported_for_grpc_network() {
        let mut cfg = sample_config();
        if let EgressConfig::Vmess {
            network,
            path,
            grpc_service_name,
            ..
        } = &mut cfg.egress[1].spec
        {
            *network = "grpc".into();
            *path = None;
            *grpc_service_name = Some("GunService".into());
        }
        let (yaml, _) = ClashExporter.export(&cfg).unwrap();
        assert!(
            yaml.contains("grpc-opts:") && yaml.contains("grpc-service-name: GunService"),
            "{yaml}"
        );
        assert!(!yaml.contains("ws-opts:"), "{yaml}");
    }

    #[test]
    fn h2_opts_exported_for_h2_network() {
        let mut cfg = sample_config();
        if let EgressConfig::Vmess {
            network,
            path,
            host,
            grpc_service_name,
            ..
        } = &mut cfg.egress[1].spec
        {
            *network = "h2".into();
            *path = Some("/h2path".into());
            *host = Some(vec!["cdn.example.com".into()]);
            *grpc_service_name = None;
        }
        let (yaml, _) = ClashExporter.export(&cfg).unwrap();
        assert!(yaml.contains("network: h2"), "{yaml}");
        assert!(
            yaml.contains("h2-opts:")
                && yaml.contains("path: /h2path")
                && yaml.contains("cdn.example.com"),
            "{yaml}"
        );
        assert!(!yaml.contains("grpc-opts:"), "{yaml}");
        assert!(!yaml.contains("ws-opts:"), "{yaml}");
    }

    /// SSR export round trip (RIL-115): the key shape lands in the mihomo ssr schema
    /// (cipher/protocol/obfs/obfs-param/protocol-param), and the exported YAML re-parses
    /// via ClashConverter back to equal SSR IR fields (real round-trip evidence —
    /// defaults write no key, same policy)
    #[test]
    fn ssr_export_roundtrips_via_reparse() {
        let cfg = ProjectConfig {
            egress: vec![EgressDescriptor {
                name: "ssr-rt".into(),
                spec: EgressConfig::Shadowsocksr {
                    server: "ssr.example.com".into(),
                    port: 8388,
                    method: "aes-128-ctr".into(),
                    password: "pw".into(),
                    protocol: "auth_aes128_sha1".into(),
                    obfs: "http_simple".into(),
                    obfs_param: Some("cdn.example.com".into()),
                    protocol_param: Some("3411:abcd".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = ClashExporter.export(&cfg).unwrap();
        assert_eq!(report.exported_proxies, vec!["ssr-rt"], "{yaml}");
        assert!(yaml.contains("type: ssr"), "{yaml}");
        assert!(yaml.contains("cipher: aes-128-ctr"), "{yaml}");
        assert!(yaml.contains("protocol: auth_aes128_sha1"), "{yaml}");
        assert!(yaml.contains("obfs: http_simple"), "{yaml}");
        assert!(yaml.contains("obfs-param: cdn.example.com"), "{yaml}");
        assert!(yaml.contains("protocol-param: 3411:abcd"), "{yaml}");

        // re-parse back to IR: field equality (real round trip)
        let parsed = ClashConverter::new().parse(&yaml).unwrap();
        let rillane = ClashConverter::new().convert_to_rillane(&parsed).unwrap();
        assert_eq!(
            rillane.egress[0].spec,
            EgressConfig::Shadowsocksr {
                server: "ssr.example.com".into(),
                port: 8388,
                method: "aes-128-ctr".into(),
                password: "pw".into(),
                protocol: "auth_aes128_sha1".into(),
                obfs: "http_simple".into(),
                obfs_param: Some("cdn.example.com".into()),
                protocol_param: Some("3411:abcd".into()),
            },
            "ssr-rt round-trip equality"
        );
    }
}
