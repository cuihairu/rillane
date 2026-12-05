//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (lib.rs re-exports keep paths).

use std::sync::Arc;

use dashmap::DashMap;
use rillane_config::{MatchCondition, RouteRule, RuleSetLibrary};
use rillane_core::{FlowContext, TargetProto};

use super::engine::{cached_regex, ip_in_cidr};
use super::geo::{geoip_country, host_to_ip, GeoDatabases};
pub(crate) fn matches_rule(
    regex_cache: &DashMap<String, Arc<regex::Regex>>,
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    rule: &RouteRule,
    ctx: &FlowContext,
) -> bool {
    rule.matches
        .iter()
        .all(|matcher| matches_condition(regex_cache, geo, rule_sets, matcher, ctx))
}

/// Match a single condition (recursion supports Any/Not logic combinations
/// and RuleSetRef reference expansion).
pub(crate) fn matches_condition(
    regex_cache: &DashMap<String, Arc<regex::Regex>>,
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    cond: &MatchCondition,
    ctx: &FlowContext,
) -> bool {
    match cond {
        MatchCondition::Any { conditions } => conditions
            .iter()
            .any(|c| matches_condition(regex_cache, geo, rule_sets, c, ctx)),
        MatchCondition::Not { condition } => {
            !matches_condition(regex_cache, geo, rule_sets, condition, ctx)
        }
        MatchCondition::DomainSuffix { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values
                .iter()
                .any(|suffix| host.ends_with(&suffix.to_ascii_lowercase()))
        }
        MatchCondition::DomainKeyword { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values
                .iter()
                .any(|keyword| host.contains(&keyword.to_ascii_lowercase()))
        }
        MatchCondition::DomainFull { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values.iter().any(|v| host == v.to_ascii_lowercase())
        }
        MatchCondition::DomainRegex { patterns } => patterns.iter().any(|pattern| {
            // Build-time `RoutingConfig::validate` already rejects invalid
            // patterns; `unwrap_or(false)` here is purely defensive (no
            // panic when programmatically constructed configs bypass
            // validate). Compiled results go through the engine-level cache
            // (`regex_cache`): one pattern compiles once, and `reload`
            // prunes stale patterns per the new config.
            cached_regex(regex_cache, pattern)
                .map(|re| re.is_match(&ctx.target.host))
                .unwrap_or(false)
        }),
        MatchCondition::Geoip { country } => {
            // G0-2: database query replaces the annotation equivalent. For
            // domain targets never resolve DNS (the routing plane does no
            // resolution) and never match; IP literals look up the mmdb
            // country code.
            let Some(ip) = host_to_ip(&ctx.target.host) else {
                return false;
            };
            let Some(db) = geo.geoip() else {
                return false;
            };
            geoip_country(&db, ip)
                .map(|c| c.eq_ignore_ascii_case(country))
                .unwrap_or(false)
        }
        MatchCondition::GeoSite { category } => {
            // G0-2: query the `.dat` database for the GeoSite category by
            // target host. Domains and IPs are both queryable (domain
            // entries compare by domain; an IP literal never matches a
            // domain entry — the v2fly site library is domain-only).
            let Some(db) = geo.geosite() else {
                return false;
            };
            db.matches(category, &ctx.target.host)
        }
        MatchCondition::Network { cidrs } => ctx
            .metadata
            .annotations
            .get("client.cidr")
            .map(|cidr| cidrs.iter().any(|rule_cidr| rule_cidr == cidr))
            .unwrap_or(false),
        MatchCondition::IpCidr { cidrs } => {
            let Ok(ip) = ctx.target.host.parse::<std::net::IpAddr>() else {
                return false;
            };
            cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr))
        }
        MatchCondition::Port { values } => values.contains(&ctx.target.port),
        // tun-dataplane.md §2.5: exact match on the process.name annotation
        // injected by TUN first-packet attribution (= /proc/<pid>/comm,
        // kernel-truncated to 15 bytes; case-sensitive — RIL-015 keeps case
        // semantics independent, no folding); missing annotation never
        // matches
        MatchCondition::Process { values } => ctx
            .metadata
            .annotations
            .get("process.name")
            .map(|name| values.iter().any(|v| v == name))
            .unwrap_or(false),
        // RIL-015: process executable path — full-string exact comparison on
        // the `process.path` annotation (case-sensitive, no comm truncation);
        // when the path is unavailable the missing annotation never matches,
        // and a short name never impersonates the path (same as
        // ProcessIdentity)
        MatchCondition::ProcessPath { values } => ctx
            .metadata
            .annotations
            .get("process.path")
            .map(|path| values.iter().any(|v| v == path))
            .unwrap_or(false),
        // RIL-014: source port — the local five-tuple source port enters the
        // evaluation surface via the `net.src_port` annotation (same
        // injection precedent as client.cidr/process.name); a missing
        // annotation never matches. Strictly separate from `Port`
        // (destination port).
        MatchCondition::SrcPort { values } => ctx
            .metadata
            .annotations
            .get("net.src_port")
            .and_then(|v| v.parse::<u16>().ok())
            .map(|src| values.contains(&src))
            .unwrap_or(false),
        // RIL-014: transport protocol — exact target proto classification
        // (tcp/udp/quic), case-insensitive; Quic belongs to the UDP plane
        // but is classified by its literal proto here, without folding.
        MatchCondition::Proto { protocols } => {
            let actual = match ctx.target.proto {
                TargetProto::Tcp => "tcp",
                TargetProto::Udp => "udp",
                TargetProto::Quic => "quic",
            };
            protocols.iter().any(|p| p.eq_ignore_ascii_case(actual))
        }
        // RIL-014: rule set reference — look up the `routing.rule_sets`
        // library by name; any hit among the library's conditions counts as
        // a hit (recursion supports logic combinations); an unknown name
        // (payload not loaded / source dead) never matches — same semantics
        // as GeoSite without a database, no fake matches.
        MatchCondition::RuleSetRef { name } => rule_sets
            .get(name)
            .map(|entry| {
                entry
                    .conditions
                    .iter()
                    .any(|c| matches_condition(regex_cache, geo, rule_sets, c, ctx))
            })
            .unwrap_or(false),
    }
}
