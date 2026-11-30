//! geosite/chnroutes text rule-source batch import (O-dns1, dns-partition.md §10)
//!
//! Input = a v2fly text rule-source line set (geosite domain list / chnroutes CIDR
//! list), parsed line by line into structured entries, then produced per target face:
//! - Routing face (`routing.rules`): a bare domain list → one `DomainSuffix` union
//!   condition; `full:` → `DomainFull` (G0-2 exact-domain matching as its own
//!   condition); `keyword:` → `DomainKeyword`; `regexp:` → `DomainRegex`;
//!   CIDR → `Network` — each becomes its own rule
//!   (`matches` multi-conditions are AND; lists of different types cannot merge into
//!   one rule, see §AND in this file);
//! - DNS split face (`network.dns.rules`): bare domain/`domain:` → exact + suffix
//!   dual pattern (D-2: suffix needs the leading dot and excludes the domain itself,
//!   exact adds the domain itself); `full:` → exact; keyword/regexp/CIDR have no
//!   corresponding DNS-face pattern and error out explicitly instead of silently
//!   degrading.
//!
//! Semantics-alignment precedent: clash.rs `DOMAIN → DomainFull` (the G0-2
//! exact-domain matching route condition is already in place, no longer converted to
//! a suffix superset).

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use rillane_config::{DnsGroup, DnsRuleConfig, MatchCondition, RouteRule};

/// Parsed rule-source entry set
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSourceImport {
    /// Bare-domain/`domain:` entries (routing face = suffix union; DNS face = exact + suffix)
    pub domains: Vec<String>,
    /// `full:` entries (routing face = merged into the suffix union; DNS face = exact)
    pub fulls: Vec<String>,
    /// `keyword:` entries (routing face only)
    pub keywords: Vec<String>,
    /// `regexp:` entries (routing face only; Rust `regex` syntax, `is_match` semantics)
    pub regexps: Vec<String>,
    /// Normalized CIDRs (bare IPs gain /32 or /128)
    pub cidrs: Vec<String>,
    /// Inexpressible entries and reasons (regexp/include/attribute lines/malformed
    /// lines) — reported per entry, non-blocking
    pub skipped: Vec<String>,
}

/// Routing-face output: at most four rules (domain/exact-domain/keyword/CIDR, one
/// each; empty classes produce no rule). Rule names are `<name>`, `<name>-full`,
/// `<name>-keyword`, `<name>-regexp`, `<name>-cidr`.
pub fn to_routing_rules(src: &RuleSourceImport, name: &str, target: &str) -> Vec<RouteRule> {
    let mut rules = Vec::new();
    if !src.domains.is_empty() {
        rules.push(RouteRule {
            name: name.to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: src.domains.clone(),
            }],
            target: target.to_string(),
        });
    }
    if !src.fulls.is_empty() {
        // G0-2 `full:`: exact-domain matching as its own condition (no longer merged
        // into the suffix superset).
        rules.push(RouteRule {
            name: format!("{name}-full"),
            matches: vec![MatchCondition::DomainFull {
                values: src.fulls.clone(),
            }],
            target: target.to_string(),
        });
    }
    if !src.keywords.is_empty() {
        rules.push(RouteRule {
            name: format!("{name}-keyword"),
            matches: vec![MatchCondition::DomainKeyword {
                values: src.keywords.clone(),
            }],
            target: target.to_string(),
        });
    }
    if !src.regexps.is_empty() {
        rules.push(RouteRule {
            name: format!("{name}-regexp"),
            matches: vec![MatchCondition::DomainRegex {
                patterns: src.regexps.clone(),
            }],
            target: target.to_string(),
        });
    }
    if !src.cidrs.is_empty() {
        rules.push(RouteRule {
            name: format!("{name}-cidr"),
            matches: vec![MatchCondition::IpCidr {
                cidrs: src.cidrs.clone(),
            }],
            target: target.to_string(),
        });
    }
    rules
}

/// DNS split-face output: bare domain/`domain:` → exact + suffix dual pattern;
/// `full:` → exact. keyword/CIDR have no DNS-face pattern and error out (no silent
/// degradation).
pub fn to_dns_rules(src: &RuleSourceImport, group: DnsGroup) -> Result<Vec<DnsRuleConfig>> {
    if !src.keywords.is_empty() {
        return Err(anyhow!(
            "keyword entries ({} items) have no DNS split-face pattern (exact/suffix); use --face routing",
            src.keywords.len()
        ));
    }
    if !src.regexps.is_empty() {
        return Err(anyhow!(
            "regexp entries ({} items) have no DNS split-face pattern (exact/suffix); use --face routing",
            src.regexps.len()
        ));
    }
    if !src.cidrs.is_empty() {
        return Err(anyhow!(
            "CIDR entries ({} items) do not apply to the DNS split face (domain patterns); use --face routing",
            src.cidrs.len()
        ));
    }
    let mut rules = Vec::new();
    let mut push = |pattern: &str| {
        rules.push(DnsRuleConfig {
            pattern: pattern.to_string(),
            group,
        });
    };
    for d in &src.domains {
        push(d); // exact: the domain itself
        push(&format!(".{d}")); // suffix: subdomains (leading dot, excludes the domain itself — D-2)
    }
    for f in &src.fulls {
        push(f);
    }
    Ok(rules)
}

/// Parse a text rule source line by line. Supports `#` comments and blank lines;
/// `domain:`/`full:`/`keyword:`/`regexp:`/`include:` prefixes and bare lines;
/// `@attr` attribute lines are skipped whole (attribute-filtering semantics are
/// outside the lightweight face); CIDR detection = IP or IP/prefix.
pub fn parse_rule_source(raw: &str) -> RuleSourceImport {
    let mut out = RuleSourceImport::default();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("include:") {
            out.skipped
                .push(format!("{line} (include needs multi-file aggregation; single-file import does not support it)"));
            continue;
        }
        // @attribute filtering is checked before the regexp branch (audit finding
        // 2026-11-04): if the attribute text of `regexp:... @cn` entered the
        // expression, expected domains would stop matching, and the line should be
        // reported as skipped whole anyway; so the attribute check runs first — a
        // regex line with an attribute is skipped whole.
        if line.contains('@') {
            out.skipped.push(format!(
                "{line} (@attribute filtering semantics are outside the lightweight face)"
            ));
            continue;
        }
        if let Some(v) = line.strip_prefix("regexp:") {
            if v.is_empty() {
                out.skipped.push(format!("{line} (regexp is empty)"));
            } else {
                out.regexps.push(v.to_string());
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("domain:") {
            push_domain(&mut out, v, line);
        } else if let Some(v) = line.strip_prefix("full:") {
            if valid_domain(v) {
                out.fulls.push(v.to_string());
            } else {
                out.skipped.push(format!("{line} (invalid domain format)"));
            }
        } else if let Some(v) = line.strip_prefix("keyword:") {
            if v.is_empty() {
                out.skipped.push(format!("{line} (keyword is empty)"));
            } else {
                out.keywords.push(v.to_string());
            }
        } else if let Some(cidr) = normalize_cidr(line) {
            out.cidrs.push(cidr);
        } else if line.contains('/') {
            out.skipped.push(format!("{line} (invalid CIDR format)"));
        } else {
            push_domain(&mut out, line, line);
        }
    }
    out
}

fn push_domain(out: &mut RuleSourceImport, v: &str, raw: &str) {
    if valid_domain(v) {
        out.domains.push(v.to_string());
    } else {
        out.skipped.push(format!("{raw} (invalid domain format)"));
    }
}

/// Lightweight domain validation: non-empty, no whitespace, no `/` (CIDRs are routed
/// to their own branch earlier).
fn valid_domain(v: &str) -> bool {
    !v.is_empty() && !v.contains(char::is_whitespace) && !v.contains('/')
}

/// Bare IP → /32 (v4) or /128 (v6); `ip/prefix` validates the prefix bound and stays
/// as written. Returns None on parse failure (the caller treats it as a domain or a
/// malformed line).
fn normalize_cidr(line: &str) -> Option<String> {
    if let Some((ip, prefix)) = line.rsplit_once('/') {
        let ip: IpAddr = ip.parse().ok()?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix: u8 = prefix.parse().ok()?;
        if prefix > max {
            return None;
        }
        Some(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = line.parse().ok()?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Some(format!("{ip}/{max}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_geosite_text_matrix() {
        let src = parse_rule_source(
            "# comment line\n\
             \n\
             example.com\n\
             domain:foo.bar\n\
             full:exact.org\n\
             keyword:video\n\
             regexp:^ad\\d+\\.\n\
             include:cn\n\
             bad domain\n\
             domain:\n\
             example.net @cn\n",
        );
        assert_eq!(src.domains, vec!["example.com", "foo.bar"]);
        assert_eq!(src.fulls, vec!["exact.org"]);
        assert_eq!(src.keywords, vec!["video"]);
        assert_eq!(src.regexps, vec![r"^ad\d+\."]);
        assert!(src.cidrs.is_empty());
        // include/attribute/malformed-domain lines land in skipped one by one with
        // recognizable reasons (the regexp already landed in regexps)
        assert_eq!(src.skipped.len(), 4, "{:?}", src.skipped);
        assert!(src.skipped.iter().all(|s| !s.contains("regexp")));
        assert!(src.skipped.iter().any(|s| s.contains("include")));
        assert!(src.skipped.iter().any(|s| s.contains("@attribute")));
        assert!(src.skipped.iter().filter(|s| s.contains("invalid")).count() >= 2);
    }

    #[test]
    fn parse_chnroutes_cidrs() {
        let src = parse_rule_source(
            "1.0.1.0/24\n1.0.2.0/24\n8.8.8.8\n2001:db8::/32\n::1\n1.2.3.4/33\nnope/24\n",
        );
        assert_eq!(
            src.cidrs,
            vec![
                "1.0.1.0/24",
                "1.0.2.0/24",
                "8.8.8.8/32",
                "2001:db8::/32",
                "::1/128",
            ]
        );
        // out-of-bound prefixes and malformed lines land in skipped
        assert_eq!(src.skipped.len(), 2, "{:?}", src.skipped);
        assert!(src.domains.is_empty());
    }

    /// Audit finding 2026-11-04: the `regexp:` branch used to run before the `@`
    /// attribute check, so `regexp:^example\.com$ @cn` was imported as a regex
    /// instead of being skipped whole — attribute text entering the expression made
    /// expected domains stop matching. Regression: attribute lines are skipped whole
    /// and never enter regexps.
    #[test]
    fn regexp_with_attribute_is_skipped_whole_line() {
        let src = parse_rule_source("regexp:^example\\.com$ @cn\nregexp:^plain\\.com$\n");
        assert_eq!(
            src.regexps,
            vec![r"^plain\.com$"],
            "the pure regex enters regexps"
        );
        assert!(
            src.regexps.iter().all(|r| !r.contains('@')),
            "attribute text must not enter regexps"
        );
        assert!(
            src.skipped.iter().any(|s| s.contains("@attribute")),
            "a regex line with an attribute should be skipped whole: {:?}",
            src.skipped
        );
    }

    #[test]
    fn routing_rules_split_by_condition_type() {
        // matches multi-conditions are AND: lists of different types each become their
        // own rule (§AND)
        let src = parse_rule_source("example.com\nkeyword:video\nregexp:^ad\\.\n10.0.0.0/8\n");
        let rules = to_routing_rules(&src, "cn", "direct-main");
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].name, "cn");
        assert_eq!(rules[0].target, "direct-main");
        assert!(
            matches!(&rules[0].matches[0], MatchCondition::DomainSuffix { values } if values == &vec!["example.com".to_string()])
        );
        assert_eq!(rules[1].name, "cn-keyword");
        assert!(matches!(
            &rules[1].matches[0],
            MatchCondition::DomainKeyword { .. }
        ));
        assert_eq!(rules[2].name, "cn-regexp");
        assert!(matches!(
            &rules[2].matches[0],
            MatchCondition::DomainRegex { patterns } if patterns == &vec![r"^ad\.".to_string()]
        ));
        assert_eq!(rules[3].name, "cn-cidr");
        assert!(matches!(
            &rules[3].matches[0],
            MatchCondition::IpCidr { .. }
        ));

        // G0-2: `full:` becomes its own exact-domain matching rule, no longer merged
        // into the suffix superset.
        let full_src = parse_rule_source("a.com\nfull:b.com\n");
        let rules = to_routing_rules(&full_src, "x", "auto");
        assert_eq!(rules.len(), 2);
        assert!(matches!(
            &rules[0].matches[0],
            MatchCondition::DomainSuffix { values } if values == &vec!["a.com".to_string()]
        ));
        assert_eq!(rules[1].name, "x-full");
        assert!(matches!(
            &rules[1].matches[0],
            MatchCondition::DomainFull { values } if values == &vec!["b.com".to_string()]
        ));
    }

    #[test]
    fn dns_rules_expand_exact_plus_suffix() {
        let src = parse_rule_source("example.com\nfull:exact.org\n");
        let rules = to_dns_rules(&src, DnsGroup::Trusted).expect("should expand");
        // bare domain → exact for the domain itself + suffix for subdomains (two
        // rules); full → one exact rule
        assert_eq!(
            rules,
            vec![
                DnsRuleConfig {
                    pattern: "example.com".into(),
                    group: DnsGroup::Trusted
                },
                DnsRuleConfig {
                    pattern: ".example.com".into(),
                    group: DnsGroup::Trusted
                },
                DnsRuleConfig {
                    pattern: "exact.org".into(),
                    group: DnsGroup::Trusted
                },
            ]
        );

        // regexp entries have no DNS split-face pattern and error out explicitly
        // instead of silently degrading
        let src = parse_rule_source("regexp:^ad\\.\n");
        let err = to_dns_rules(&src, DnsGroup::Trusted).unwrap_err();
        assert!(err.to_string().contains("regexp"), "{err}");
    }

    #[test]
    fn dns_rules_reject_keyword_and_cidr() {
        let kw = parse_rule_source("keyword:video\n");
        assert!(to_dns_rules(&kw, DnsGroup::Domestic).is_err());
        let cidr = parse_rule_source("10.0.0.0/8\n");
        assert!(to_dns_rules(&cidr, DnsGroup::Domestic).is_err());
    }

    #[test]
    fn emitted_fragments_roundtrip_via_serde() {
        // the output can be read back as-is by serde (the rillanectl output-face contract)
        let src = parse_rule_source("example.com\n10.0.0.0/8\n");
        let routing = to_routing_rules(&src, "cn", "direct-main");
        let yaml = serde_yaml::to_string(&routing).expect("should serialize");
        let back: Vec<RouteRule> = serde_yaml::from_str(&yaml).expect("should read back");
        assert_eq!(back.len(), 2);

        let dns = to_dns_rules(&parse_rule_source("a.com"), DnsGroup::Domestic).unwrap();
        let yaml = serde_yaml::to_string(&dns).expect("should serialize");
        let back: Vec<DnsRuleConfig> = serde_yaml::from_str(&yaml).expect("should read back");
        assert_eq!(back.len(), 2);
    }

    #[test]
    fn empty_source_yields_no_rules() {
        let src = parse_rule_source("# only comments\n\n");
        assert!(to_routing_rules(&src, "n", "t").is_empty());
        assert!(to_dns_rules(&src, DnsGroup::Domestic).unwrap().is_empty());
    }
}
