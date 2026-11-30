//! RIL-141 region bypass presets and sample preview (pure surface).
//!
//! Design basis (ui-prototype-v1.md §4): the normal rule mode recommends an
//! explicit ordering -- hard boundaries -> user's explicit high-priority
//! application/domain rules -> selected region rules -> default action;
//! **relative order is shown at import time and user priority must never be
//! rewritten on refresh**; when GeoIP/domain evidence is missing or
//! contradictory the configured fallback is used with the reason shown;
//! LAN / proxy-node / DNS-guidance bypasses are independent of region presets.
//!
//! This module delivers:
//! - two in-tree versioned presets: [`RegionPresetKind::MainlandDirect`]
//!   (mainland direct / everything else on default = proxy direction) and
//!   [`RegionPresetKind::MainlandProxy`] (reverse: mainland via proxy,
//!   everything else on default = direct direction);
//! - versioned domain/IP rule sets (in-tree constant payload + inspectable
//!   source cards; sample seed sets are honestly labeled non-exhaustive --
//!   the full surface uses geosite_db/geoip_db database conditions);
//! - [`RoutingConfig::apply_region_preset`]: template expansion (appended
//!   after user rules -- user first then region, user priority is never
//!   rewritten; same-named rules/rule-sets the user explicitly declared win
//!   and the template steps back; repeated expansion is idempotent);
//! - [`region_preset_preview`]: sample preview (evaluation order,
//!   rule-set source cards, direction hint and unknown-geo fallback note).
//!
//! Global/direct mode pauses preset rules via RIL-140
//! `mode::mode_override_preview`'s pause list (preset rules are ordinary
//! rules) -- integration tests pin this down.

use serde::{Deserialize, Serialize};

use crate::MatchCondition;
use crate::RouteRule;
use crate::RoutingConfig;

/// Preset version (incremented when the in-tree payload changes; the source
/// card ships with the preview for inspection)
pub const REGION_PRESET_VERSION: u32 = 1;

/// Preset rule name prefix (template namespace -- a same-named user
/// declaration counts as an explicit override and the template steps back)
pub const REGION_RULE_PREFIX: &str = "region-";

/// LAN bypass rule-set name (IP surface; payload = RFC 1918/4193/4291
/// private ranges, complete and stable)
pub const REGION_LAN_SET: &str = "region-lan";
/// CN domain sample rule-set name (domain-surface seeds; full coverage uses
/// the geo_site `cn` category)
pub const REGION_CN_DOMAIN_SAMPLE_SET: &str = "region-cn-domain-sample";
/// CN IP sample rule-set name (IP-surface seeds; full coverage uses the
/// geoip database)
pub const REGION_CN_IP_SAMPLE_SET: &str = "region-cn-ip-sample";

/// Preset rule names (expansion products; a same name in place means already
/// expanded or user-declared)
pub const REGION_LAN_RULE: &str = "region-lan";
pub const REGION_CN_DOMAIN_RULE: &str = "region-cn-domain";
pub const REGION_CN_IP_RULE: &str = "region-cn-ip";

/// Region preset direction (RIL-141):
/// - `mainland_direct` (mainland direct): CN domains/IPs and LAN -> `direct`
///   egress, other traffic uses `routing.default_node` (expected to point to
///   a proxy group/node);
/// - `mainland_proxy` (reverse preset): CN domains/IPs -> `proxy` egress,
///   LAN always direct (independent bypass), other traffic uses
///   `routing.default_node` (expected to point to a direct egress).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionPresetKind {
    /// Mainland direct: CN -> direct egress, everything else on default
    /// (proxy direction)
    MainlandDirect,
    /// Reverse preset: CN -> proxy egress, everything else on default
    /// (direct direction)
    MainlandProxy,
}

/// Region preset block (RIL-141): the `routing.region_preset` declaration
/// surface. When present the block expands into effect; `direct`/`proxy`
/// are group names or egress node names (same contract as rule targets).
/// deny_unknown_fields makes a misspelled subfield fail immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionPresetBlock {
    /// Preset direction
    pub kind: RegionPresetKind,
    /// Direct-side target (group name or Direct egress node name; LAN
    /// bypass always uses it)
    pub direct: String,
    /// Proxy-side target (group name or node name; the reverse preset's CN
    /// face uses it)
    pub proxy: String,
}

/// Versioned rule-set source card (`source scope is inspectable` acceptance
/// surface): name/semantic domain/version/source/entry count ship with the
/// preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionRuleSetCard {
    /// Rule-set name (a `config.rule_sets` key)
    pub name: String,
    /// Semantic domain: `domain` / `ipcidr`
    pub behavior: String,
    /// Payload version (`REGION_PRESET_VERSION`)
    pub version: u32,
    /// Source note (provenance wording of the in-tree constants)
    pub source: String,
    /// Number of payload conditions
    pub entries: usize,
}

/// Sample preview (RIL-141 `sample preview` acceptance surface): the
/// evaluation order, source cards and fixed notes readable before
/// import/switch. All serializable, no sensitive values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionPresetPreview {
    /// Preset version
    pub version: u32,
    /// Preset direction
    pub kind: RegionPresetKind,
    /// Direct-side target
    pub direct: String,
    /// Proxy-side target
    pub proxy: String,
    /// Versioned rule-set source cards (declaration order)
    pub rule_sets: Vec<RegionRuleSetCard>,
    /// Evaluation-order sample: `rule name -> target` (the appended segment
    /// after user rules -- user first then region; user's own rules are not
    /// included and their order is never rewritten)
    pub order_sample: Vec<String>,
    /// Fixed notes (direction hint / unknown-geo fallback / LAN
    /// independence / mode pause)
    pub notes: Vec<String>,
}

/// LAN bypass IP surface (RFC 1918 / RFC 4193 ULA / RFC 4291 loopback and
/// link-local) -- complete, stable, in-tree versioned; the bypass is
/// independent of the preset direction.
fn lan_cidrs() -> &'static [&'static str] {
    &[
        "127.0.0.0/8",    // IPv4 loopback
        "10.0.0.0/8",     // RFC 1918
        "172.16.0.0/12",  // RFC 1918
        "192.168.0.0/16", // RFC 1918
        "169.254.0.0/16", // IPv4 link-local
        "::1/128",        // IPv6 loopback
        "fe80::/10",      // IPv6 link-local
        "fc00::/7",       // IPv6 ULA
    ]
}

/// CN domain sample seeds (**non-exhaustive** -- documented examples; full
/// coverage uses the geo_site `cn` category, and when geosite_db is absent
/// the seed set still provides an inspectable fallback detection surface)
fn cn_domain_seeds() -> &'static [&'static str] {
    &[
        "baidu.com",
        "qq.com",
        "163.com",
        "126.com",
        "bilibili.com",
        "zhihu.com",
        "aliyun.com",
        "taobao.com",
        "jd.com",
        "weibo.com",
    ]
}

/// CN IP sample seeds (**non-exhaustive** -- documented examples; full
/// coverage uses the geoip database). Public infrastructure ranges (public
/// DNS, etc.) are used; see the card's `source` for provenance.
fn cn_ip_seeds() -> &'static [&'static str] {
    &[
        "223.5.5.0/24",     // AliDNS public DNS
        "119.29.29.0/24",   // DNSPod public DNS
        "114.114.114.0/24", // 114DNS public DNS
        "1.2.4.0/24",       // CNNIC (APNIC CN range sample)
    ]
}

/// Versioned rule-set source cards (declaration order: LAN -> CN domain
/// sample -> CN IP sample)
pub fn rule_set_cards() -> Vec<RegionRuleSetCard> {
    vec![
        RegionRuleSetCard {
            name: REGION_LAN_SET.to_string(),
            behavior: "ipcidr".to_string(),
            version: REGION_PRESET_VERSION,
            source: "in-tree: RFC 1918 / RFC 4193 ULA / RFC 4291 loopback+link-local (complete and stable)"
                .to_string(),
            entries: lan_cidrs().len(),
        },
        RegionRuleSetCard {
            name: REGION_CN_DOMAIN_SAMPLE_SET.to_string(),
            behavior: "domain".to_string(),
            version: REGION_PRESET_VERSION,
            source: "in-tree sample seeds (non-exhaustive; full coverage uses the geo_site `cn` category)".to_string(),
            entries: cn_domain_seeds().len(),
        },
        RegionRuleSetCard {
            name: REGION_CN_IP_SAMPLE_SET.to_string(),
            behavior: "ipcidr".to_string(),
            version: REGION_PRESET_VERSION,
            source: "in-tree sample seeds (non-exhaustive; full coverage uses the geoip database)".to_string(),
            entries: cn_ip_seeds().len(),
        },
    ]
}

/// Preset rule-set payload (the `config.rule_sets` injection surface):
/// name -> condition list. Rule-set entries join the OR semantics
/// independently (at the first-match layer each one hits on its own).
pub fn preset_rule_sets() -> Vec<(&'static str, Vec<MatchCondition>)> {
    vec![
        (
            REGION_LAN_SET,
            vec![MatchCondition::IpCidr {
                cidrs: lan_cidrs().iter().map(|s| (*s).to_string()).collect(),
            }],
        ),
        (
            REGION_CN_DOMAIN_SAMPLE_SET,
            vec![MatchCondition::DomainSuffix {
                values: cn_domain_seeds().iter().map(|s| (*s).to_string()).collect(),
            }],
        ),
        (
            REGION_CN_IP_SAMPLE_SET,
            vec![MatchCondition::IpCidr {
                cidrs: cn_ip_seeds().iter().map(|s| (*s).to_string()).collect(),
            }],
        ),
    ]
}

/// Preset expansion product rules (declaration order: LAN bypass -> CN
/// domain -> CN IP). `cn_target` follows [`RegionPresetKind`]: mainland
/// direct = `direct`, reverse = `proxy`; LAN is always `direct` (bypass is
/// independent of direction).
pub fn preset_rules(kind: RegionPresetKind, direct: &str, proxy: &str) -> Vec<RouteRule> {
    let cn_target = match kind {
        RegionPresetKind::MainlandDirect => direct,
        RegionPresetKind::MainlandProxy => proxy,
    };
    vec![
        // LAN bypass: independent of preset direction, always the direct
        // target (design §4 contract)
        RouteRule {
            name: REGION_LAN_RULE.to_string(),
            matches: vec![MatchCondition::RuleSetRef {
                name: REGION_LAN_SET.to_string(),
            }],
            target: direct.to_string(),
        },
        // CN domain face: geo_site database category + versioned sample
        // seeds (any match wins)
        RouteRule {
            name: REGION_CN_DOMAIN_RULE.to_string(),
            matches: vec![MatchCondition::Any {
                conditions: vec![
                    MatchCondition::GeoSite {
                        category: "cn".to_string(),
                    },
                    MatchCondition::RuleSetRef {
                        name: REGION_CN_DOMAIN_SAMPLE_SET.to_string(),
                    },
                ],
            }],
            target: cn_target.to_string(),
        },
        // CN IP face: geoip database country + versioned sample seeds
        // (any match wins)
        RouteRule {
            name: REGION_CN_IP_RULE.to_string(),
            matches: vec![MatchCondition::Any {
                conditions: vec![
                    MatchCondition::Geoip {
                        country: "CN".to_string(),
                    },
                    MatchCondition::RuleSetRef {
                        name: REGION_CN_IP_SAMPLE_SET.to_string(),
                    },
                ],
            }],
            target: cn_target.to_string(),
        },
    ]
}

impl RoutingConfig {
    /// Region preset expansion (RIL-141): the block takes effect when
    /// present -- rule-set payload is injected by name (same-named user
    /// declarations win and the template steps back), and preset rules are
    /// **appended after user rules** (user first then region -- user
    /// priority is never rewritten; design §4 ordering contract). A
    /// same-named rule already in place is skipped (idempotent; neither an
    /// explicit user declaration nor a previous expansion is appended
    /// again). On refresh/re-parse the block is expanded again from the
    /// parsed surface (present-block-means-effective semantics), and user
    /// rules keep their original order.
    pub fn apply_region_preset(&mut self) {
        let Some(block) = self.region_preset.clone() else {
            return;
        };
        // Rule-set payload injection: do not overwrite a same name already
        // present (explicit user declarations win)
        for (name, conditions) in preset_rule_sets() {
            if self.rule_sets.get(name).is_none() {
                self.rule_sets.insert(name, conditions);
            }
        }
        // Rule appending: skip when a same name is present (idempotent +
        // user declarations win)
        for rule in preset_rules(block.kind, &block.direct, &block.proxy) {
            if self.rules.iter().any(|r| r.name == rule.name) {
                continue;
            }
            self.rules.push(rule);
        }
    }
}

/// Sample preview (RIL-141): None when no block is present; with a block it
/// gives an evaluation-order sample, source cards and fixed notes (the
/// direction hint names the current `default_node`, plus unknown-geo
/// fallback, LAN independence, and global/direct mode pausing these preset
/// rules).
pub fn region_preset_preview(routing: &RoutingConfig) -> Option<RegionPresetPreview> {
    let block = routing.region_preset.as_ref()?;
    let order_sample = preset_rules(block.kind, &block.direct, &block.proxy)
        .into_iter()
        .map(|r| format!("{} → {}", r.name, r.target))
        .collect();
    let direction = match block.kind {
        RegionPresetKind::MainlandDirect => {
            "other traffic uses routing.default_node (expected to point at a proxy group/proxy node)"
        }
        RegionPresetKind::MainlandProxy => "other traffic uses routing.default_node (expected to point at a direct egress)",
    };
    let notes = vec![
        format!("Direction hint: the CN face (domains/IPs) follows the preset direction, {direction}; current default_node: `{}`.", routing.default_node),
        "Unknown-geo fallback: when geoip/geosite databases are absent or evidence is missing, the corresponding condition never matches and traffic lands on routing.default_node (no ownership guessing)."
            .to_string(),
        "LAN bypass is independent of the preset direction: region-lan always goes to the direct-side target (node/guidance bypass surfaces are unaffected)".to_string(),
        "Global/direct routing mode pauses these preset rules (visible in the mode_override_preview pause list); preset rules are ordinary rules, not a hard security boundary."
            .to_string(),
        format!("Preset version {REGION_PRESET_VERSION}: rule-set payload is in-tree versioned; see rule_sets for source cards."),
    ];
    Some(RegionPresetPreview {
        version: REGION_PRESET_VERSION,
        kind: block.kind,
        direct: block.direct.clone(),
        proxy: block.proxy.clone(),
        rule_sets: rule_set_cards(),
        order_sample,
        notes,
    })
}

/// Mode-integration convenience surface: preset rule names (the pause list
/// under global/direct mode should include these names -- RIL-141 acceptance
/// "global/direct shows pause").
pub fn preset_rule_names() -> Vec<&'static str> {
    vec![REGION_LAN_RULE, REGION_CN_DOMAIN_RULE, REGION_CN_IP_RULE]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::mode_override_preview;
    use crate::SelectionMode;

    #[test]
    fn lan_cidrs_cover_private_and_local_ranges() {
        let cidrs = lan_cidrs();
        for expect in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fe80::/10",
            "fc00::/7",
        ] {
            assert!(cidrs.contains(&expect), "LAN surface must contain {expect}");
        }
    }

    #[test]
    fn preset_rules_direction_by_kind() {
        let md = preset_rules(
            RegionPresetKind::MainlandDirect,
            "direct-main",
            "proxy-group",
        );
        assert_eq!(md.len(), 3);
        assert_eq!(md[0].target, "direct-main", "LAN is always direct");
        assert_eq!(
            md[1].target, "direct-main",
            "mainland-direct CN face maps to direct"
        );
        assert_eq!(md[2].target, "direct-main");

        let mp = preset_rules(
            RegionPresetKind::MainlandProxy,
            "direct-main",
            "proxy-group",
        );
        assert_eq!(
            mp[0].target, "direct-main",
            "LAN bypass is independent of direction"
        );
        assert_eq!(
            mp[1].target, "proxy-group",
            "reverse preset CN face maps to proxy"
        );
        assert_eq!(mp[2].target, "proxy-group");
    }

    #[test]
    fn cards_carry_version_and_source() {
        let cards = rule_set_cards();
        assert_eq!(cards.len(), 3);
        for c in cards {
            assert_eq!(c.version, REGION_PRESET_VERSION);
            assert!(!c.source.is_empty());
            assert!(c.entries > 0);
        }
    }

    #[test]
    fn preview_reports_direction_and_fallback() {
        let routing = RoutingConfig {
            region_preset: Some(RegionPresetBlock {
                kind: RegionPresetKind::MainlandDirect,
                direct: "direct-main".to_string(),
                proxy: "proxy-group".to_string(),
            }),
            default_node: "proxy-group".to_string(),
            ..RoutingConfig::default()
        };
        let p = region_preset_preview(&routing).expect("a block must produce a preview");
        assert_eq!(p.version, REGION_PRESET_VERSION);
        assert_eq!(p.order_sample.len(), 3);
        assert_eq!(
            p.order_sample[0],
            format!("{REGION_LAN_RULE} → direct-main")
        );
        let joined = p.notes.join("\n");
        assert!(
            joined.contains("proxy-group"),
            "direction hint names the current default_node"
        );
        assert!(joined.contains("fallback"));
        assert!(joined.contains("LAN"));
        assert!(joined.contains("pauses"));
        // No block -> None
        let bare = RoutingConfig::default();
        assert!(region_preset_preview(&bare).is_none());
    }

    #[test]
    fn paused_names_match_mode_preview_for_preset_rules() {
        // Integration surface: with the block expanded under global mode, the
        // pause list should contain the preset rule names
        let mut routing = RoutingConfig {
            region_preset: Some(RegionPresetBlock {
                kind: RegionPresetKind::MainlandDirect,
                direct: "direct-main".to_string(),
                proxy: "proxy-group".to_string(),
            }),
            default_node: "proxy-group".to_string(),
            ..RoutingConfig::default()
        };
        routing.apply_region_preset();
        let preview = mode_override_preview(&routing, SelectionMode::Global);
        for name in preset_rule_names() {
            assert!(
                preview.paused_rules.iter().any(|r| r == name),
                "global-mode pause list must contain preset rule {name}: {:?}",
                preview.paused_rules
            );
        }
    }
}
