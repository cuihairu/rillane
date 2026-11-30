//! RIL-146 Git/SSH/GitHub routing preset (pure surface).
//!
//! Stance: in-tree versioned preset — domain/port rule templates for Git
//! HTTPS/API, release/LFS/downloads (redirect CDN surface), and Git over
//! SSH; expansion appends after user rules and before generic region rules
//! (user first -> preset -> region). For same-named rules/rule sets, an
//! explicit user declaration wins and the template yields; repeated
//! expansion is idempotent.
//!
//! Boundaries (acceptance text):
//! - **Connectivity is not acceleration**: the preset only rewrites routing
//!   direction by domain/port; it promises no faster Git transfer — speed
//!   depends on the actual link quality of the chosen egress;
//! - **SSH host keys and authentication preserved**: the preset only does
//!   domain-capability routing of "which domains/ports to move"; SSH
//!   known_hosts/host-key verification and end-to-end authentication are
//!   unaffected, and the SSH surface is not conflated with an HTTPS egress
//!   protocol (the carrier protocol is decided by the egress itself);
//! - **Sample seeds are not exhaustive**: redirect/download CDN domains
//!   follow each hoster's official docs, and user rules may extend freely;
//!   rule-source cards ship with the preview for inspection.

use serde::{Deserialize, Serialize};

use crate::MatchCondition;
use crate::RouteRule;
use crate::RoutingConfig;

/// Preset version (incremented when the in-tree payload changes; source
/// cards ship with the preview for inspection)
pub const GIT_PRESET_VERSION: u32 = 1;

/// Preset rule-name prefix (template namespace — a same-named user
/// declaration counts as an explicit override and the template yields)
pub const GIT_RULE_PREFIX: &str = "git-";

/// Git over SSH host domain set (SSH surface + port 22)
pub const GIT_SSH_HOSTS_SET: &str = "git-ssh-hosts";
/// SSH-over-443 alternate entry domain set (ssh.github.com etc. + port 443)
pub const GIT_SSH_ALT_HOSTS_SET: &str = "git-ssh-alt-hosts";
/// Git HTTPS/API main-domain set (APIs are all subdomains of main domains,
/// covered by suffix semantics)
pub const GIT_HTTPS_HOSTS_SET: &str = "git-https-hosts";
/// release/LFS/download CDN surface (redirect domain) set
pub const GIT_ASSETS_HOSTS_SET: &str = "git-assets-hosts";

/// Preset rule names (expansion products; a same-named rule present counts
/// as already expanded / user-declared)
pub const GIT_SSH_RULE: &str = "git-ssh";
pub const GIT_SSH_ALT_RULE: &str = "git-ssh-alt";
pub const GIT_HTTPS_RULE: &str = "git-https";
pub const GIT_ASSETS_RULE: &str = "git-assets";

/// Git routing preset block (RIL-146): the `routing.git_preset` declaration
/// surface. A present block takes effect on expansion; `target` is a group
/// name or egress node name (same convention as rule targets).
/// deny_unknown_fields makes misspelled subfields fail immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPresetBlock {
    /// Routing target for the Git HTTPS/API/release/LFS/download surface
    /// (group or egress name)
    pub target: String,
    /// Routing target for the Git over SSH surface; absent = same as
    /// `target`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<String>,
}

impl GitPresetBlock {
    /// SSH surface target (falls back to `target` when absent)
    pub fn ssh_target(&self) -> &str {
        self.ssh.as_deref().unwrap_or(&self.target)
    }
}

/// Versioned rule-set source card (the "rule sources inspectable" acceptance
/// surface): name/behavior domain/version/source/entry count ship with the
/// preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitRuleSetCard {
    /// Rule-set name (`config.rule_sets` key)
    pub name: String,
    /// Behavior domain: `domain`
    pub behavior: String,
    /// Payload version (`GIT_PRESET_VERSION`)
    pub version: u32,
    /// Source description (provenance of the in-tree constant)
    pub source: String,
    /// Number of payload condition entries
    pub entries: usize,
}

/// Git routing preset sample preview (RIL-146): readable evaluation order,
/// source cards, and fixed notes before import/switch. All serializable,
/// no sensitive values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitPresetPreview {
    /// Preset version
    pub version: u32,
    /// Target for the Git HTTPS/API/release/LFS/download surface
    pub target: String,
    /// Target for the Git over SSH surface (actual value after expansion,
    /// including fallback)
    pub ssh: String,
    /// Versioned rule-set source cards (declaration order)
    pub rule_sets: Vec<GitRuleSetCard>,
    /// Evaluation-order sample: `rule name -> target` (the appended segment
    /// after user rules — user first -> preset -> region; excludes the
    /// user's own rules, whose order is never rewritten)
    pub order_sample: Vec<String>,
    /// Fixed notes (connectivity is not acceleration / SSH key auth
    /// preserved / samples not exhaustive / mode pausing)
    pub notes: Vec<String>,
}

/// Git over SSH host seeds (**not exhaustive** — documented samples; SSH
/// surface by domain + port 22)
fn git_ssh_host_seeds() -> &'static [&'static str] {
    &[
        "github.com",
        "gitlab.com",
        "gitee.com",
        "bitbucket.org",
        "codeberg.org",
        "git.sr.ht",
    ]
}

/// SSH-over-443 alternate entry seeds (GitHub/GitLab official 443 SSH
/// endpoint samples)
fn git_ssh_alt_host_seeds() -> &'static [&'static str] {
    &["ssh.github.com", "altssh.gitlab.com"]
}

/// Git HTTPS/API main-domain seeds (**not exhaustive** — APIs are all
/// subdomains of main domains, covered by suffix)
fn git_https_host_seeds() -> &'static [&'static str] {
    &[
        "github.com",
        "gitlab.com",
        "gitee.com",
        "bitbucket.org",
        "codeberg.org",
        "git.sr.ht",
    ]
}

/// release/LFS/download CDN surface seeds (**not exhaustive** — redirect/
/// download domains follow hosters' official docs; the
/// githubusercontent.com suffix covers raw/objects/releases and other
/// subdomains)
fn git_assets_host_seeds() -> &'static [&'static str] {
    &["githubusercontent.com", "github-cloud.s3.amazonaws.com"]
}

/// Versioned rule-set source cards (declaration order: SSH -> SSH-443 ->
/// HTTPS -> download surface)
pub fn git_rule_set_cards() -> Vec<GitRuleSetCard> {
    vec![
        GitRuleSetCard {
            name: GIT_SSH_HOSTS_SET.to_string(),
            behavior: "domain".to_string(),
            version: GIT_PRESET_VERSION,
            source: "in-tree sample seeds (not exhaustive): Git over SSH hosts, for use with port 22"
                .to_string(),
            entries: git_ssh_host_seeds().len(),
        },
        GitRuleSetCard {
            name: GIT_SSH_ALT_HOSTS_SET.to_string(),
            behavior: "domain".to_string(),
            version: GIT_PRESET_VERSION,
            source: "in-tree sample seeds: SSH-over-443 official alternate entries, for use with port 443"
                .to_string(),
            entries: git_ssh_alt_host_seeds().len(),
        },
        GitRuleSetCard {
            name: GIT_HTTPS_HOSTS_SET.to_string(),
            behavior: "domain".to_string(),
            version: GIT_PRESET_VERSION,
            source: "in-tree sample seeds (not exhaustive): Git HTTPS/API main domains — APIs are all subdomains of main domains (api.github.com etc.), covered by suffix semantics"
                .to_string(),
            entries: git_https_host_seeds().len(),
        },
        GitRuleSetCard {
            name: GIT_ASSETS_HOSTS_SET.to_string(),
            behavior: "domain".to_string(),
            version: GIT_PRESET_VERSION,
            source: "in-tree sample seeds (not exhaustive): release/LFS/download CDN surface (redirect domains follow hosters' official docs)"
                .to_string(),
            entries: git_assets_host_seeds().len(),
        },
    ]
}

/// Preset rule-set payload (`config.rule_sets` injection surface): name ->
/// condition list.
pub fn git_preset_rule_sets() -> Vec<(&'static str, Vec<MatchCondition>)> {
    vec![
        (
            GIT_SSH_HOSTS_SET,
            vec![MatchCondition::DomainSuffix {
                values: git_ssh_host_seeds()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }],
        ),
        (
            GIT_SSH_ALT_HOSTS_SET,
            vec![MatchCondition::DomainSuffix {
                values: git_ssh_alt_host_seeds()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }],
        ),
        (
            GIT_HTTPS_HOSTS_SET,
            vec![MatchCondition::DomainSuffix {
                values: git_https_host_seeds()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }],
        ),
        (
            GIT_ASSETS_HOSTS_SET,
            vec![MatchCondition::DomainSuffix {
                values: git_assets_host_seeds()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }],
        ),
    ]
}

/// Preset expansion product rules (declaration order: SSH:22 -> SSH:443
/// alternate -> HTTPS/API -> download surface). Multiple conditions within
/// one rule are AND (host surface and port surface must both match — the
/// port condition keeps the SSH surface from being broadly hijacked; the
/// HTTPS surface has no port condition, so it covers all ports).
pub fn git_preset_rules(target: &str, ssh_target: &str) -> Vec<RouteRule> {
    vec![
        // Git over SSH: SSH hosts + port 22 (AND restriction — does not
        // broadly hijack all port-22 traffic)
        RouteRule {
            name: GIT_SSH_RULE.to_string(),
            matches: vec![
                MatchCondition::RuleSetRef {
                    name: GIT_SSH_HOSTS_SET.to_string(),
                },
                MatchCondition::Port { values: vec![22] },
            ],
            target: ssh_target.to_string(),
        },
        // SSH-over-443 official alternate entries + port 443
        RouteRule {
            name: GIT_SSH_ALT_RULE.to_string(),
            matches: vec![
                MatchCondition::RuleSetRef {
                    name: GIT_SSH_ALT_HOSTS_SET.to_string(),
                },
                MatchCondition::Port { values: vec![443] },
            ],
            target: ssh_target.to_string(),
        },
        // Git HTTPS/API main domains (no port condition — covers 443 and
        // mirror ports alike)
        RouteRule {
            name: GIT_HTTPS_RULE.to_string(),
            matches: vec![MatchCondition::RuleSetRef {
                name: GIT_HTTPS_HOSTS_SET.to_string(),
            }],
            target: target.to_string(),
        },
        // release/LFS/download CDN surface (redirect domains)
        RouteRule {
            name: GIT_ASSETS_RULE.to_string(),
            matches: vec![MatchCondition::RuleSetRef {
                name: GIT_ASSETS_HOSTS_SET.to_string(),
            }],
            target: target.to_string(),
        },
    ]
}

impl RoutingConfig {
    /// Git routing preset expansion (RIL-146): a present block takes effect
    /// — rule-set payloads are injected by name (same-named user declarations
    /// win, the template yields), and preset rules are **appended after user
    /// rules** (user first -> preset -> region: the parse surface calls this
    /// expansion before `apply_region_preset`, so the preset precedes generic
    /// region rules). A same-named rule already present is skipped (idempotent
    /// — explicit user declarations and prior expansions are never appended
    /// again).
    pub fn apply_git_preset(&mut self) {
        let Some(block) = self.git_preset.clone() else {
            return;
        };
        // Rule-set payload injection: do not overwrite a same-named set
        // already present (explicit user declarations win)
        for (name, conditions) in git_preset_rule_sets() {
            if self.rule_sets.get(name).is_none() {
                self.rule_sets.insert(name, conditions);
            }
        }
        // Rule append: skip when a same-named rule is present (idempotent +
        // user declarations take precedence)
        let ssh_target = block.ssh_target().to_string();
        for rule in git_preset_rules(&block.target, &ssh_target) {
            if self.rules.iter().any(|r| r.name == rule.name) {
                continue;
            }
            self.rules.push(rule);
        }
    }
}

/// Git routing preset sample preview (RIL-146): None when no block is
/// present; when present, gives an evaluation-order sample, source cards,
/// and fixed notes (connectivity is not acceleration / SSH host keys and
/// authentication preserved / samples not exhaustive / global and direct
/// modes pause these preset rules).
pub fn git_preset_preview(routing: &RoutingConfig) -> Option<GitPresetPreview> {
    let block = routing.git_preset.as_ref()?;
    let ssh_target = block.ssh_target().to_string();
    let order_sample = git_preset_rules(&block.target, &ssh_target)
        .into_iter()
        .map(|r| format!("{} → {}", r.name, r.target))
        .collect();
    let notes = vec![
        "Connectivity is not acceleration: the preset only rewrites routing direction by domain/port and promises no faster Git transfer — speed depends on the actual link quality of the chosen egress.".to_string(),
        "SSH host keys and authentication preserved: the preset only does domain-capability routing of \"which domains/ports to move\"; known_hosts/host-key verification and end-to-end authentication are unaffected; the SSH surface is not conflated with an HTTPS egress protocol (the carrier protocol is decided by the egress itself).".to_string(),
        "Sample seeds are not exhaustive: redirect/download CDN domains follow each hoster's official docs, and user rules may extend freely; see rule_sets for source cards.".to_string(),
        "Global/direct selection modes pause these preset rules (visible in the mode_override_preview pause list); preset rules are ordinary rules, not a hard security boundary.".to_string(),
        format!("Preset version {GIT_PRESET_VERSION}: rule-set payloads versioned in-tree; the SSH surface follows `target` by default (this block's ssh target: `{ssh_target}`)."),
    ];
    Some(GitPresetPreview {
        version: GIT_PRESET_VERSION,
        target: block.target.clone(),
        ssh: ssh_target,
        rule_sets: git_rule_set_cards(),
        order_sample,
        notes,
    })
}

/// Mode-integration convenience surface: preset rule names (the pause list
/// under global/direct modes should contain these names — preset rules are
/// ordinary rules).
pub fn git_preset_rule_names() -> Vec<&'static str> {
    vec![
        GIT_SSH_RULE,
        GIT_SSH_ALT_RULE,
        GIT_HTTPS_RULE,
        GIT_ASSETS_RULE,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::mode_override_preview;
    use crate::SelectionMode;

    fn preset_block(target: &str, ssh: Option<&str>) -> GitPresetBlock {
        GitPresetBlock {
            target: target.to_string(),
            ssh: ssh.map(|s| s.to_string()),
        }
    }

    /// Expansion shape: 4 rules appended + 4 rule sets injected; SSH target
    /// fallback/explicit two states
    #[test]
    fn preset_rules_shape_and_ssh_fallback() {
        let same = git_preset_rules("proxy-group", "proxy-group");
        assert_eq!(same.len(), 4);
        assert_eq!(
            same[0].target, "proxy-group",
            "SSH falls back to target when absent"
        );
        assert_eq!(same[2].target, "proxy-group");

        let split = git_preset_rules("proxy-group", "direct-main");
        assert_eq!(
            split[0].target, "direct-main",
            "SSH:22 surface uses ssh target"
        );
        assert_eq!(
            split[1].target, "direct-main",
            "SSH:443 alternate uses ssh target"
        );
        assert_eq!(split[2].target, "proxy-group", "HTTPS surface uses target");
        assert_eq!(
            split[3].target, "proxy-group",
            "download surface uses target"
        );
        // AND semantics: SSH rules carry a port condition, HTTPS rules do not
        assert!(
            split[0]
                .matches
                .iter()
                .any(|m| matches!(m, MatchCondition::Port { values } if values == &[22][..])),
            "SSH rule must carry a port 22 condition"
        );
        assert!(
            split[2].matches.len() == 1,
            "HTTPS rule has only the host surface"
        );
    }

    /// Port-condition restriction: the preset produces no bare port rules
    /// without host qualification (no broad hijacking)
    #[test]
    fn ssh_rules_are_host_scoped() {
        for rule in git_preset_rules("t", "s") {
            let has_host = rule
                .matches
                .iter()
                .any(|m| matches!(m, MatchCondition::RuleSetRef { .. }));
            assert!(
                has_host,
                "rule {} must have a host-surface condition",
                rule.name
            );
        }
    }

    /// Cards: version/source/entry count
    #[test]
    fn cards_carry_version_and_source() {
        let cards = git_rule_set_cards();
        assert_eq!(cards.len(), 4);
        for c in cards {
            assert_eq!(c.version, GIT_PRESET_VERSION);
            assert!(!c.source.is_empty());
            assert!(c.entries > 0);
        }
    }

    /// Preview: evaluation order, cards, fixed notes (connectivity is not
    /// acceleration / SSH keys / pausing)
    #[test]
    fn preview_reports_order_cards_and_notes() {
        let mut routing = RoutingConfig {
            git_preset: Some(preset_block("proxy-group", Some("direct-main"))),
            default_node: "proxy-group".to_string(),
            ..RoutingConfig::default()
        };
        routing.apply_git_preset();
        let p = git_preset_preview(&routing).expect("block present must yield a preview");
        assert_eq!(p.version, GIT_PRESET_VERSION);
        assert_eq!(p.target, "proxy-group");
        assert_eq!(
            p.ssh, "direct-main",
            "preview names the expanded SSH target"
        );
        assert_eq!(p.order_sample.len(), 4);
        assert!(p.order_sample[0].starts_with(GIT_SSH_RULE));
        let joined = p.notes.join("\n");
        assert!(joined.contains("Connectivity is not acceleration"));
        assert!(joined.contains("host keys"));
        assert!(joined.contains("not exhaustive"));
        assert!(joined.contains("pause"));

        // No block -> None
        let bare = RoutingConfig::default();
        assert!(git_preset_preview(&bare).is_none());
    }

    /// Mode integration: with the block expanded, the pause list under global
    /// mode contains the preset rule names
    #[test]
    fn paused_names_match_mode_preview_for_preset_rules() {
        let mut routing = RoutingConfig {
            git_preset: Some(preset_block("proxy-group", None)),
            default_node: "proxy-group".to_string(),
            ..RoutingConfig::default()
        };
        routing.apply_git_preset();
        let preview = mode_override_preview(&routing, SelectionMode::Global);
        for name in git_preset_rule_names() {
            assert!(
                preview.paused_rules.iter().any(|r| r == name),
                "global-mode pause list must contain preset rule {name}: {:?}",
                preview.paused_rules
            );
        }
    }
}
