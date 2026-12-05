//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;
/// Clash rule
#[derive(Debug, Clone, Serialize)]
pub enum ClashRule {
    /// Domain suffix
    DomainSuffix {
        #[serde(rename = "domain-suffix")]
        domains: Vec<String>,
        target: String,
    },
    /// Domain keyword
    DomainKeyword {
        #[serde(rename = "domain-keyword")]
        keywords: Vec<String>,
        target: String,
    },
    /// Exact domain match
    Domain {
        domains: Vec<String>,
        target: String,
    },
    /// Domain regex match
    DomainRegex {
        #[serde(rename = "domain-regex")]
        patterns: Vec<String>,
        target: String,
    },
    /// IP CIDR
    IpCidr {
        #[serde(rename = "ip-cidr")]
        cidrs: Vec<String>,
        target: String,
    },
    /// GeoIP
    Geoip {
        country_code: String,
        target: String,
    },
    /// GeoSite
    Geosite {
        country_code: String,
        target: String,
    },
    /// Port range
    SrcPort {
        #[serde(rename = "src-port")]
        ports: Vec<u16>,
        target: String,
    },
    /// Destination port
    DstPort {
        #[serde(rename = "dst-port")]
        ports: Vec<u16>,
        target: String,
    },
    /// Process name
    ProcessName {
        #[serde(rename = "process-name")]
        processes: Vec<String>,
        target: String,
    },
    /// Process executable path (RIL-015): semantically independent from
    /// process name (full-string exact comparison, no comm truncation)
    ProcessPath {
        #[serde(rename = "process-path")]
        paths: Vec<String>,
        target: String,
    },
    /// Rule set
    RuleSet {
        #[serde(rename = "rule-set")]
        rulesets: Vec<String>,
        target: String,
    },
    /// Logical AND (RIL-014): hit when all sub-conditions hit. Flattened at
    /// the top level into a `matches` list (AND semantics inside a list); AND
    /// inside OR/NOT nesting must be expressed as a single condition, and the
    /// import chain rejects it explicitly (it cannot be disguised as other
    /// semantics)
    LogicAnd {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Logical OR (RIL-014): hit when any sub-condition hits →
    /// `MatchCondition::Any`
    LogicOr {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Logical NOT (RIL-014): hit when the single sub-condition does not
    /// hit → `MatchCondition::Not`
    LogicNot {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Transport protocol sub-condition (RIL-014): `NETWORK,<proto>` only
    /// appears inside logical rule sub-conditions → `MatchCondition::Proto`
    Network {
        protocols: Vec<String>,
        target: String,
    },
    /// Unknown rule type (RIL-014): never blows up the whole config at parse
    /// time (loose-import loss-list semantics) — keeps the raw text and is
    /// explicitly put in the loss list at conversion time (tolerated on the
    /// way through / strictly rejected as a whole); unknown key conditions
    /// are neither skipped nor disguised
    Unknown { raw: String },
    /// MATCH (default rule)
    Match { target: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum ClashRuleTagged {
    DomainSuffix {
        #[serde(rename = "domain-suffix")]
        domains: Vec<String>,
        target: String,
    },
    DomainKeyword {
        #[serde(rename = "domain-keyword")]
        keywords: Vec<String>,
        target: String,
    },
    Domain {
        domains: Vec<String>,
        target: String,
    },
    DomainRegex {
        #[serde(rename = "domain-regex")]
        patterns: Vec<String>,
        target: String,
    },
    IpCidr {
        #[serde(rename = "ip-cidr")]
        cidrs: Vec<String>,
        target: String,
    },
    Geoip {
        country_code: String,
        target: String,
    },
    Geosite {
        country_code: String,
        target: String,
    },
    SrcPort {
        #[serde(rename = "src-port")]
        ports: Vec<u16>,
        target: String,
    },
    DstPort {
        #[serde(rename = "dst-port")]
        ports: Vec<u16>,
        target: String,
    },
    ProcessName {
        #[serde(rename = "process-name")]
        processes: Vec<String>,
        target: String,
    },
    ProcessPath {
        #[serde(rename = "process-path")]
        paths: Vec<String>,
        target: String,
    },
    RuleSet {
        #[serde(rename = "rule-set")]
        rulesets: Vec<String>,
        target: String,
    },
    Match {
        target: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ClashRuleRepr {
    String(String),
    Tagged(ClashRuleTagged),
}

impl From<ClashRuleTagged> for ClashRule {
    fn from(v: ClashRuleTagged) -> Self {
        match v {
            ClashRuleTagged::DomainSuffix { domains, target } => {
                ClashRule::DomainSuffix { domains, target }
            }
            ClashRuleTagged::DomainKeyword { keywords, target } => {
                ClashRule::DomainKeyword { keywords, target }
            }
            ClashRuleTagged::Domain { domains, target } => ClashRule::Domain { domains, target },
            ClashRuleTagged::DomainRegex { patterns, target } => {
                ClashRule::DomainRegex { patterns, target }
            }
            ClashRuleTagged::IpCidr { cidrs, target } => ClashRule::IpCidr { cidrs, target },
            ClashRuleTagged::Geoip {
                country_code,
                target,
            } => ClashRule::Geoip {
                country_code,
                target,
            },
            ClashRuleTagged::Geosite {
                country_code,
                target,
            } => ClashRule::Geosite {
                country_code,
                target,
            },
            ClashRuleTagged::SrcPort { ports, target } => ClashRule::SrcPort { ports, target },
            ClashRuleTagged::DstPort { ports, target } => ClashRule::DstPort { ports, target },
            ClashRuleTagged::ProcessName { processes, target } => {
                ClashRule::ProcessName { processes, target }
            }
            ClashRuleTagged::ProcessPath { paths, target } => {
                ClashRule::ProcessPath { paths, target }
            }
            ClashRuleTagged::RuleSet { rulesets, target } => {
                ClashRule::RuleSet { rulesets, target }
            }
            ClashRuleTagged::Match { target } => ClashRule::Match { target },
        }
    }
}

impl ClashRule {
    pub(crate) fn parse_rule_string(s: &str) -> Result<Self, String> {
        let raw = s.trim();
        if raw.is_empty() {
            return Err("empty rule".into());
        }
        // Logical rules (RIL-014): AND/OR/NOT payloads contain nested commas,
        // so a naive split won't do — route early by the kind before the first
        // comma to a parenthesis-aware parser. An unknown key sub-condition
        // errors inside the sub-parse and the whole rule is explicitly
        // rejected (never partially skipped)
        let head = raw
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if matches!(head.as_str(), "AND" | "OR" | "NOT") {
            return Self::parse_logic_rule(&head, raw);
        }
        let parts: Vec<&str> = raw
            .split(',')
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.is_empty() {
            return Err("empty rule".into());
        }

        let kind = parts[0].to_ascii_uppercase();
        let get = |idx: usize| {
            parts
                .get(idx)
                .copied()
                .ok_or_else(|| format!("invalid rule: {raw}"))
        };

        match kind.as_str() {
            "DOMAIN-SUFFIX" => Ok(ClashRule::DomainSuffix {
                domains: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN-KEYWORD" => Ok(ClashRule::DomainKeyword {
                keywords: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN" => Ok(ClashRule::Domain {
                domains: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN-REGEX" => Ok(ClashRule::DomainRegex {
                patterns: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "IP-CIDR" | "IP-CIDR6" => Ok(ClashRule::IpCidr {
                cidrs: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "GEOIP" => Ok(ClashRule::Geoip {
                country_code: get(1)?.to_string(),
                target: get(2)?.to_string(),
            }),
            "GEOSITE" => Ok(ClashRule::Geosite {
                country_code: get(1)?.to_string(),
                target: get(2)?.to_string(),
            }),
            "SRC-PORT" => Ok(ClashRule::SrcPort {
                ports: parse_ports(get(1)?)?,
                target: get(2)?.to_string(),
            }),
            "DST-PORT" => Ok(ClashRule::DstPort {
                ports: parse_ports(get(1)?)?,
                target: get(2)?.to_string(),
            }),
            "PROCESS-NAME" => Ok(ClashRule::ProcessName {
                processes: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            // RIL-015: process path — semantically independent from process
            // name
            "PROCESS-PATH" => Ok(ClashRule::ProcessPath {
                paths: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "RULE-SET" => Ok(ClashRule::RuleSet {
                rulesets: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            // RIL-014: transport protocol — only legal inside logical rule
            // sub-conditions
            "NETWORK" => Ok(ClashRule::Network {
                protocols: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "MATCH" => Ok(ClashRule::Match {
                target: get(1)?.to_string(),
            }),
            _ => {
                // RIL-014: unknown rule types keep their raw text into
                // Unknown (never blow up the whole config at parse time);
                // at conversion time they are explicitly put in the loss
                // list, unknown key conditions are not skipped
                Ok(ClashRule::Unknown {
                    raw: raw.to_string(),
                })
            }
        }
    }

    /// Logical rule parsing (RIL-014): `AND,((SUB1),(SUB2)),TARGET` /
    /// `OR,((SUB1),(SUB2)),TARGET` / `NOT,((SUB)),TARGET`. Sub-conditions
    /// recurse through [`ClashRule::parse_rule_string`] (the placeholder
    /// target stays on the sub-rule and is ignored at conversion time);
    /// unknown/unsupported sub-conditions fail the whole rule, no partial
    /// absorption.
    fn parse_logic_rule(kind: &str, raw: &str) -> Result<Self, String> {
        // Payload = everything after the first comma
        let payload = raw
            .split_once(',')
            .map(|(_, rest)| rest.trim())
            .ok_or_else(|| format!("invalid logic rule: {raw}"))?;
        let (subs, target) = split_logic_payload(payload)?;
        let rules = subs
            .iter()
            .map(|sub| {
                // Logical sub-conditions carry no target (the exit comes from
                // the outer logical rule) — nested logical rules and
                // two-segment plain sub-conditions both lack the trailing
                // segment, so on parse failure retry with a placeholder
                // target matching the shape; the placeholder value is ignored
                // at conversion time
                ClashRule::parse_rule_string(sub).or_else(|err| {
                    let head = sub
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_uppercase();
                    let double_segment =
                        sub.split(',').filter(|p| !p.trim().is_empty()).count() == 2;
                    if matches!(head.as_str(), "AND" | "OR" | "NOT") || double_segment {
                        ClashRule::parse_rule_string(&format!("{sub},__LOGIC_SUB_TARGET__"))
                    } else {
                        Err(err)
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        match kind {
            "AND" => Ok(ClashRule::LogicAnd { rules, target }),
            "OR" => Ok(ClashRule::LogicOr { rules, target }),
            _ => Ok(ClashRule::LogicNot { rules, target }),
        }
    }
}

/// Port/port-range parsing (shared with RIL-014 rule parsing): `80` single
/// port / `1000-2000` range (cap 4096 to prevent expansion). Shared by rule
/// lines and rule-set payload lines.
fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty port".into());
    }
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range: {s}"))?;
        let end: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range: {s}"))?;
        if start > end {
            return Err(format!("invalid port range: {s}"));
        }
        let span = (end - start) as usize;
        if span > 4096 {
            return Err(format!("port range too large: {s}"));
        }
        return Ok((start..=end).collect());
    }
    let p: u16 = s.parse().map_err(|_| format!("invalid port: {s}"))?;
    Ok(vec![p])
}

/// Splitting a logical rule payload (RIL-014): `((SUB1),(SUB2)),TARGET` →
/// (list of sub-condition strings, target). Parenthesis-aware scan — commas
/// inside a sub-condition belong to that sub-condition, only top-level commas
/// are separators; each sub-condition must be wrapped in `( ... )`
/// individually (Clash logical rule syntax).
fn split_logic_payload(payload: &str) -> Result<(Vec<String>, String), String> {
    let rest = payload.trim();
    let Some(inner) = rest.strip_prefix('(') else {
        return Err(format!(
            "logic rule conditions must be wrapped in ( ): {payload}"
        ));
    };

    // Find the ) matching the first ( — the overall boundary of the
    // sub-condition block
    let mut depth = 1usize;
    let mut block_end = None;
    for (i, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    block_end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = block_end else {
        return Err("logic rule parentheses unbalanced".to_string());
    };
    let block = &inner[..end];
    let after = inner[end + 1..].trim_start();
    let Some(target) = after.strip_prefix(',') else {
        return Err("logic rule missing target".to_string());
    };

    // Split sub-conditions on top-level commas inside the block: a `,` at
    // depth 0 is a separator, other commas belong to the sub-condition
    // itself (e.g. DOMAIN,a.com)
    let mut subs = Vec::new();
    let mut cur = String::new();
    let mut inner_depth = 0usize;
    for c in block.chars() {
        match c {
            '(' => {
                inner_depth += 1;
                if inner_depth > 1 {
                    cur.push(c);
                }
            }
            ')' => {
                inner_depth -= 1;
                if inner_depth > 0 {
                    cur.push(c);
                } else {
                    subs.push(cur.trim().to_string());
                    cur.clear();
                }
            }
            ',' if inner_depth == 0 => {} // separator comma between sub-conditions
            _ => cur.push(c),
        }
    }
    if inner_depth != 0 || !cur.trim().is_empty() {
        return Err("logic rule parentheses unbalanced".to_string());
    }
    if subs.is_empty() {
        return Err("logic rule has no conditions".to_string());
    }
    Ok((subs, target.trim().to_string()))
}

/// Parsing a rule-provider payload into a condition list (payload side of the
/// RIL-014 expansion strategy): the declared `format` decides the text shape —
/// `yaml` (`payload:` string list) / `text` (one rule per line, `#` comments
/// and blank lines skipped). Payload lines carry no target (the RULE-SET exit
/// comes from the referencing line); extra inline parameters (like
/// `no-resolve` flags or an inline target) are ignored. `behavior` bounds the
/// condition type domain (domain/ipcidr/classical); out-of-domain conditions
/// error explicitly — a payload that does not match its declaration must never
/// be silently mixed. Any line failing to parse fails the whole call with Err
/// naming that line (unknown key conditions are not skipped).
pub fn parse_rule_provider_payload(
    behavior: &str,
    format: &str,
    text: &str,
) -> Result<Vec<MatchCondition>> {
    let entries: Vec<String> = match format.to_ascii_lowercase().as_str() {
        "yaml" | "" => {
            let value: serde_yaml::Value = serde_yaml::from_str(text)
                .map_err(|e| anyhow!("failed to parse payload yaml: {e}"))?;
            let payload = value
                .get("payload")
                .ok_or_else(|| anyhow!("payload missing payload key (yaml format)"))?;
            let seq = payload
                .as_sequence()
                .ok_or_else(|| anyhow!("payload payload must be a list"))?;
            seq.iter()
                .map(|item| {
                    item.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| anyhow!("payload payload items must be strings: {item:?}"))
                })
                .collect::<Result<Vec<_>>>()?
        }
        "text" => text
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.to_string())
            .collect(),
        other => {
            return Err(anyhow!(
                "unknown payload format: {other} (supported: yaml/text)"
            ))
        }
    };

    let mut conditions = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let condition = parse_payload_rule(entry).map_err(|e| {
            anyhow!(
                "payload line {} failed to parse ({}): {e}",
                index + 1,
                entry
            )
        })?;
        if !behavior_allows(behavior, &condition) {
            return Err(anyhow!(
                "payload line {} ({}) does not match declared behavior `{}`",
                index + 1,
                entry,
                behavior
            ));
        }
        conditions.push(condition);
    }
    Ok(conditions)
}

/// Single payload rule → condition (RIL-014): kind + value; target/flag
/// parameters on payload lines are ignored (the exit comes from the RULE-SET
/// referencing line). Logic rules and MATCH are meaningless/not yet supported
/// in the payload domain — they error explicitly instead of being silently
/// skipped.
fn parse_payload_rule(entry: &str) -> Result<MatchCondition> {
    let raw = entry.trim();
    let parts: Vec<&str> = raw.split(',').map(|p| p.trim()).collect();
    let Some(kind_raw) = parts.first() else {
        return Err(anyhow!("empty payload line"));
    };
    let kind = kind_raw.to_ascii_uppercase();
    // Condition value: first argument after the kind; flag parameters like
    // `no-resolve` come after the value
    let value = parts
        .get(1)
        .copied()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("payload line is missing a value: {raw}"))?;

    let condition = match kind.as_str() {
        "DOMAIN" => MatchCondition::DomainFull {
            values: vec![value.to_string()],
        },
        "DOMAIN-SUFFIX" => MatchCondition::DomainSuffix {
            values: vec![value.to_string()],
        },
        "DOMAIN-KEYWORD" => MatchCondition::DomainKeyword {
            values: vec![value.to_string()],
        },
        "DOMAIN-REGEX" => MatchCondition::DomainRegex {
            patterns: vec![value.to_string()],
        },
        "GEOSITE" => MatchCondition::GeoSite {
            category: value.to_string(),
        },
        "GEOIP" => MatchCondition::Geoip {
            country: value.to_string(),
        },
        "IP-CIDR" | "IP-CIDR6" => MatchCondition::IpCidr {
            cidrs: vec![value.to_string()],
        },
        "SRC-PORT" => MatchCondition::SrcPort {
            values: parse_ports(value).map_err(|e| anyhow!("{e}"))?,
        },
        "DST-PORT" => MatchCondition::Port {
            values: parse_ports(value).map_err(|e| anyhow!("{e}"))?,
        },
        "PROCESS-NAME" => MatchCondition::Process {
            values: vec![value.to_string()],
        },
        "PROCESS-PATH" => MatchCondition::ProcessPath {
            values: vec![value.to_string()],
        },
        "AND" | "OR" | "NOT" => {
            return Err(anyhow!(
                "nested logic rules not yet supported in payloads: {kind}"
            ));
        }
        "MATCH" => return Err(anyhow!("MATCH is meaningless in the payload domain")),
        other => return Err(anyhow!("unknown payload rule type: {other}")),
    };
    Ok(condition)
}

/// behavior domain validation (RIL-014): domain accepts only the domain
/// family, ipcidr only IP ranges, classical everything. An unknown behavior is
/// always refused (a misspelled declaration must never be silently treated as
/// classical).
fn behavior_allows(behavior: &str, condition: &MatchCondition) -> bool {
    match behavior {
        "domain" => matches!(
            condition,
            MatchCondition::DomainFull { .. }
                | MatchCondition::DomainSuffix { .. }
                | MatchCondition::DomainKeyword { .. }
                | MatchCondition::DomainRegex { .. }
                | MatchCondition::GeoSite { .. }
        ),
        "ipcidr" => matches!(condition, MatchCondition::IpCidr { .. }),
        "classical" => true,
        _ => false,
    }
}

impl<'de> Deserialize<'de> for ClashRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let repr = ClashRuleRepr::deserialize(deserializer)?;
        match repr {
            ClashRuleRepr::Tagged(v) => Ok(v.into()),
            ClashRuleRepr::String(s) => ClashRule::parse_rule_string(&s).map_err(de::Error::custom),
        }
    }
}
