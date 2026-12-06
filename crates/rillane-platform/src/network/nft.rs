//! nftables rule planning surface (RIL-041 OpenWrt gateway): fw4/nftables
//! coexistence discipline - dedicated tables (inet `rillane` / ip `rillane` /
//! ip6 `rillane`; fw4 only manages its own inet fw4 table, no mutual flushes;
//! fw4 reload never touches foreign tables), OS-free pure argv construction,
//! execution belongs to the caller (transparent entry StepExecutor shell-out /
//! privileged machine-batch acceptance gate).
//!
//! Same shape as the RIL-139 iptables planning surface (transparent.rs)
//! ([`TransparentRule`] apply/undo argv + label idempotency keys), with the
//! mechanical differences named:
//! - Families: redirect uses one inet table covering IPv4+IPv6 (the iptables
//!   surface has no ip6tables step - the nft surface closes dual-stack
//!   naturally); tproxy splits into two identically named ip/ip6 tables
//!   (matching the empirically proven mihomo deployment shape - this surface
//!   does not bet on the kernel-version face of inet-family tproxy);
//! - Undo discipline: nft has no per-expression rule deletion (delete needs a
//!   handle), so dedicated tables make **a table-level delete the exact
//!   whole-surface undo** - every step's undo is always a table delete
//!   (in reverse execution the first delete cleans up; later steps hitting
//!   missing count as already undone, same semantics as the RIL-029
//!   is_missing); ip rule/route steps are undone one by one (isomorphic to
//!   the iptables surface; the policy rule carries a pinned priority —
//!   respawn after a hard kill re-adds the same rule and the kernel answers
//!   EEXIST instead of stacking an auto-priority duplicate);
//! - Re-entry idempotency: repeated `add table`/`add chain` **succeed
//!   silently** (nft `add` semantics are lenient - EEXIST "File exists" is
//!   the `create` criterion; verified on real hardware with nftables 1.1.6,
//!   repeated add raises no error, more lenient than the is_already_applied
//!   tolerance surface); repeated rules succeed silently in nft and **pile up
//!   duplicates** (real-machine evidence) - rule steps are preceded by
//!   `flush chain` to clear stale state, so re-apply does not stack copies.
//!
//! Semantics align item by item with the iptables surface: per-port rules are
//! tcp only (iptables `-p tcp`); all ports = no protocol filter; tproxy
//! `--on-ip` literal mirror (`tproxy ip to <listen_ip>:<port>` / `tproxy ip6
//! to [<listen_ip6>]:<port>`, where 0.0.0.0/:: = the kernel's "look up the
//! socket by original destination" special case). Boundaries: the UDP
//! application face is not delivered (same family as the RIL-139 catalog
//! criterion); rule application needs root/CAP_NET_ADMIN + the nft binary;
//! real-machine acceptance belongs to the OpenWrt machine batch (the local
//! privileged gate has already exercised apply/re-entry/undo on the real
//! kernel path). Syntax is arbitrated by nftables 1.1.6 `nft -c` parsing
//! (syntax errors / EPERM are distinguishable, zero parse errors across all
//! forms); missing-table error text = "No such file or directory" (contains
//! "No such", so is_missing matches - real-machine evidence).

use std::net::SocketAddr;

use super::transparent::{TransparentRule, TPROXY_MARK, TPROXY_RULE_PRIO};

/// Dedicated table name (same word across the inet/ip/ip6 families - family
/// namespaces are naturally separate tables; the fw4 table is named `fw4`,
/// never colliding)
pub const NFT_TABLE: &str = "rillane";

/// REDIRECT plan (single inet table, dual stack): create table -> two chains
/// (nat dstnat, policy accept - non-rillane traffic passes through, fw4
/// semantics unchanged) -> flush (clears stale state on re-entry) ->
/// per-port rules (PREROUTING = LAN inbound via the router; OUTPUT = locally
/// generated traffic, escape mark excluded - this process's outbound traffic
/// is not recaptured). Empty `ports` = one all-ports rule.
pub fn plan_nft_redirect_rules(
    listen: SocketAddr,
    ports: &[u16],
    escape_mark: u32,
) -> Vec<TransparentRule> {
    let mut rules = Vec::new();
    // Create table (undo = table delete - the whole-surface undo anchor)
    rules.push(TransparentRule {
        label: "nft:table".into(),
        apply: vec![
            "nft".into(),
            "add".into(),
            "table".into(),
            "inet".into(),
            NFT_TABLE.into(),
        ],
        undo: delete_table_argv("inet"),
    });
    for chain in ["prerouting", "output"] {
        // Create chain: nat dstnat priority + policy accept (non-rillane
        // traffic passes through)
        rules.push(TransparentRule {
            label: format!("nft:chain-{chain}"),
            apply: add_chain_argv("inet", chain, "nat", "dstnat"),
            undo: delete_table_argv("inet"),
        });
    }
    for chain in ["prerouting", "output"] {
        // flush: clear stale rules on re-entry (nft does not error on a
        // repeated add rule and stacks copies)
        rules.push(TransparentRule {
            label: format!("nft:flush-{chain}"),
            apply: vec![
                "nft".into(),
                "flush".into(),
                "chain".into(),
                "inet".into(),
                NFT_TABLE.into(),
                chain.into(),
            ],
            undo: delete_table_argv("inet"),
        });
    }
    let to_ports = format!(":{}", listen.port());
    for p in port_specs(ports) {
        // PREROUTING: inbound face for LAN clients via the router
        let mut prerouting = vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "inet".into(),
            NFT_TABLE.into(),
            "prerouting".into(),
        ];
        prerouting.extend(port_match(p, "tcp"));
        prerouting.extend(["redirect".into(), "to".into(), to_ports.clone()]);
        rules.push(TransparentRule {
            label: format!("nft:redirect-prerouting-{}", port_label(p)),
            apply: prerouting,
            undo: delete_table_argv("inet"),
        });
        // OUTPUT: locally generated traffic, escape mark excluded (anti-loop
        // face - same mark value as the RIL-029 escape table)
        let mut output = vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "inet".into(),
            NFT_TABLE.into(),
            "output".into(),
            "meta".into(),
            "mark".into(),
            "!=".into(),
            escape_mark.to_string(),
        ];
        output.extend(port_match(p, "tcp"));
        output.extend(["redirect".into(), "to".into(), to_ports.clone()]);
        rules.push(TransparentRule {
            label: format!("nft:redirect-output-{}", port_label(p)),
            apply: output,
            undo: delete_table_argv("inet"),
        });
    }
    rules
}

/// TPROXY plan (ip/ip6 dual tables + ip rule/route dual stack): mechanism
/// chain = filter mangle (`tproxy` target + `mark set` - marked traffic
/// returns to the local listener via ip rule fwmark). The v6 face is an
/// addition the iptables surface lacks (closing the ip6tables gap), gated
/// per protocol: `v6_tcp`/`v6_udp` say which families the daemon half can
/// actually serve — a rule face is never applied for a family with no
/// listener (2026-12-06 eleventh segment: ip6 rules were applied while both
/// takeover listeners refused v6, silently blackholing v6 traffic that
/// would otherwise have routed direct; un-applied = honest un-intercepted).
/// With neither v6 face served the whole ip6 half (table, chains, policy
/// rule, local route) stays off — the pre-nft-v6 shape.
/// `rule_table` semantics match the iptables surface (default 100, the
/// RIL-029 escape table number).
pub fn plan_nft_tproxy_rules(
    listen: SocketAddr,
    ports: &[u16],
    rule_table: u32,
    udp: bool,
    v6_tcp: bool,
    v6_udp: bool,
) -> Vec<TransparentRule> {
    let mut rules = Vec::new();
    // tproxy address form: --on-ip literal mirror (the iptables surface
    // passes listen.ip() verbatim); explicit ip/ip6 keywords
    // (arbitration-verified form - 0.0.0.0/:: = the kernel looks up the
    // socket by original destination special case, aligned with iptables
    // --on-ip 0.0.0.0 semantics).
    // v6 face with a v4 listen must use the bare [::] any-form: bracketing
    // the v4 literal ([0.0.0.0]) is a syntax error for nft (real-machine
    // evidence, iStoreOS 24.10 / nftables 1.1.6) and aborts the whole apply.
    let to_v4 = format!("{}:{}", listen.ip(), listen.port());
    let to_v6 = if listen.is_ipv4() {
        format!("[::]:{}", listen.port())
    } else {
        format!("[{}]:{}", listen.ip(), listen.port())
    };
    let v6_any = v6_tcp || v6_udp_served(ports, udp, v6_udp);
    for (family, tproxy_keyword, to_ports, tcp, udp_face) in [
        ("ip", "ip", to_v4.as_str(), true, udp),
        (
            "ip6",
            "ip6",
            to_v6.as_str(),
            v6_tcp,
            v6_udp_served(ports, udp, v6_udp),
        ),
    ] {
        if !tcp && !udp_face {
            continue;
        }
        rules.push(TransparentRule {
            label: format!("nft:table-{family}"),
            apply: vec![
                "nft".into(),
                "add".into(),
                "table".into(),
                family.into(),
                NFT_TABLE.into(),
            ],
            undo: delete_table_argv(family),
        });
        rules.push(TransparentRule {
            label: format!("nft:chain-{family}"),
            apply: add_chain_argv(family, "prerouting", "filter", "mangle"),
            undo: delete_table_argv(family),
        });
        rules.push(TransparentRule {
            label: format!("nft:flush-{family}"),
            apply: vec![
                "nft".into(),
                "flush".into(),
                "chain".into(),
                family.into(),
                NFT_TABLE.into(),
                "prerouting".into(),
            ],
            undo: delete_table_argv(family),
        });
        for (proto_tag, p) in proto_port_specs_gated(ports, tcp, udp_face) {
            let mut rule = vec![
                "nft".into(),
                "add".into(),
                "rule".into(),
                family.into(),
                NFT_TABLE.into(),
                "prerouting".into(),
            ];
            rule.extend(port_match(p, proto_tag));
            rule.extend([
                "meta".into(),
                "mark".into(),
                "set".into(),
                TPROXY_MARK.to_string(),
            ]);
            rule.extend([
                "tproxy".into(),
                tproxy_keyword.into(),
                "to".into(),
                to_ports.into(),
            ]);
            rules.push(TransparentRule {
                label: format!(
                    "nft:tproxy-{family}-{}{}",
                    port_label(p),
                    proto_suffix(proto_tag)
                ),
                apply: rule,
                undo: delete_table_argv(family),
            });
        }
    }
    // Marked traffic returns to the local listener: ip rule fwmark + local
    // route, v4/v6 dual stack (undo in reverse order: route before rule
    // del); v6 is an addition the iptables surface lacks. Pinned priority
    // (TPROXY_RULE_PRIO): a respawn after a hard kill re-adds with the same
    // priority, the kernel answers EEXIST for the identical rule (consumed as
    // already-applied) — no auto-priority duplicate stacking; the pinned del
    // also never removes another program's same-fwmark rule.
    // Steering entries for v6 only when a v6 rule face is served — inert
    // fwmark/local-route entries for an un-served family would just confuse
    // diagnostics (nothing ever sets the mark on v6 without nft rules).
    for v6 in [false, v6_any] {
        let prefix: &[&str] = if v6 { &["-6"] } else { &[] };
        let dest = if v6 { "::/0" } else { "0.0.0.0/0" };
        let mut add_rule = vec!["ip".to_string()];
        add_rule.extend(prefix.iter().map(|s| s.to_string()));
        add_rule.extend(["rule".into(), "add".into(), "fwmark".into()]);
        add_rule.push(TPROXY_MARK.to_string());
        add_rule.extend(["table".into(), rule_table.to_string()]);
        add_rule.extend(["prio".into(), TPROXY_RULE_PRIO.to_string()]);
        rules.push(TransparentRule {
            label: format!("tproxy:rule-{}", if v6 { "v6" } else { "v4" }),
            apply: add_rule,
            undo: {
                let mut del = vec!["ip".to_string()];
                del.extend(prefix.iter().map(|s| s.to_string()));
                del.extend(["rule".into(), "del".into(), "fwmark".into()]);
                del.push(TPROXY_MARK.to_string());
                del.extend(["table".into(), rule_table.to_string()]);
                del.extend(["prio".into(), TPROXY_RULE_PRIO.to_string()]);
                del
            },
        });
        let mut add_route = vec!["ip".to_string()];
        add_route.extend(prefix.iter().map(|s| s.to_string()));
        add_route.extend([
            "route".into(),
            "replace".into(),
            "local".into(),
            dest.into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
        ]);
        add_route.push(rule_table.to_string());
        rules.push(TransparentRule {
            label: format!("tproxy:route-{}", if v6 { "v6" } else { "v4" }),
            apply: add_route,
            undo: {
                let mut del = vec!["ip".to_string()];
                del.extend(prefix.iter().map(|s| s.to_string()));
                del.extend([
                    "route".into(),
                    "del".into(),
                    "local".into(),
                    dest.into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                ]);
                del.push(rule_table.to_string());
                del
            },
        });
    }
    rules
}

/// Port specs (empty = single all-ports None spec - same semantics as the
/// iptables surface)
fn port_specs(ports: &[u16]) -> Vec<Option<u16>> {
    if ports.is_empty() {
        vec![None]
    } else {
        ports.iter().map(|p| Some(*p)).collect()
    }
}

/// Whether a udp-only v6 face can actually be served. With an empty port
/// list the only expressible rule is unfiltered — it would intercept v6
/// tcp too, steering it at a port where no TCP listener exists (the
/// blackhole the gate exists to prevent), so an all-ports config leaves v6
/// un-intercepted (routes direct; named limitation until the v6 TCP
/// listener ships). Per-port configs express udp-only mirrors cleanly.
fn v6_udp_served(ports: &[u16], udp: bool, v6_udp: bool) -> bool {
    udp && v6_udp && !ports.is_empty()
}

/// Label suffix (None = "all")
fn port_label(port: Option<u16>) -> String {
    port.map_or("all".into(), |p| p.to_string())
}

/// RIL-041 UDP application face: `udp = true` mirrors every per-port rule
/// with the udp protocol match (tcp stays the default face). Empty port
/// lists need no mirror -- the unfiltered rule already covers both
/// protocols. Family-gated callers pass `tcp`/`udp` independently (the v6
/// face may serve udp while the tcp listener lags).
fn proto_port_specs_gated(ports: &[u16], tcp: bool, udp: bool) -> Vec<(&'static str, Option<u16>)> {
    let mut v: Vec<(&'static str, Option<u16>)> = Vec::new();
    if tcp {
        v.extend(port_specs(ports).into_iter().map(|p| ("tcp", p)));
    }
    if udp {
        for p in port_specs(ports) {
            if p.is_some() {
                v.push(("udp", p));
            }
        }
    }
    v
}

fn proto_suffix(proto_tag: &str) -> String {
    if proto_tag == "udp" {
        "-udp".into()
    } else {
        String::new()
    }
}

/// Per-port = protocol match (tcp default; udp on the RIL-041 UDP face);
/// all ports = no protocol filter (covers both protocols)
fn port_match(port: Option<u16>, proto_tag: &str) -> Vec<String> {
    match port {
        Some(p) => vec![proto_tag.into(), "dport".into(), p.to_string()],
        None => Vec::new(),
    }
}

/// Table-level delete (nft has no per-expression rule deletion - dedicated
/// tables make whole-surface undo exactly idempotent; missing table =
/// "No such table", same semantics as is_missing)
fn delete_table_argv(family: &str) -> Vec<String> {
    vec![
        "nft".into(),
        "delete".into(),
        "table".into(),
        family.into(),
        NFT_TABLE.into(),
    ]
}

/// Chain-creation argv: the mechanism chain spec is passed to nft as a
/// single element (after shell-out joins with spaces it is the `nft -f`
/// file form; `policy accept` = non-rillane traffic passes through). The
/// hook follows the chain name (prerouting/output each hook their own face -
/// hook and chain name are two different things; hook the wrong face and
/// traffic never traverses it).
fn add_chain_argv(family: &str, chain: &str, kind: &str, priority: &str) -> Vec<String> {
    vec![
        "nft".into(),
        "add".into(),
        "chain".into(),
        family.into(),
        NFT_TABLE.into(),
        chain.into(),
        format!("{{ type {kind} hook {chain} priority {priority} ; policy accept ; }}"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen() -> SocketAddr {
        "127.0.0.1:3128".parse().expect("listen")
    }

    #[test]
    fn redirect_plan_shapes_table_chain_flush_then_rules() {
        let rules = plan_nft_redirect_rules(listen(), &[80, 443], 24173);
        // Order: table -> two chains -> two flushes -> per-port both faces
        // (2 ports x 2)
        assert_eq!(rules[0].label, "nft:table");
        assert_eq!(rules[0].apply, ["nft", "add", "table", "inet", "rillane"]);
        assert_eq!(rules[1].label, "nft:chain-prerouting");
        assert_eq!(rules[2].label, "nft:chain-output");
        let chain_spec = rules[1].apply.last().expect("chain spec");
        assert_eq!(
            chain_spec,
            "{ type nat hook prerouting priority dstnat ; policy accept ; }"
        );
        // The output chain hooks the output hook (hook and chain name are
        // different things - hook the wrong face and traffic does not
        // traverse)
        let out_spec = rules[2].apply.last().expect("output chain spec");
        assert_eq!(
            out_spec,
            "{ type nat hook output priority dstnat ; policy accept ; }"
        );
        assert_eq!(rules[3].label, "nft:flush-prerouting");
        assert_eq!(rules[4].label, "nft:flush-output");
        assert_eq!(rules.len(), 5 + 4, "2 ports x PREROUTING/OUTPUT faces");
        // Per-port rule: tcp dport only + redirect target port
        let p80 = &rules[5];
        assert_eq!(p80.label, "nft:redirect-prerouting-80");
        assert_eq!(
            p80.apply,
            [
                "nft",
                "add",
                "rule",
                "inet",
                "rillane",
                "prerouting",
                "tcp",
                "dport",
                "80",
                "redirect",
                "to",
                ":3128"
            ]
        );
        // OUTPUT face carries the escape-mark exclusion (this process's
        // outbound traffic is not recaptured)
        let out80 = &rules[6];
        assert_eq!(out80.label, "nft:redirect-output-80");
        assert_eq!(out80.apply[6..10], ["meta", "mark", "!=", "24173"]);
        assert!(out80.apply.iter().any(|i| i == ":3128"));
    }

    #[test]
    fn redirect_all_ports_drops_protocol_filter() {
        let rules = plan_nft_redirect_rules(listen(), &[], 24173);
        let prerouting = rules
            .iter()
            .find(|r| r.label == "nft:redirect-prerouting-all")
            .expect("all-ports prerouting rule");
        assert!(
            !prerouting.apply.iter().any(|i| i == "tcp"),
            "all ports have no protocol filter"
        );
        assert!(prerouting
            .apply
            .ends_with(&["redirect".into(), "to".into(), ":3128".into()]));
    }

    #[test]
    fn redirect_undo_is_uniform_idempotent_table_delete() {
        let rules = plan_nft_redirect_rules(listen(), &[80], 24173);
        assert!(rules
            .iter()
            .all(|r| r.undo == ["nft", "delete", "table", "inet", "rillane"]));
        // Labels all unique (idempotency keys / reconciliation face)
        let mut labels: Vec<_> = rules.iter().map(|r| r.label.clone()).collect();
        labels.sort();
        let n = labels.len();
        labels.dedup();
        assert_eq!(labels.len(), n, "labels must not repeat");
    }

    /// RIL-041 UDP application face: `udp = true` mirrors every per-port
    /// rule with the `udp dport` match (label suffix `-udp`); empty port
    /// lists need no mirror (the unfiltered rule covers both protocols).
    #[test]
    fn tproxy_udp_plan_mirrors_per_port_rules() {
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, true, true, true);
        let udp_rules: Vec<_> = rules.iter().filter(|r| r.label.ends_with("-udp")).collect();
        assert_eq!(udp_rules.len(), 2, "one udp mirror per family (ip + ip6)");
        for r in &udp_rules {
            assert!(
                r.apply.windows(2).any(|w| w == ["udp", "dport"]),
                "udp mirror carries the udp dport match: {:?}",
                r.apply
            );
            assert!(
                r.apply.iter().any(|a| a == "443"),
                "port preserved in the mirror: {:?}",
                r.apply
            );
            assert!(
                !r.apply.windows(2).any(|w| w == ["tcp", "dport"]),
                "udp mirror must not carry the tcp match: {:?}",
                r.apply
            );
        }
        assert!(
            rules.iter().any(|r| r.label == "nft:tproxy-ip-443"),
            "tcp face unchanged"
        );

        let all = plan_nft_tproxy_rules(listen(), &[], 100, true, true, true);
        assert!(
            !all.iter().any(|r| r.label.ends_with("-udp")),
            "empty port list: unfiltered rule covers udp, no mirror added"
        );
    }

    #[test]
    fn tproxy_plan_dual_table_dual_stack() {
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, false, true, false);
        // v4 table -> v6 table -> rule/route x2 stacks
        let table_v4 = rules
            .iter()
            .find(|r| r.label == "nft:table-ip")
            .expect("v4 table");
        assert_eq!(table_v4.apply, ["nft", "add", "table", "ip", "rillane"]);
        let table_v6 = rules
            .iter()
            .find(|r| r.label == "nft:table-ip6")
            .expect("v6 table");
        assert_eq!(table_v6.apply, ["nft", "add", "table", "ip6", "rillane"]);
        // Mechanism chain = filter mangle
        let chain_v4 = rules
            .iter()
            .find(|r| r.label == "nft:chain-ip")
            .expect("v4 chain");
        assert_eq!(
            chain_v4.apply.last().expect("chain spec"),
            "{ type filter hook prerouting priority mangle ; policy accept ; }"
        );
        // Rule carries mark set + tproxy address mirror (explicit ip keyword,
        // --on-ip literal)
        let r443 = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip-443")
            .expect("v4 443 rule");
        assert_eq!(
            r443.apply,
            [
                "nft",
                "add",
                "rule",
                "ip",
                "rillane",
                "prerouting",
                "tcp",
                "dport",
                "443",
                "meta",
                "mark",
                "set",
                &TPROXY_MARK.to_string(),
                "tproxy",
                "ip",
                "to",
                "127.0.0.1:3128"
            ]
        );
        let r443v6 = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip6-443")
            .expect("v6 443 rule");
        assert!(r443v6.apply.iter().any(|i| i == "ip6"));
        assert!(r443v6.apply.iter().any(|a| a.contains("3128")));
    }

    #[test]
    fn tproxy_policy_routing_covers_both_stacks() {
        let rules = plan_nft_tproxy_rules(listen(), &[], 100, false, true, false);
        // v4 + v6 each get a rule/route pair (the iptables surface only has
        // v4 - v6 is this surface's addition)
        for (rule_label, has_v6) in [("tproxy:rule-v4", false), ("tproxy:rule-v6", true)] {
            let rule = rules
                .iter()
                .find(|r| r.label == rule_label)
                .expect(rule_label);
            assert_eq!(rule.apply[0], "ip", "{rule_label} program");
            assert_eq!(
                rule.apply.iter().filter(|a| a.as_str() == "-6").count(),
                usize::from(has_v6),
                "{rule_label} -6 prefix presence"
            );
            assert!(rule.apply.contains(&"fwmark".into()));
            assert!(
                rule.apply.contains(&"100".into()),
                "{rule_label} table number"
            );
        }
        // Route step: local destination + lo device + table number; undo =
        // del form (reverse-order undo: route before rule)
        for (route_label, dest, has_v6) in [
            ("tproxy:route-v4", "0.0.0.0/0", false),
            ("tproxy:route-v6", "::/0", true),
        ] {
            let route = rules
                .iter()
                .find(|r| r.label == route_label)
                .expect(route_label);
            assert_eq!(route.apply[0], "ip");
            assert_eq!(
                route.apply.iter().filter(|a| a.as_str() == "-6").count(),
                usize::from(has_v6),
                "{route_label} -6 prefix presence"
            );
            let kw = ["local", dest, "dev", "lo", "table", "100"];
            for k in kw {
                assert!(
                    route.apply.contains(&k.into()),
                    "{route_label} contains {k}"
                );
            }
            assert!(
                route.undo.contains(&"del".into()) && !route.undo.contains(&"replace".into()),
                "{route_label} undo is the del form"
            );
            assert!(route.undo.contains(&dest.into()));
        }
    }

    #[test]
    fn tproxy_listen_v6_mirrors_bracketed_form() {
        let listen: SocketAddr = "[::1]:3129".parse().expect("v6 listen");
        let rules = plan_nft_tproxy_rules(listen, &[443], 100, false, true, false);
        let r = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip6-443")
            .expect("v6 rule");
        assert_eq!(r.apply.last().expect("tproxy form"), "[::1]:3129");
    }

    #[test]
    fn tproxy_v4_listen_uses_bare_any_form_on_v6_face() {
        // Regression (real machine, iStoreOS 24.10 / nftables 1.1.6): a v4
        // listen must not be bracketed into the v6 tproxy address -
        // `[0.0.0.0]:p` is a syntax error for nft and aborted the whole
        // tproxy apply. Bare `[::]:p` = kernel looks up the socket by the
        // original destination (same special case as v4 `0.0.0.0`).
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, false, true, false);
        let r = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip6-443")
            .expect("v6 rule");
        assert_eq!(r.apply.last().expect("tproxy form"), "[::]:3128");
    }

    /// v6 gating, eleventh segment: a rule face is never applied for a
    /// family the daemon half cannot serve. With the v6 TCP listener
    /// deferred and the v6 UDP face live (`v6_tcp=false, v6_udp=true`),
    /// the ip6 table serves udp rules only — no ip6 tcp rule that would
    /// steer v6 tcp traffic into a listener-less port (the blackhole this
    /// gate closes).
    #[test]
    fn tproxy_v6_rules_gated_per_served_family() {
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, true, false, true);
        assert!(
            rules.iter().any(|r| r.label == "nft:table-ip6"),
            "v6 udp face live -> ip6 table present"
        );
        let ip6_udp = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip6-443-udp")
            .expect("ip6 udp mirror present");
        assert!(ip6_udp.apply.iter().any(|a| a.contains("3128")));
        assert!(
            !rules.iter().any(|r| r.label == "nft:tproxy-ip6-443"),
            "v6 tcp listener deferred -> no ip6 tcp rule"
        );
        assert!(
            rules.iter().any(|r| r.label == "nft:tproxy-ip-443"),
            "v4 tcp face unchanged"
        );
        assert!(
            rules.iter().any(|r| r.label == "tproxy:rule-v6"),
            "a v6 rule face is served -> v6 steering stays"
        );
    }

    /// v6 TCP listener live (twelfth segment): with `v6_tcp=true` the ip6 half
    /// carries the tcp tproxy mirror alongside the udp one — the dual-family
    /// TCP face (`[::]:port`) now serves it, so the rule is applied instead of
    /// deferred. The v4 half is unchanged.
    #[test]
    fn tproxy_v6_tcp_rule_served_when_listener_live() {
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, false, true, false);
        assert!(
            rules.iter().any(|r| r.label == "nft:table-ip6"),
            "v6 tcp face live -> ip6 table present"
        );
        let ip6_tcp = rules
            .iter()
            .find(|r| r.label == "nft:tproxy-ip6-443")
            .expect("ip6 tcp mirror present when the v6 TCP listener is served");
        assert!(ip6_tcp.apply.iter().any(|a| a.contains("3128")));
        assert!(
            rules.iter().any(|r| r.label == "nft:tproxy-ip-443"),
            "v4 tcp face unchanged"
        );
        assert!(
            rules.iter().any(|r| r.label == "tproxy:rule-v6"),
            "a v6 rule face is served -> v6 steering stays"
        );
    }

    /// With neither v6 face served the whole ip6 half stays off (table,
    /// chains, rules, fwmark policy rule, local route) — the pre-nft-v6
    /// shape; nothing steers v6 traffic, which routes direct.
    #[test]
    fn tproxy_v6_half_absent_when_no_v6_face_served() {
        let rules = plan_nft_tproxy_rules(listen(), &[443], 100, false, false, false);
        for ip6_label in ["nft:table-ip6", "nft:chain-ip6", "nft:tproxy-ip6-443"] {
            assert!(
                !rules.iter().any(|r| r.label == ip6_label),
                "{ip6_label} must be absent without a served v6 face"
            );
        }
        assert!(
            !rules.iter().any(|r| r.label == "tproxy:rule-v6"),
            "no v6 fwmark steering without v6 rules"
        );
        assert!(
            !rules.iter().any(|r| r.label == "tproxy:route-v6"),
            "no v6 local route without v6 rules"
        );
        // The v4 half is complete: table, chain, rule, rule/route steering.
        for label in [
            "nft:table-ip",
            "nft:chain-ip",
            "nft:tproxy-ip-443",
            "tproxy:rule-v4",
            "tproxy:route-v4",
        ] {
            assert!(
                rules.iter().any(|r| r.label == label),
                "v4 half intact: {label}"
            );
        }
    }
}
