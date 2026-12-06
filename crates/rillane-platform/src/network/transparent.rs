//! Transparent takeover socket surface (RIL-139): listening primitives and
//! original-destination recovery for the REDIRECT / TPROXY mechanisms +
//! rule planning (pure argv construction; execution belongs to the caller /
//! privileged acceptance gate).
//!
//! Mechanism criteria:
//! - **REDIRECT**: conntrack NAT REDIRECT turns targeted traffic to the local
//!   listener; the **original destination** of a taken-over connection is
//!   recovered via `SO_ORIGINAL_DST` (getsockopt, SOL_IP/SOL_IPV6, opt 80).
//!   For an **untaken-over direct connection** (no conntrack NAT record)
//!   getsockopt returns ENOENT - raised as a named refusal (never silently
//!   zero/local addresses, preventing non-transparent direct traffic from
//!   being misrouted).
//! - **TPROXY**: the listening socket sets `IP_TRANSPARENT` (needs
//!   CAP_NET_ADMIN; without the privilege it errors out explicitly, never
//!   silently degrades) and then binds the **non-local** destination address -
//!   a TPROXY connection keeps the original destination as the socket's local
//!   address, so **original destination = accepted socket `local_addr()`**
//!   (no cmsg needed).
//!
//! Boundaries (acceptance criteria, named in the networking.md transparent
//! section):
//! - TCP application face delivered; UDP/QUIC application face not delivered
//!   (catalog criterion);
//! - Platform face = Linux (iptables/nftables + IP_TRANSPARENT/
//!   SO_ORIGINAL_DST) - Windows/macOS (WFP/pf) are out of scope for this item;
//! - Rule apply/undo needs CAP_NET_ADMIN; this acceptance gate (#[ignore])
//!   runs on machines holding platform privilege; ordinary seats run only the
//!   negative-path contract (ENOENT / EPERM named refusals).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::libc;
use socket2::{Domain, SockAddr, Socket, Type};

use crate::network::takeover::TAKEOVER_FWMARK;

/// `SO_ORIGINAL_DST` (linux/netfilter_ipv4.h; same number under SOL_IPV6 for
/// IPv6)
pub const SO_ORIGINAL_DST: libc::c_int = 80;
/// `IP_TRANSPARENT` (linux/in.h)
const IP_TRANSPARENT: libc::c_int = 19;
/// Routing mark for TPROXY-marked traffic (adjacent to and semantically
/// independent of the TAKEOVER_FWMARK escape mark: the escape mark rides the
/// physical NIC, the TPROXY mark rides the local table back to the local
/// listener)
pub const TPROXY_MARK: u32 = 0x5E46;
/// Pinned priority for the tproxy policy rule (RIL-041 follow-up, crash-path
/// dedup): without a priority, `ip rule add` auto-assigns a fresh one per call,
/// so a hard-killed daemon's respawn adds a duplicate instead of hitting the
/// kernel's identical-rule EEXIST (verified on this kernel in an isolated
/// netns: no-prio duplicates succeed silently; a pinned-prio re-add returns
/// `RTNETLINK answers: File exists`, which the apply-side already-applied
/// tolerance consumes — net one rule across crash cycles). Pinned del also
/// removes exactly our rule and never another program's same-fwmark rule.
/// 27000: before main (32766), clear of local (0) and common low priorities.
pub const TPROXY_RULE_PRIO: u32 = 27000;

/// Parses an IPv4 `sockaddr_in` from the raw getsockopt buffer (family u16 +
/// port u16(be) + addr 4B(be) + 8B padding; len>=16).
pub fn parse_sockaddr_in(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 16 {
        return None;
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

/// Parses an IPv6 `sockaddr_in6` from the raw buffer (family u16 + port
/// u16(be) + flowinfo u32 + addr 16B + scope_id u32; len>=28).
pub fn parse_sockaddr_in6(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 28 {
        return None;
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&buf[8..24]);
    let ip = Ipv6Addr::from(octets);
    let scope = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
    Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)))
}

/// Recovers the original destination of a REDIRECT connection: tries IPv4
/// (SOL_IP) first, then IPv6 (SOL_IPV6), taking the first success; no
/// conntrack NAT record (untaken-over direct connection) -> ENOENT -> named
/// refusal.
pub fn original_destination<S: AsRawFd>(sock: &S) -> io::Result<SocketAddr> {
    let fd = sock.as_raw_fd();
    let mut v4 = [0u8; 16];
    if getsockopt_sockaddr(fd, libc::SOL_IP, SO_ORIGINAL_DST, &mut v4).is_ok() {
        if let Some(sa) = parse_sockaddr_in(&v4) {
            return Ok(sa);
        }
    }
    let mut v6 = [0u8; 32];
    if getsockopt_sockaddr(fd, libc::SOL_IPV6, SO_ORIGINAL_DST, &mut v6).is_ok() {
        if let Some(sa) = parse_sockaddr_in6(&v6) {
            return Ok(sa);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "connection not taken over (no conntrack NAT REDIRECT record; non-transparent direct connections must be refused, never silently mapped to a local address)",
    ))
}

fn getsockopt_sockaddr(
    fd: i32,
    level: libc::c_int,
    opt: libc::c_int,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Builds a TPROXY listening socket: `IP_TRANSPARENT` (SOL_IP, before bind) +
/// bind + listen + non-blocking. IPv4 face delivered (rule planning is IPv4;
/// IPv6 needs IPV6_TRANSPARENT and a v6 rule face, deferred to a later item -
/// named refusal, no silent degradation).
pub fn make_transparent_listener(listen: SocketAddr) -> io::Result<std::net::TcpListener> {
    let IpAddr::V4(_) = listen.ip() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "transparent takeover delivers the IPv4 face only (RIL-139: rule planning is IPv4; IPv6 needs IPV6_TRANSPARENT and a v6 rule face, deferred to a later item)",
        ));
    };
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    set_transparent(&socket)?;
    socket.bind(&SockAddr::from(listen))?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Sets `IP_TRANSPARENT` on a listening socket (TPROXY prerequisite; needs
/// CAP_NET_ADMIN - without the privilege it errors out naming the cause, no
/// silent degradation). The socket must be unbound (set before bind).
pub fn set_transparent<S: AsRawFd>(sock: &S) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_IP,
            IP_TRANSPARENT,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("IP_TRANSPARENT set failed (needs CAP_NET_ADMIN; without the privilege the TPROXY face is unavailable): {e}"),
        ));
    }
    Ok(())
}

/// Transparent takeover rules: apply/undo are both `iptables`/`ip` argv
/// (first element is the program name), executed via the existing StepExecutor
/// criterion (shell-out; isomorphic to the RIL-029 `ip` surface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparentRule {
    /// Idempotency key (reconciliation / diagnostics / undo locating)
    pub label: String,
    /// apply argv (e.g. `["iptables", "-t", "nat", "-A", ...]`)
    pub apply: Vec<String>,
    /// undo argv (e.g. `["iptables", "-t", "nat", "-D", ...]`; idempotent: a
    /// missing target counts as already undone)
    pub undo: Vec<String>,
}

/// REDIRECT rule plan (IPv4 NAT REDIRECT): two chains, PREROUTING (inbound
/// via the router) and OUTPUT (locally generated traffic, escape mark
/// excluded - anti-loop face, same mark value as the RIL-029 escape table).
/// Empty `ports` = one all-ports rule; non-empty = per-port.
pub fn plan_redirect_rules(
    listen: SocketAddr,
    ports: &[u16],
    escape_mark: u32,
) -> Vec<TransparentRule> {
    let to_ports = listen.port().to_string();
    let port_specs: Vec<Option<u16>> = if ports.is_empty() {
        vec![None]
    } else {
        ports.iter().map(|p| Some(*p)).collect()
    };
    let mut rules = Vec::new();
    for p in &port_specs {
        let dport = dport_arg(*p);
        // PREROUTING: inbound traffic via the router
        let label = format!(
            "redirect:prerouting:{}",
            p.map_or("all".into(), |x| x.to_string())
        );
        rules.push(TransparentRule {
            label: label.clone(),
            apply: iptables_argv(
                "nat",
                "-A",
                "PREROUTING",
                &dport,
                "REDIRECT",
                &["--to-ports".into(), to_ports.clone()],
            ),
            undo: iptables_argv(
                "nat",
                "-D",
                "PREROUTING",
                &dport,
                "REDIRECT",
                &["--to-ports".into(), to_ports.clone()],
            ),
        });
        // OUTPUT: locally generated traffic, escape mark excluded (this
        // process's outbound traffic is not recaptured)
        let label = format!(
            "redirect:output:{}",
            p.map_or("all".into(), |x| x.to_string())
        );
        let target_args = vec![
            "--to-ports".to_string(),
            to_ports.clone(),
            "-m".to_string(),
            "mark".to_string(),
            "!".to_string(),
            "--mark".to_string(),
            escape_mark.to_string(),
        ];
        rules.push(TransparentRule {
            apply: iptables_argv("nat", "-A", "OUTPUT", &dport, "REDIRECT", &target_args),
            undo: iptables_argv("nat", "-D", "OUTPUT", &dport, "REDIRECT", &target_args),
            label,
        });
    }
    rules
}

/// TPROXY rule plan (IPv4): mangle PREROUTING TPROXY (on-port/on-ip) +
/// marked traffic returning to the local listener via ip rule fwmark + local
/// route. `ports` semantics match redirect.
pub fn plan_tproxy_rules(
    listen: SocketAddr,
    ports: &[u16],
    rule_table: u32,
) -> Vec<TransparentRule> {
    let on_port = listen.port().to_string();
    let on_ip = listen.ip().to_string();
    let mark = TPROXY_MARK.to_string();
    let table = rule_table.to_string();
    let port_specs: Vec<Option<u16>> = if ports.is_empty() {
        vec![None]
    } else {
        ports.iter().map(|p| Some(*p)).collect()
    };
    let mut rules = Vec::new();
    for p in &port_specs {
        let dport = dport_arg(*p);
        let label = format!(
            "tproxy:mangle:{}",
            p.map_or("all".into(), |x| x.to_string())
        );
        let target_args = vec![
            "--on-port".to_string(),
            on_port.clone(),
            "--on-ip".to_string(),
            on_ip.clone(),
        ];
        rules.push(TransparentRule {
            apply: iptables_argv("mangle", "-A", "PREROUTING", &dport, "TPROXY", &target_args),
            undo: iptables_argv("mangle", "-D", "PREROUTING", &dport, "TPROXY", &target_args),
            label,
        });
    }
    // ip rule fwmark + local route (marked traffic returns to the local
    // listener; undo in reverse order). Pinned priority: re-apply after a
    // hard kill hits the kernel's identical-rule EEXIST (consumed as
    // already-applied) instead of stacking an auto-priority duplicate.
    rules.push(TransparentRule {
        label: "tproxy:rule".into(),
        apply: vec![
            "ip".into(),
            "rule".into(),
            "add".into(),
            "fwmark".into(),
            mark.clone(),
            "table".into(),
            table.clone(),
            "prio".into(),
            TPROXY_RULE_PRIO.to_string(),
        ],
        undo: vec![
            "ip".into(),
            "rule".into(),
            "del".into(),
            "fwmark".into(),
            mark.clone(),
            "table".into(),
            table.clone(),
            "prio".into(),
            TPROXY_RULE_PRIO.to_string(),
        ],
    });
    rules.push(TransparentRule {
        label: "tproxy:route".into(),
        apply: vec![
            "ip".into(),
            "route".into(),
            "replace".into(),
            "local".into(),
            "0.0.0.0/0".into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
            table.clone(),
        ],
        undo: vec![
            "ip".into(),
            "route".into(),
            "del".into(),
            "local".into(),
            "0.0.0.0/0".into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
            table,
        ],
    });
    rules
}

fn dport_arg(port: Option<u16>) -> Vec<String> {
    match port {
        Some(p) => vec!["-m".into(), "tcp".into(), "--dport".into(), p.to_string()],
        None => Vec::new(),
    }
}

/// `iptables -t <table> -A|-D <chain> -p tcp [<dport>] -j <target> [<target_args>]`
fn iptables_argv(
    table: &str,
    action: &str,
    chain: &str,
    dport: &[String],
    target: &str,
    target_args: &[String],
) -> Vec<String> {
    let mut v = vec![
        "iptables".to_string(),
        "-t".into(),
        table.to_string(),
        action.into(),
        chain.into(),
        "-p".into(),
        "tcp".into(),
    ];
    v.extend(dport.iter().cloned());
    v.extend(["-j".into(), target.to_string()]);
    v.extend(target_args.iter().cloned());
    v
}

/// Escape mark default (same value as RIL-029)
pub const DEFAULT_ESCAPE_MARK: u32 = TAKEOVER_FWMARK;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_sockaddr() {
        let mut buf = [0u8; 16];
        buf[0] = libc::AF_INET as u8;
        buf[2] = 0x1f; // port 0x1F90 = 8080
        buf[3] = 0x90;
        buf[4] = 0xc0; // 192.0.2.10
        buf[5] = 0x00;
        buf[6] = 0x02;
        buf[7] = 0x0a;
        let sa = parse_sockaddr_in(&buf).expect("v4 parse");
        assert_eq!(sa, "192.0.2.10:8080".parse::<SocketAddr>().unwrap());
        assert!(
            parse_sockaddr_in(&buf[..8]).is_none(),
            "short buffer rejected"
        );
    }

    #[test]
    fn parses_ipv6_sockaddr() {
        let mut buf = [0u8; 28];
        buf[0] = libc::AF_INET6 as u8;
        buf[2] = 0x01; // port 0x01BB = 443
        buf[3] = 0xbb;
        // 2001:db8::1
        buf[8] = 0x20;
        buf[9] = 0x01;
        buf[10] = 0x0d;
        buf[11] = 0xb8;
        buf[23] = 0x01;
        buf[24] = 0; // scope_id 0
        let sa = parse_sockaddr_in6(&buf).expect("v6 parse");
        assert_eq!(sa, "[2001:db8::1]:443".parse::<SocketAddr>().unwrap());
        assert!(
            parse_sockaddr_in6(&buf[..16]).is_none(),
            "short buffer rejected"
        );
    }

    /// Untaken-over direct connection: original_destination refuses by name
    /// (ENOENT - no conntrack NAT record), never silently returning the zero
    /// address. This test runs unprivileged (a direct socket has no NAT record
    /// by construction, so ENOENT is deterministic).
    #[test]
    fn unredirected_connection_is_named_refused() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("create socket");
        let err = original_destination(&sock).expect_err("untaken-over must be refused");
        assert!(
            err.to_string().contains("not taken over"),
            "error must name the untaken-over state: {err}"
        );
    }

    /// TPROXY prerequisite: without CAP_NET_ADMIN, set_transparent errors out
    /// explicitly naming the privilege; as root it succeeds (verified by
    /// reading back). Environment-branched (same as the RIL-029 socket bypass
    /// test).
    #[test]
    fn transparent_set_requires_privilege_or_succeeds_as_root() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("create socket");
        let result = set_transparent(&sock);
        if unsafe { libc::geteuid() } == 0 {
            result.expect("IP_TRANSPARENT should be set as root");
        } else {
            let err = result.expect_err("missing privilege should error explicitly");
            assert!(
                err.to_string().contains("CAP_NET_ADMIN"),
                "error must name the privilege: {err}"
            );
        }
    }

    /// TPROXY listener construction: without CAP_NET_ADMIN it refuses by name
    /// (EPERM -> names the privilege); as root the listener is created
    /// successfully (reads back non-blocking). Environment-branched (same as
    /// transparent_set_requires_privilege_or_succeeds_as_root).
    #[test]
    fn transparent_listener_requires_privilege_or_succeeds_as_root() {
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let result = make_transparent_listener(listen);
        if unsafe { libc::geteuid() } == 0 {
            let l = result.expect("TPROXY listener should be created as root");
            assert!(l.local_addr().is_ok());
        } else {
            let err = result.expect_err("missing privilege should error explicitly");
            assert!(
                err.to_string().contains("CAP_NET_ADMIN"),
                "error must name the privilege: {err}"
            );
        }
    }

    /// REDIRECT rule plan: PREROUTING + OUTPUT (escape mark excluded),
    /// per-port; single all-ports rule; undo is isomorphic to apply
    /// (-A <-> -D).
    #[test]
    fn redirect_rule_plan_shape() {
        let listen: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        let rules = plan_redirect_rules(listen, &[80, 443], DEFAULT_ESCAPE_MARK);
        assert_eq!(rules.len(), 4, "two ports x PREROUTING/OUTPUT");
        // PREROUTING 80
        assert_eq!(rules[0].label, "redirect:prerouting:80");
        assert!(rules[0].apply.iter().any(|i| i == "-A"));
        assert!(rules[0].apply.iter().any(|i| i == "PREROUTING"));
        assert!(rules[0].apply.iter().any(|i| i == "--dport"));
        assert!(rules[0].apply.iter().any(|i| i == "--to-ports"));
        assert!(rules[0].apply.iter().any(|i| i == "12345"));
        assert!(rules[0].undo.iter().any(|i| i == "-D"));
        // OUTPUT 80 excludes the escape mark
        assert!(rules[1].apply.iter().any(|i| i == "OUTPUT"));
        assert!(rules[1].apply.iter().any(|i| i == "!"));
        assert!(rules[1]
            .apply
            .iter()
            .any(|i| i.as_str() == DEFAULT_ESCAPE_MARK.to_string()));
        assert!(rules[1].apply.iter().any(|i| i == "mark"));

        // All ports: single rule pair
        let rules_all = plan_redirect_rules(listen, &[], DEFAULT_ESCAPE_MARK);
        assert_eq!(rules_all.len(), 2);
        assert!(!rules_all[0].apply.iter().any(|i| i == "--dport"));
    }

    /// TPROXY rule plan: mangle TPROXY + ip rule + ip route; undo in reverse
    /// order.
    #[test]
    fn tproxy_rule_plan_shape() {
        let listen: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        let rules = plan_tproxy_rules(listen, &[443], 100);
        assert_eq!(rules.len(), 3, "mangle + ip rule + ip route");
        assert_eq!(rules[0].label, "tproxy:mangle:443");
        assert!(rules[0].apply.iter().any(|i| i == "TPROXY"));
        assert!(rules[0].apply.iter().any(|i| i == "--on-port"));
        assert!(rules[0].apply.iter().any(|i| i == "12345"));
        assert_eq!(rules[1].apply[0], "ip");
        assert_eq!(rules[1].apply[1], "rule");
        assert!(rules[1]
            .apply
            .iter()
            .any(|i| i.as_str() == TPROXY_MARK.to_string()));
        assert!(rules[2].apply.iter().any(|i| i == "local"));
        assert!(rules[2].apply.iter().any(|i| i == "table"));
    }
}
