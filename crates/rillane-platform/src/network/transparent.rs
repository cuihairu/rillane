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
/// `IPV6_V6ONLY` (linux/in6.h): restricts an AF_INET6 socket to v6-only
/// addressing. The dual-family takeover binds a v4 `0.0.0.0:port` listener
/// and a v6 `[::]:port` twin on the same port; on a dual-stack host
/// (`net.ipv6.bindv6only=0`, the Linux default) the v6 wildcard bind would
/// otherwise fail EADDRINUSE against the v4 socket (which claims the v4-mapped
/// v6 space too). Pinning v6-only keeps the two twins side by side — without
/// it the v6 twin silently never comes up, the ip6 tproxy rules are applied
/// anyway (the rule face is gated on config, not on bind success), and v6
/// traffic is blackholed. Set before bind, alongside the transparent flag.
const IPV6_V6ONLY: libc::c_int = 26;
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
/// bind + listen + non-blocking. Both address families are served: a v4
/// listener on the configured address and, where the host can serve it, a v6
/// `[::]:port` twin — the nft plan steers v6 packets to `[::]:port`, so a
/// dual-stack host gets a real v6 listener instead of a silent blackhole.
/// `IPV6_V6ONLY` pins the v6 twin v6-only so it coexists with the v4 wildcard
/// bind on the same port (see [`IPV6_V6ONLY`]). The transparent flag is
/// family-selected: `IP_TRANSPARENT` (SOL_IP) for v4, `IPV6_TRANSPARENT`
/// (SOL_IPV6) for v6 — the kernel keeps them as separate sock fields and the
/// tproxy lookup checks the matching one. Named refusal without the privilege,
/// no silent degradation.
pub fn make_transparent_listener(listen: SocketAddr) -> io::Result<std::net::TcpListener> {
    let (domain, level, transparent_opt) = match listen.ip() {
        IpAddr::V4(_) => (Domain::IPV4, libc::SOL_IP, IP_TRANSPARENT),
        IpAddr::V6(_) => (Domain::IPV6, libc::SOL_IPV6, libc::IPV6_TRANSPARENT),
    };
    let socket = Socket::new(domain, Type::STREAM, None)?;
    if listen.ip().is_ipv6() {
        set_v6only(&socket)?;
    }
    set_transparent_opt(&socket, level, transparent_opt)?;
    socket.bind(&SockAddr::from(listen))?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Sets `IP_TRANSPARENT` on a listening socket (TPROXY prerequisite; needs
/// CAP_NET_ADMIN - without the privilege it errors out naming the cause, no
/// silent degradation). The socket must be unbound (set before bind).
pub fn set_transparent<S: AsRawFd>(sock: &S) -> io::Result<()> {
    set_transparent_opt(sock, libc::SOL_IP, IP_TRANSPARENT)
}

/// Family-aware twin: `IPV6_TRANSPARENT` (SOL_IPV6) for v6 sockets. The
/// kernel keeps the two as separate sock fields (`inet->transparent` vs
/// `np->transparent`), and the v6 tproxy socket lookup checks the v6 one —
/// a v6 listener with only `IP_TRANSPARENT` set would never be matched
/// (the datagram/connection is steered by the rule but no transparent v6
/// socket answers the lookup, i.e. the silent blackhole this segment fixes).
pub fn set_transparent6<S: AsRawFd>(sock: &S) -> io::Result<()> {
    set_transparent_opt(sock, libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
}

/// Sets `IPV6_V6ONLY` on a v6 socket: restricts it to v6-only addressing so a
/// `[::]:port` twin can share the port with a v4 `0.0.0.0:port` listener on a
/// dual-stack host (`net.ipv6.bindv6only=0`, the default — without this the v6
/// wildcard bind fails EADDRINUSE against the v4 socket). Set before bind.
pub fn set_v6only<S: AsRawFd>(sock: &S) -> io::Result<()> {
    set_transparent_opt(sock, libc::SOL_IPV6, IPV6_V6ONLY)
}

/// Shared setsockopt body for the transparent flags.
fn set_transparent_opt<S: AsRawFd>(
    sock: &S,
    level: libc::c_int,
    opt: libc::c_int,
) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!(
                "transparent socket flag set failed (level {level} opt {opt}; needs CAP_NET_ADMIN; without the privilege the TPROXY face is unavailable): {e}"
            ),
        ));
    }
    Ok(())
}

/// One received UDP datagram with the TPROXY-recovered original destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagramRecv {
    /// Received payload length (bytes written into the caller's buffer)
    pub len: usize,
    /// Datagram sender (the LAN client / local process socket)
    pub from: SocketAddr,
    /// Original destination recovered from the `IP_RECVORIGDSTADDR` cmsg;
    /// `None` = no cmsg (datagram not taken over by TPROXY -- the caller
    /// refuses by name, mirroring the REDIRECT face's ENOENT discipline).
    pub orig_dst: Option<SocketAddr>,
}

/// Builds the TPROXY UDP takeover socket (RIL-041 UDP application face):
/// `IP_TRANSPARENT`/`IPV6_TRANSPARENT` + `SO_REUSEADDR` (the writeback
/// sockets bind the same original-destination address; see
/// `make_udp_writeback`) + `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`
/// (recvmsg delivers the original destination cmsg) + bind + non-blocking.
/// Both address families are served: the nft plan steers v6 packets to
/// `[::]:port`, so a v6-capable host gets a real v6 listener instead of a
/// silent blackhole (live finding, 2026-12-06 eleventh segment: the ip6
/// rule family was applied while the daemon half refused to bind — v6
/// datagrams were tproxy-steered to a family with no listener and dropped).
pub fn make_transparent_udp_socket(listen: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let (domain, level, transparent_opt, recv_origdst_opt) = match listen.ip() {
        IpAddr::V4(_) => (
            Domain::IPV4,
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            libc::IP_RECVORIGDSTADDR,
        ),
        IpAddr::V6(_) => (
            Domain::IPV6,
            libc::SOL_IPV6,
            libc::IPV6_TRANSPARENT,
            libc::IPV6_RECVORIGDSTADDR,
        ),
    };
    let socket = Socket::new(domain, Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    // A v6 takeover socket must be v6-only so its `[::]:port` wildcard bind
    // coexists with the v4 `0.0.0.0:port` socket on the same port (see
    // [`IPV6_V6ONLY`]) — without it the v6 twin silently fails to bind on a
    // dual-stack host and the ip6 udp rules blackhole v6 traffic.
    if listen.ip().is_ipv6() {
        set_v6only(&socket)?;
    }
    set_transparent_opt(&socket, level, transparent_opt)?;
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            recv_origdst_opt,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("original-destination cmsg set failed (needs CAP_NET_ADMIN): {e}"),
        ));
    }
    socket.bind(&SockAddr::from(listen))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Receives one datagram with the TPROXY original-destination cmsg (blocking
/// recvmsg on the raw fd; the caller wraps it in readiness polling -- the
/// socket is non-blocking and `WouldBlock` surfaces unchanged). A missing
/// cmsg (datagram not taken over) yields `orig_dst = None`; the caller
/// refuses by name.
pub fn recv_with_origdst(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
    control: &mut [u8],
) -> io::Result<UdpDatagramRecv> {
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // The iovec must outlive the recvmsg call: a `&mut` temporary in the
    // assignment dies at the semicolon and leaves msg.msg_iov dangling
    // (real-machine evidence: payload landed in stale stack memory = NUL
    // datagrams on the wire, or EFAULT "Bad address" on the next datagram).
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as libc::socklen_t as _;
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let from = match name.ss_family as libc::c_int {
        libc::AF_INET => {
            // sockaddr_storage shares the leading family/port/addr layout of
            // sockaddr_in: family u16 + port u16(be) + addr 4B (+ padding).
            let raw = unsafe {
                std::slice::from_raw_parts(
                    (&name as *const libc::sockaddr_storage).cast::<u8>(),
                    16,
                )
            };
            parse_sockaddr_in(raw).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "bad sockaddr_in in msg_name")
            })?
        }
        libc::AF_INET6 => {
            let raw = unsafe {
                std::slice::from_raw_parts(
                    (&name as *const libc::sockaddr_storage).cast::<u8>(),
                    28,
                )
            };
            parse_sockaddr_in6(raw).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "bad sockaddr_in6 in msg_name")
            })?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transparent UDP face received a from-address of an unsupported family (neither AF_INET nor AF_INET6)",
            ))
        }
    };
    let orig_dst = parse_origdst_cmsg(&msg);
    Ok(UdpDatagramRecv {
        len: n as usize,
        from,
        orig_dst,
    })
}

/// Walks the ancillary buffer and returns the first
/// `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR` cmsg payload parsed as a
/// sockaddr. Truncated/foreign cmsgs are skipped (kernel may append extra
/// control data such as `IP_TOS`).
fn parse_origdst_cmsg(msg: &libc::msghdr) -> Option<SocketAddr> {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        let (level, ty) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type) };
        if (level == libc::SOL_IP && ty == libc::IP_RECVORIGDSTADDR)
            || (level == libc::SOL_IPV6 && ty == libc::IPV6_RECVORIGDSTADDR)
        {
            let data = unsafe {
                std::slice::from_raw_parts(
                    libc::CMSG_DATA(cmsg).cast::<u8>(),
                    ((*cmsg).cmsg_len as usize) - libc::CMSG_LEN(0) as usize,
                )
            };
            if let Some(sa) = parse_sockaddr_in(data) {
                return Some(sa);
            }
            if let Some(sa) = parse_sockaddr_in6(data) {
                return Some(sa);
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    None
}

/// Builds the UDP writeback socket (RIL-041; the TPROXY UDP reply face):
/// binds the **original destination** (`SO_REUSEADDR` + `IP_TRANSPARENT` --
/// replies must appear to come from the real server address, otherwise
/// NAT'd clients drop them) and `connect`s the **client** so writes carry the
/// spoofed source and reads only receive this flow's 4-tuple (reference:
/// mihomo `dialUDP`). Datagrams the kernel steers onto this socket
/// (client→server uplink matching the tuple) are therefore read by the
/// runtime and re-injected as uplink -- never silently dropped.
///
/// Loopback original destinations (unit-test face) bind fine without
/// `IP_TRANSPARENT`, so the transparent flag is only required for non-local
/// addresses (real takeover face).
pub fn make_udp_writeback(
    orig_dst: SocketAddr,
    client: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    let (domain, same_family) = match (orig_dst.ip(), client.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (Domain::IPV4, true),
        (IpAddr::V6(_), IpAddr::V6(_)) => (Domain::IPV6, true),
        _ => (Domain::IPV4, false),
    };
    if !same_family {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "transparent UDP writeback needs a same-family (client, orig_dst) pair (tproxy steers per family)",
        ));
    }
    let socket = Socket::new(domain, Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    if !orig_dst.ip().is_loopback() {
        if domain == Domain::IPV6 {
            set_transparent6(&socket)?;
        } else {
            set_transparent(&socket)?;
        }
    }
    socket.bind(&SockAddr::from(orig_dst))?;
    socket.connect(&SockAddr::from(client))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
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
        let dport = dport_arg(*p, "tcp");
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
                "tcp",
            ),
            undo: iptables_argv(
                "nat",
                "-D",
                "PREROUTING",
                &dport,
                "REDIRECT",
                &["--to-ports".into(), to_ports.clone()],
                "tcp",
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
            apply: iptables_argv(
                "nat",
                "-A",
                "OUTPUT",
                &dport,
                "REDIRECT",
                &target_args,
                "tcp",
            ),
            undo: iptables_argv(
                "nat",
                "-D",
                "OUTPUT",
                &dport,
                "REDIRECT",
                &target_args,
                "tcp",
            ),
            label,
        });
    }
    rules
}

/// TPROXY rule plan (IPv4): mangle PREROUTING TPROXY (on-port/on-ip) +
/// marked traffic returning to the local listener via ip rule fwmark + local
/// route. `ports` semantics match redirect. `udp = true` (RIL-041 UDP
/// application face) adds the `-p udp` mirror of every mangle rule; the ip
/// rule/route escape steps are protocol-independent and stay singletons.
pub fn plan_tproxy_rules(
    listen: SocketAddr,
    ports: &[u16],
    rule_table: u32,
    udp: bool,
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
    let protos: &[&str] = if udp { &["tcp", "udp"] } else { &["tcp"] };
    for &proto in protos {
        for p in &port_specs {
            let dport = dport_arg(*p, proto);
            let label = format!(
                "tproxy:mangle{}:{}",
                if proto == "udp" { "-udp" } else { "" },
                p.map_or("all".into(), |x| x.to_string())
            );
            let target_args = vec![
                "--on-port".to_string(),
                on_port.clone(),
                "--on-ip".to_string(),
                on_ip.clone(),
            ];
            rules.push(TransparentRule {
                apply: iptables_argv(
                    "mangle",
                    "-A",
                    "PREROUTING",
                    &dport,
                    "TPROXY",
                    &target_args,
                    proto,
                ),
                undo: iptables_argv(
                    "mangle",
                    "-D",
                    "PREROUTING",
                    &dport,
                    "TPROXY",
                    &target_args,
                    proto,
                ),
                label,
            });
        }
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

fn dport_arg(port: Option<u16>, proto: &str) -> Vec<String> {
    match port {
        Some(p) => vec!["-m".into(), proto.into(), "--dport".into(), p.to_string()],
        None => Vec::new(),
    }
}

/// `iptables -t <table> -A|-D <chain> -p <proto> [<dport>] -j <target> [<target_args>]`
fn iptables_argv(
    table: &str,
    action: &str,
    chain: &str,
    dport: &[String],
    target: &str,
    target_args: &[String],
    proto: &str,
) -> Vec<String> {
    let mut v = vec![
        "iptables".to_string(),
        "-t".into(),
        table.to_string(),
        action.into(),
        chain.into(),
        "-p".into(),
        proto.into(),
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

    /// TPROXY v6 listener construction (twelfth segment): the v6 face is now
    /// served — `make_transparent_listener` accepts a v6 address, sets
    /// `IPV6_V6ONLY` + `IPV6_TRANSPARENT` and binds. Environment-branched on
    /// the privilege like the v4 arm; as root the v6 listener binds `[::1]:0`
    /// and reads back a v6 local address.
    #[test]
    fn transparent_listener_v6_requires_privilege_or_succeeds_as_root() {
        let listen: SocketAddr = "[::1]:0".parse().unwrap();
        let result = make_transparent_listener(listen);
        if unsafe { libc::geteuid() } == 0 {
            let l = result.expect("TPROXY v6 listener should be created as root");
            let addr = l.local_addr().expect("reads back local_addr");
            assert!(addr.is_ipv6(), "listener bound a v6 address: {addr}");
        } else {
            let err = result.expect_err("missing privilege should error explicitly");
            assert!(
                err.to_string().contains("CAP_NET_ADMIN"),
                "error must name the privilege: {err}"
            );
        }
    }

    /// Dual-family coexistence: a v4 `0.0.0.0:port` wildcard listener and a v6
    /// `[::]:port` twin must bind the same port without EADDRINUSE — the
    /// `IPV6_V6ONLY` pin makes this work on a dual-stack host
    /// (`net.ipv6.bindv6only=0`). Environment-branched: as root both listeners
    /// come up on the same explicit port; without privilege both refuse.
    #[test]
    fn dual_family_listeners_share_port_via_v6only() {
        let port: u16 = if unsafe { libc::geteuid() } == 0 {
            // Pick a fixed high port; bind v4 first, then v6 must coexist.
            39491
        } else {
            0
        };
        let v4: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
        let v6: SocketAddr = format!("[::]:{port}").parse().unwrap();
        let r4 = make_transparent_listener(v4);
        let r6 = make_transparent_listener(v6);
        if unsafe { libc::geteuid() } == 0 {
            let _l4 = r4.expect("v4 listener should bind as root");
            let l6 = r6.expect("v6 twin must coexist on the same port (IPV6_V6ONLY)");
            assert!(l6.local_addr().unwrap().is_ipv6());
        } else {
            assert!(r4.is_err() && r6.is_err(), "both refuse without privilege");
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
        let rules = plan_tproxy_rules(listen, &[443], 100, false);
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

    /// RIL-041 UDP application face: `udp = true` mirrors every mangle rule
    /// with `-p udp` (label suffix `-udp`); the ip rule/route steps stay
    /// singletons (protocol-independent escape face).
    #[test]
    fn tproxy_udp_plan_mirrors_mangle_rules() {
        let listen: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        let rules = plan_tproxy_rules(listen, &[443, 53], 100, true);
        // 2 ports x 2 protos mangle + rule + route
        let mangle: Vec<_> = rules
            .iter()
            .filter(|r| r.label.starts_with("tproxy:mangle"))
            .collect();
        assert_eq!(mangle.len(), 4, "tcp+udp mirror per port");
        // proto-major order: all tcp rules, then all udp mirrors
        assert_eq!(mangle[0].label, "tproxy:mangle:443");
        assert_eq!(mangle[1].label, "tproxy:mangle:53");
        assert_eq!(mangle[2].label, "tproxy:mangle-udp:443");
        assert_eq!(mangle[3].label, "tproxy:mangle-udp:53");
        for m in &mangle {
            assert!(m.apply.iter().any(|a| a == "-p"));
        }
        let udp_rule = mangle
            .iter()
            .find(|r| r.label.ends_with("-udp:443"))
            .unwrap();
        let ppos = udp_rule.apply.iter().position(|i| i == "-p").unwrap();
        assert_eq!(udp_rule.apply[ppos + 1], "udp", "mirror rule is -p udp");
        assert!(udp_rule.apply.iter().any(|a| a == "-m"));
        assert!(udp_rule.apply.iter().any(|a| a == "udp"));
        let tcp_rule = mangle
            .iter()
            .find(|r| r.label == "tproxy:mangle:443")
            .unwrap();
        let ppos = tcp_rule.apply.iter().position(|i| i == "-p").unwrap();
        assert_eq!(tcp_rule.apply[ppos + 1], "tcp");
        // escape steps singletons
        assert_eq!(rules.iter().filter(|r| r.label == "tproxy:rule").count(), 1);
        assert_eq!(
            rules.iter().filter(|r| r.label == "tproxy:route").count(),
            1
        );
        // all-ports face: udp mirror applies there too
        let all = plan_tproxy_rules(listen, &[], 100, true);
        assert!(all.iter().any(|r| r.label == "tproxy:mangle-udp:all"));
        // undo mirrors apply
        assert_eq!(
            udp_rule
                .undo
                .iter()
                .position(|i| i == "-p")
                .map(|i| udp_rule.undo[i + 1].as_str()),
            Some("udp")
        );
    }

    /// UDP writeback socket (RIL-041): loopback original destination binds
    /// without IP_TRANSPARENT (unit-test face); a datagram sent through the
    /// connected socket appears **from the original destination** (source
    /// spoofing face) and reads only receive the connected 4-tuple.
    #[test]
    fn udp_writeback_loopback_spoofs_source_and_reads_tuple() {
        let orig_dst: SocketAddr = "127.0.0.1:39443".parse().unwrap();
        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("client bind");
        let client = client_sock.local_addr().unwrap();
        let wb = make_udp_writeback(orig_dst, client).expect("loopback writeback binds");
        // Downlink writeback: appears from the original destination.
        wb.send(b"reply").expect("writeback send");
        let mut buf = [0u8; 64];
        let (n, src) = client_sock.recv_from(&mut buf).expect("client recv");
        assert_eq!(&buf[..n], b"reply");
        assert_eq!(
            src, orig_dst,
            "writeback must carry the original destination as source"
        );
        // Uplink steer: client -> original destination lands on the connected
        // writeback socket (4-tuple priority), not lost.
        client_sock
            .send_to(b"probe", orig_dst)
            .expect("client send");
        wb.set_nonblocking(false).unwrap();
        let (n, from) = wb
            .recv_from(&mut buf)
            .expect("writeback recv (steered uplink)");
        assert_eq!(&buf[..n], b"probe");
        assert_eq!(from, client);
    }

    /// recv_with_origdst on a plain (non-taken-over) socket: datagram is
    /// received, no cmsg present -> `orig_dst = None` (caller refuses by
    /// name).
    #[test]
    fn recv_with_origdst_plain_socket_yields_none_cmsg() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer bind");
        let addr = rx.local_addr().unwrap();
        peer.send_to(b"hello", addr).expect("send");
        rx.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 64];
        let mut control = [0u8; 256];
        let d = recv_with_origdst(&rx, &mut buf, &mut control).expect("recvmsg");
        assert_eq!(&buf[..d.len], b"hello");
        assert_eq!(d.from, peer.local_addr().unwrap());
        assert!(
            d.orig_dst.is_none(),
            "no IP_RECVORIGDSTADDR set -> no cmsg -> None"
        );
    }

    /// Transparent UDP takeover socket: without CAP_NET_ADMIN the
    /// IP_TRANSPARENT prerequisite is a named refusal (same discipline as
    /// the TCP listener); as root the socket binds (environment-branched —
    /// the old body only asserted the refusal and went red under root).
    #[test]
    fn transparent_udp_socket_requires_privilege_or_succeeds_as_root() {
        let v4: SocketAddr = "127.0.0.1:39444".parse().unwrap();
        let v6: SocketAddr = "[::1]:39444".parse().unwrap();
        let r4 = make_transparent_udp_socket(v4);
        let r6 = make_transparent_udp_socket(v6);
        if unsafe { libc::geteuid() } == 0 {
            let s4 = r4.expect("v4 UDP transparent socket should bind as root");
            assert!(s4.local_addr().is_ok());
            let s6 = r6.expect("v6 UDP transparent socket should bind as root");
            assert!(s6.local_addr().unwrap().is_ipv6());
        } else {
            let err = r4.expect_err("non-root: IP_TRANSPARENT refused by name");
            let msg = err.to_string();
            assert!(
                msg.contains("IP_TRANSPARENT") || err.kind() == io::ErrorKind::PermissionDenied,
                "named refusal expected, got: {msg}"
            );
            // The v6 twin shares the transparent prerequisite (IPV6_TRANSPARENT):
            // the refusal shape is family-independent (same privilege gate).
            let err6 = r6.expect_err("non-root: IPV6_TRANSPARENT refused by name");
            assert!(
                err6.to_string().contains("transparent")
                    || err6.kind() == io::ErrorKind::PermissionDenied,
                "v6 named refusal expected, got: {err6}"
            );
        }
    }

    /// recv_with_origdst parses an AF_INET6 from-address (the v6 twin of the
    /// plain-socket arm; a v6-capable takeover face receives v6 client
    /// datagrams whose msg_name is a sockaddr_in6). No cmsg on a plain
    /// socket -> orig_dst None, same as v4.
    #[test]
    fn recv_with_origdst_parses_v6_from_address() {
        let rx = std::net::UdpSocket::bind("[::1]:0").expect("v6 bind");
        let peer = std::net::UdpSocket::bind("[::1]:0").expect("v6 peer bind");
        let addr = rx.local_addr().unwrap();
        peer.send_to(b"hello6", addr).expect("send");
        rx.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 64];
        let mut control = [0u8; 256];
        let d = recv_with_origdst(&rx, &mut buf, &mut control).expect("recvmsg");
        assert_eq!(&buf[..d.len], b"hello6");
        assert_eq!(d.from, peer.local_addr().unwrap(), "v6 from-address parsed");
        assert!(d.orig_dst.is_none(), "no cmsg -> orig_dst None (v6 arm)");
    }

    /// The v6 writeback twin on loopback: binds the v6 original destination,
    /// connects the v6 client, downlink datagrams carry the spoofed v6
    /// source (loopback needs no IPV6_TRANSPARENT, same as v4).
    #[test]
    fn udp_writeback_v6_loopback_spoofs_source() {
        let client = std::net::UdpSocket::bind("[::1]:0").expect("client bind");
        let client_addr = client.local_addr().unwrap();
        let orig_dst: std::net::SocketAddr = "[::1]:39446".parse().unwrap();
        let wb = make_udp_writeback(orig_dst, client_addr).expect("v6 writeback bind");
        client.connect(orig_dst).expect("client connect");
        wb.send(b"pong6").expect("writeback send");
        let mut buf = [0u8; 64];
        let (n, src) = client.recv_from(&mut buf).expect("client recv");
        assert_eq!(&buf[..n], b"pong6");
        assert_eq!(
            src, orig_dst,
            "spoofed v6 source = the original destination"
        );
    }

    /// Mixed-family (client, orig_dst) pairs are refused by name — tproxy
    /// steers per family, so a flow is always same-family end to end.
    #[test]
    fn udp_writeback_refuses_mixed_family_pair() {
        let err = make_udp_writeback(
            "[::1]:39446".parse().unwrap(),
            "127.0.0.1:39000".parse().unwrap(),
        )
        .expect_err("mixed family refused");
        assert!(
            err.to_string().contains("same-family"),
            "named refusal expected, got: {err}"
        );
    }
}
