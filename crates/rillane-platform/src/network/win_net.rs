//! Windows real-machine IO plane (RIL-033): all decisions live in
//! win_takeover.rs (OS-free, deterministically regressed on the Linux
//! verification seat) — this module only does four things: process
//! execution, delegating to parsers after reading real machine text, the
//! bypass bind primitive, and taking the OS-authoritative interface If
//! index.
//!
//! **Real-machine runtime evidence (RIL-033 machine batch, 2026-11-21
//! imac)**: `examples/win_probe.rs` ran for real — the Wintun adapter came
//! up, real application traffic (ping.exe / curl.exe) entered the data
//! plane through the capture ring, and the bypass bind primitive, failure
//! compensation, and idempotent cleanup were all exercised; evidence in
//! `docs/acceptance-evidence/ril-033-windows-takeover.md`.
//! This module's runtime status = has run on real Windows hardware (not
//! merely cross-compile checked).
//!
//! Boundaries (honest notes):
//! - wireguard-nt sessions (the kernel encrypted-tunnel surface) are not
//!   here — for the selection facts and alternatives see the win_tun.rs
//!   module header;
//! - DNS hijack undo = source=dhcp (restores the DHCP resolvers); the
//!   verbatim pre-takeover static configuration snapshot belongs to the
//!   recovery plane (same boundary as Linux).

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result};

use super::win_takeover::{
    parse_netsh_dnsservers, parse_netsh_ipv4_interfaces, parse_netsh_ipv6_addresses,
    parse_route_print_ipv4, parse_route_print_ipv6, WinNetSnapshot, WinStepExecutor,
};

/// Real-machine step executor: argv[0] = route.exe / netsh.exe (the
/// System32 prefix need not be explicit — CreateProcess resolves via the
/// system path); a non-zero exit → stderr text into an io::Error (this is
/// exactly the shape win_takeover's eexist/missing text predicates
/// consume).
pub fn win_step_executor() -> WinStepExecutor {
    Arc::new(|argv: &[String]| {
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .map_err(|e| io::Error::other(format!("{} failed to start: {e}", argv[0])))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // route.exe writes errors to stdout, netsh to stderr — both are
        // concatenated into a single text the predicates can consume
        // (non-zero exit means failure, the text only serves idempotence
        // classification)
        Err(io::Error::other(format!(
            "{} exit {:?}: {}{}",
            argv[0],
            output.status.code(),
            stderr.trim(),
            stdout.trim()
        )))
    })
}

/// Read a real-machine network snapshot: `route print -4` →
/// parse_route_print_ipv4, `netsh interface ip show dnsservers` →
/// parse_netsh_dnsservers (decisions and fault tolerance live entirely in
/// the parsers — this function only fetches the text).
pub fn read_net_snapshot() -> Result<WinNetSnapshot> {
    let out = |argv: &[&str]| -> Result<String> {
        let o = Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .with_context(|| format!("{} failed to start", argv[0]))?;
        if !o.status.success() {
            anyhow::bail!(
                "{} exit {:?}: {}",
                argv[0],
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let v4 = parse_route_print_ipv4(&out(&["route", "print", "-4"])?);
    let v6_routes = parse_route_print_ipv6(&out(&["route", "print", "-6"])?);
    let v6_addrs =
        parse_netsh_ipv6_addresses(&out(&["netsh", "interface", "ipv6", "show", "addresses"])?);
    let dns = parse_netsh_dnsservers(&out(&["netsh", "interface", "ip", "show", "dnsservers"])?);
    Ok(WinNetSnapshot {
        default_routes: v4,
        default_routes_v6: v6_routes,
        v6_if_addresses: v6_addrs,
        dns_servers: dns,
    })
}

/// Adapter If index (**OS-authoritative criterion**): looked up by
/// adapter name from `netsh interface ipv4 show interfaces`. Why not trust
/// `WintunGetAdapterLUID` — proven on the RIL-033 imac real machine
/// (2026-11-21 11:03): the If index bits of a freshly created Wintun
/// adapter's LUID can be 0, taking the low 24 bits directly yields a
/// non-routable index, and `route add … if 0` reports "The specified
/// interface does not exist"; netsh's criterion is the TCP/IP stack's
/// real index. Callers fall back to the LUID-derived value.
pub fn adapter_if_index(name: &str) -> Option<u32> {
    let o = Command::new("netsh")
        .args(["interface", "ipv4", "show", "interfaces"])
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    parse_netsh_ipv4_interfaces(&String::from_utf8_lossy(&o.stdout))
        .into_iter()
        .find(|i| i.name == name)
        .map(|i| i.if_index)
}

/// Bypass bind primitive (the surface proven on imac in RIL-032): an
/// outbound UDP socket explicitly bound to the physical NIC IP → stays
/// pinned to the physical NIC for the same target, not captured by the
/// TUN. bind_ip comes from [`WinNetSnapshot::escape_bind_ip`]; port 0 =
/// system-assigned (the socket lifetime is held by the caller).
pub fn bind_escape_udp(bind_ip: std::net::IpAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind((bind_ip, 0))
}

/// TCP bypass dialing (socket2 surface wired in the RIL-033 machine
/// batch): bind the physical NIC IP first, then connect — std
/// `TcpStream` has no direct "bind before connect" interface, so use the
/// socket2 primitive. All TCP egress for proxy dialing / DNS upstream
/// goes through here, preventing it from being pulled into the TUN route
/// and looping (the primitive form of the RIL-032 dual-connection control
/// experiment).
pub fn connect_escape_tcp(bind_ip: IpAddr, remote: SocketAddr) -> io::Result<TcpStream> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(remote),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_nonblocking(false)?;
    socket.bind(&socket2::SockAddr::from(SocketAddr::new(bind_ip, 0)))?;
    socket.connect(&socket2::SockAddr::from(remote))?;
    Ok(socket.into())
}
