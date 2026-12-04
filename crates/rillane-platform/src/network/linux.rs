//! Linux TUN real implementation (tun-dataplane.md §1)
//!
//! T1 (device lifecycle and read/write, §1.1/§1.2):
//! - `create_interface` = open `/dev/net/tun` (E1/E2 error messages) ->
//!   TUNSETIFF (`IFF_TUN | IFF_NO_PI`, pure IP packets with no 4-byte prefix,
//!   E3/E4 error mapping) -> TUNGETIFF reads back the actual name (None ->
//!   kernel assigns `tun%d`) -> non-blocking + `AsyncFd`;
//! - destroy = drop fd (the kernel reclaims the interface, E16 idempotent);
//! - `up`/`down`/`configure_ip` go through `ip` command subprocesses (§1.3
//!   shell-out, construction/execution separated); `configure_routing`
//!   delegates to `LinuxRouteManager` (T2);
//! - `read_packet`/`write_packet` = AsyncFd readiness loop + MTU buffer +
//!   `PacketInfo` integration (E9 bad packets dropped and counted without
//!   breaking the stream; E8 real errors propagate).
//!
//! T2 (system routing) lives in the same file's `LinuxRouteManager`:
//! MVP = main-table explicit-route include semantics (§1.3); `AppliedStep`
//! records executed steps for reverse-order undo.

#[cfg(test)]
use std::sync::Arc;
use std::{
    fmt, fs, io,
    net::{IpAddr, Ipv4Addr},
    os::fd::{AsRawFd, OwnedFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::SystemTime,
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use nix::{errno::Errno, libc};
use tokio::{io::unix::AsyncFd, process::Command};
use tracing::debug;

use super::route::{
    parse_cidr, RouteDestination, RouteManager, RouteMonitor, RouteRule, RouteStats, RoutingConfig,
};
use super::tun::{InterfaceStats, PacketInfo, PacketType, TunConfig, TunProvider};

// TUN ioctl (§1.1: libc definitions mirror the kernel tun.h - TUNSETIFF =
// _IOW('T', 202, int))
// ohos (musl-family libc): libc::ioctl's request parameter is c_int
// (nix::sys::ioctl::ioctl_num_type is always c_ulong on linux, and both nix
// generations lack an ohos face) - the `_bad` macros' `as c_ulong` conversion
// structurally conflicts with the target libc signature, so the ohos face
// hand-writes same-shaped wrappers (-1 to Errno, same semantics as nix
// convert_ioctl_res)
#[cfg(target_env = "ohos")]
unsafe fn convert_ioctl_res(res: libc::c_int) -> nix::Result<libc::c_int> {
    if res == -1 {
        Err(Errno::last())
    } else {
        Ok(res)
    }
}

#[cfg(target_env = "ohos")]
pub unsafe fn tun_set_iff(fd: libc::c_int, data: *const libc::ifreq) -> nix::Result<libc::c_int> {
    convert_ioctl_res(unsafe { libc::ioctl(fd, libc::TUNSETIFF as libc::c_int, data) })
}

#[cfg(target_env = "ohos")]
pub unsafe fn tun_get_iff(fd: libc::c_int, data: *mut libc::ifreq) -> nix::Result<libc::c_int> {
    convert_ioctl_res(unsafe { libc::ioctl(fd, libc::TUNGETIFF as libc::c_int, data) })
}

#[cfg(not(target_env = "ohos"))]
nix::ioctl_write_ptr_bad!(tun_set_iff, libc::TUNSETIFF, libc::ifreq);
#[cfg(not(target_env = "ohos"))]
nix::ioctl_read_bad!(tun_get_iff, libc::TUNGETIFF, libc::ifreq);

/// Builds a TUNSETIFF request: ifr_name from the given name (empty name =
/// kernel assigns tun%d), flags fixed to `IFF_TUN | IFF_NO_PI` (§6-4: TAP is
/// deferred to V2)
fn build_iff_request(name: &str) -> Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(anyhow!(
            "TUN interface name {:?} too long (>= {} bytes, E4 early interception)",
            name,
            libc::IFNAMSIZ
        ));
    }
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in name.bytes().enumerate() {
        req.ifr_name[i] = b as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    Ok(req)
}

/// Reads the interface name back from an ifreq (filled in by the kernel after
/// TUNGETIFF)
fn ifreq_name(req: &libc::ifreq) -> String {
    let raw: Vec<u8> = req
        .ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&raw).into_owned()
}

/// IPv4 dotted netmask -> prefix length (the CIDR half of `ip addr replace`)
fn netmask_prefix(netmask: Ipv4Addr) -> u8 {
    u32::from(netmask).leading_ones() as u8
}

/// §4.1: `ip` command construction and execution are separated - the
/// constructors below only assemble argv (including the program name) and do
/// not execute; execution goes through [`run_ip`] uniformly (E6/E7 semantics)
fn ip_argv_link_up(name: &str, mtu: u16) -> Vec<String> {
    vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        "dev".into(),
        name.into(),
        "up".into(),
        "mtu".into(),
        mtu.to_string(),
    ]
}

fn ip_argv_link_down(name: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        "dev".into(),
        name.into(),
        "down".into(),
    ]
}

fn ip_argv_addr_replace(cidr: &str, name: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "addr".into(),
        "replace".into(),
        cidr.into(),
        "dev".into(),
        name.into(),
    ]
}

/// Runs the `ip` subprocess (§1.3 shell-out)
///
/// - E6: command missing -> attach an iproute2/busybox hint;
/// - E7: nonzero exit -> propagate with stdout/stderr, information needed for
///   undo (startup failures are never silent).
async fn run_ip(argv: &[String]) -> Result<()> {
    let (prog, args) = argv
        .split_first()
        .ok_or_else(|| anyhow!("ip argv is empty (constructor defect)"))?;
    let out = Command::new(prog)
        .args(args)
        .output()
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                anyhow!("ip command unavailable (E6) - needs iproute2 or busybox ip: {e}")
            }
            _ => anyhow!("failed to run ip: {e}"),
        })?;
    if !out.status.success() {
        return Err(anyhow!(
            "ip {} failed ({}, E7): {}",
            args.join(" "),
            out.status,
            [
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ]
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
        ));
    }
    Ok(())
}

/// `ip route replace <cidr> dev <iface> metric <metric>` constructor
fn ip_argv_route_replace(cidr: &str, iface: &str, metric: u32) -> Vec<String> {
    vec![
        "ip".into(),
        "route".into(),
        "replace".into(),
        cidr.into(),
        "dev".into(),
        iface.into(),
        "metric".into(),
        metric.to_string(),
    ]
}

/// `ip route del <cidr> dev <iface>` constructor (for undo)
fn ip_argv_route_del(cidr: &str, iface: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "route".into(),
        "del".into(),
        cidr.into(),
        "dev".into(),
        iface.into(),
    ]
}

/// `ip addr del <cidr> dev <iface>` constructor (for undo)
fn ip_argv_addr_del(cidr: &str, iface: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "addr".into(),
        "del".into(),
        cidr.into(),
        "dev".into(),
        iface.into(),
    ]
}

/// `ip link set <iface> down` constructor (for undo)
fn ip_argv_link_down_name(iface: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        iface.into(),
        "down".into(),
    ]
}

/// Opens `/dev/net/tun` (E1/E2 error messages)
fn open_tun_file() -> Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => anyhow!(
                "failed to open /dev/net/tun (ENOENT, E1) - needs modprobe tun; containers must map the device node: {e}"
            ),
            io::ErrorKind::PermissionDenied => anyhow!(
                "failed to open /dev/net/tun (EPERM/EACCES, E2) - needs CAP_NET_ADMIN (root/capabilities): {e}"
            ),
            _ => anyhow!("failed to open /dev/net/tun: {e}"),
        })
}

/// TUNSETIFF errno mapping (E2/E3/E4)
fn map_tunsetiff_err(name: &str, e: Errno) -> anyhow::Error {
    match e {
        Errno::EEXIST => {
            anyhow!("TUNSETIFF EEXIST - interface name {name:?} already in use (config.name forced-name conflict, E3): {e}")
        }
        Errno::EPERM | Errno::EACCES => {
            anyhow!(
                "TUNSETIFF {e} - needs CAP_NET_ADMIN (root/capabilities, E2): interface {name:?}"
            )
        }
        Errno::EINVAL => anyhow!(
            "TUNSETIFF EINVAL - flags={:#x} (IFF_TUN|IFF_NO_PI) invalid (program defect, E4): {e}",
            libc::IFF_TUN | libc::IFF_NO_PI
        ),
        _ => anyhow!("TUNSETIFF failed: {e}"),
    }
}

/// TUN packet parsing (§1.1 IFF_NO_PI: pure IP packet, no Ethernet header, no
/// 4-byte PI prefix) - determine the version directly from the first nibble,
/// then go through `PacketInfo::parse_ip_header`; do not reuse
/// `parse_packet_info`'s Ethernet guessing (TUN input has no ethertype, and
/// misjudging would treat the first two bytes of the src IP as an ethertype)
fn parse_tun_packet(data: &[u8]) -> Result<PacketInfo> {
    if data.is_empty() {
        return Err(anyhow!("empty packet"));
    }
    let version = (data[0] >> 4) & 0x0F;
    let mut info = PacketInfo::new(PacketType::from_ip_version(version), data.len());
    info.parse_ip_header(data)?;
    Ok(info)
}

/// Linux TUN device provider (tun-dataplane.md §1.1/§1.2)
///
/// Single fd (IFF_MULTI_QUEUE is deferred to V2); `fd = None` means the device
/// has not been created yet; `name` is read back by TUNGETIFF in
/// `create_interface` (the kernel assigns tun%d).
pub struct LinuxTunProvider {
    config: TunConfig,
    fd: Option<AsyncFd<OwnedFd>>,
    name: String,
    up: bool,
    stats: InterfaceStats,
}

impl fmt::Debug for LinuxTunProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // AsyncFd does not promise Debug; fd is rendered only as open/closed
        // state
        f.debug_struct("LinuxTunProvider")
            .field("name", &self.name)
            .field("fd_open", &self.fd.is_some())
            .field("up", &self.up)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl LinuxTunProvider {
    /// Creates the provider (does not touch the device; device open/attach
    /// happens in [`Self::create_interface`])
    pub fn new(config: TunConfig) -> Self {
        Self {
            name: config.name.clone().unwrap_or_default(),
            fd: None,
            config,
            up: false,
            stats: InterfaceStats::default(),
        }
    }

    fn ensure_created(&self) -> Result<()> {
        if self.fd.is_some() {
            Ok(())
        } else {
            Err(anyhow!(
                "TUN device not created - call create_interface first (interface {:?})",
                self.config.name
            ))
        }
    }
}

#[async_trait]
impl TunProvider for LinuxTunProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn config(&self) -> &TunConfig {
        &self.config
    }

    fn is_up(&self) -> bool {
        self.up
    }

    fn mtu(&self) -> u16 {
        self.config.mtu
    }

    fn stats(&self) -> InterfaceStats {
        self.stats.clone()
    }

    async fn create_interface(&mut self) -> Result<()> {
        if self.fd.is_some() {
            return Ok(()); // idempotent (same criterion as E16)
        }

        let file = open_tun_file()?;
        let requested = self.config.name.clone().unwrap_or_default();
        let req = build_iff_request(&requested)?;
        unsafe { tun_set_iff(file.as_raw_fd(), &req) }
            .map_err(|e| map_tunsetiff_err(&requested, e))?;

        // The kernel is the single source of truth for the name: TUNGETIFF
        // readback (None -> tun%d assigned name)
        let mut back = build_iff_request("")?;
        unsafe { tun_get_iff(file.as_raw_fd(), &mut back) }
            .map_err(|e| anyhow!("TUNGETIFF interface-name readback failed: {e}"))?;
        self.name = ifreq_name(&back);
        if self.name.is_empty() {
            return Err(anyhow!(
                "TUNGETIFF read back an empty interface name - kernel state anomaly"
            ));
        }

        // Non-blocking (required by AsyncFd readiness semantics, §1.1)
        nix::fcntl::fcntl(
            file.as_raw_fd(),
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .map_err(|e| anyhow!("failed to set O_NONBLOCK: {e}"))?;

        // File -> OwnedFd ownership handoff (immediately held by AsyncFd, no
        // leak)
        let owned: OwnedFd = file.into();
        // SAFETY: `owned` is the TUN fd just exclusively converted from
        // `file`, not registered by any other AsyncFd, no aliases (the I/O
        // safety contract holds); `AsyncFd::new` was deprecated for lacking
        // this guarantee (tokio#8587), so we migrate via `register` with an
        // explicit contract comment.
        self.fd = Some(
            unsafe { AsyncFd::register(owned) }
                .map_err(io::Error::from)
                .context("failed to register AsyncFd")?,
        );
        debug!(target: "rillane::tun", name = %self.name, mtu = self.config.mtu, "Linux TUN device created");
        Ok(())
    }

    async fn destroy_interface(&mut self) -> Result<()> {
        if self.fd.take().is_some() {
            // drop fd = kernel reclaims the interface (E16 idempotent)
            debug!(target: "rillane::tun", name = %self.name, "Linux TUN device destroyed");
        }
        self.up = false;
        Ok(())
    }

    async fn up_interface(&mut self) -> Result<()> {
        self.ensure_created()?;
        // up and MTU in one command (both idempotent, §1.3); MTU from
        // TunConfig.mtu (§1.1)
        run_ip(&ip_argv_link_up(&self.name, self.config.mtu)).await?;
        self.up = true;
        Ok(())
    }

    async fn down_interface(&mut self) -> Result<()> {
        if self.fd.is_none() {
            return Ok(()); // idempotent (E16)
        }
        run_ip(&ip_argv_link_down(&self.name)).await?;
        self.up = false;
        Ok(())
    }

    async fn configure_ip(&mut self) -> Result<()> {
        self.ensure_created()?;
        // Netmask defaults to /32 (single-host assumption; TunConfig::validate
        // already WARNs on incomplete config); ipv4_gateway is not consumed
        // here - default-route/gateway takeover belongs to P1-3 (§6-3)
        let mut configured = false;
        if let Some(v4) = self.config.ipv4_addr {
            let prefix = self.config.ipv4_netmask.map(netmask_prefix).unwrap_or(32);
            run_ip(&ip_argv_addr_replace(&format!("{v4}/{prefix}"), &self.name)).await?;
            configured = true;
        }
        if let Some(v6) = self.config.ipv6_addr {
            let prefix = self.config.ipv6_prefix_len.unwrap_or(128);
            run_ip(&ip_argv_addr_replace(&format!("{v6}/{prefix}"), &self.name)).await?;
            configured = true;
        }
        if !configured {
            debug!(target: "rillane::tun", name = %self.name, "no address to configure, passing through");
        }
        Ok(())
    }

    async fn configure_routing(&mut self) -> Result<()> {
        // Delegation point = LinuxRouteManager (TunIngress owns device+routes,
        // §2.6/§6-7); the real routing implementation lands in T2
        Err(anyhow!(
            "configure_routing delegates to LinuxRouteManager - routing lands in T2 (tun-dataplane.md §1.3)"
        ))
    }

    async fn configure_dns(&mut self) -> Result<()> {
        // MVP passthrough: TunConfig.dns_servers is only recorded; DNS
        // hijacking belongs to P2-8
        Ok(())
    }

    async fn read_packet(&mut self) -> Result<(Bytes, PacketInfo)> {
        let mtu = self.config.mtu as usize;
        let fd = self
            .fd
            .as_mut()
            .ok_or_else(|| anyhow!("TUN device not created - call create_interface first"))?;
        loop {
            let mut guard = fd.readable().await?;
            let mut buf = vec![0u8; mtu];
            let attempt = guard.try_io(|inner| {
                let raw = inner.get_ref().as_raw_fd();
                match nix::unistd::read(raw, &mut buf) {
                    Ok(n) => Ok(n),
                    Err(Errno::EAGAIN) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                    Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
                }
            });
            let n = match attempt {
                Ok(Ok(0)) => continue, // 0 bytes is not a packet, keep waiting for readiness
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    self.stats.receive_errors += 1;
                    // E8: device closed/abnormal -> propagate the error (the
                    // ingress runtime terminates by semantics)
                    return Err(anyhow!(e).context("TUN packet read failed (E8)"));
                }
                Err(_would_block) => continue, // readiness cleared, go back to readable().await
            };
            buf.truncate(n);

            // PacketInfo integration (E9: bad packets dropped + counted,
            // without breaking the read stream)
            let info = match parse_tun_packet(&buf) {
                Ok(info) => info,
                Err(e) => {
                    self.stats.receive_errors += 1;
                    debug!(target: "rillane::tun", error = %e, "TUN packet parse failed, dropped (E9)");
                    continue;
                }
            };
            self.stats.packets_received += 1;
            self.stats.bytes_received += n as u64;
            return Ok((Bytes::from(buf), info));
        }
    }

    async fn write_packet(&mut self, packet: Bytes) -> Result<()> {
        let fd = self
            .fd
            .as_mut()
            .ok_or_else(|| anyhow!("TUN device not created - call create_interface first"))?;
        loop {
            let mut guard = fd.writable().await?;
            let attempt =
                guard.try_io(
                    |inner| match nix::unistd::write(inner.get_ref(), packet.as_ref()) {
                        Ok(n) => Ok(n),
                        Err(Errno::EAGAIN) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                        Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
                    },
                );
            match attempt {
                Ok(Ok(n)) if n == packet.len() => {
                    self.stats.packets_sent += 1;
                    self.stats.bytes_sent += n as u64;
                    return Ok(());
                }
                Ok(Ok(n)) => {
                    // TUN packets face writes; a partial write should not
                    // happen - defensive error (counted in send_errors)
                    self.stats.send_errors += 1;
                    return Err(anyhow!("TUN partial write {n}/{} bytes", packet.len()));
                }
                Ok(Err(e)) => {
                    self.stats.send_errors += 1;
                    return Err(anyhow!(e).context("TUN packet write failed"));
                }
                Err(_would_block) => continue,
            }
        }
    }
}

/// fwmark escape table number (networking.md §2 half ②: rillane's own
/// outbound SO_MARK escape to avoid include self-loops) - fixed at 100 (the
/// user-defined table range, avoiding the local/main/default system-reserved
/// tables 255/254/253); paired with the `ip rule fwmark` rule, undo deletes in
/// reverse order
const ESCAPE_TABLE: u32 = 100;

/// Pinned policy-rule priority for the `ip rule fwmark <mark> table
/// <ESCAPE_TABLE>` face. Same value and rationale as
/// `transparent::TPROXY_RULE_PRIO` (shared home keeps the two faces from drifting):
/// without a priority `ip rule add` auto-assigns a fresh one per call, so a
/// respawn re-adds a duplicate instead of hitting the kernel's identical-rule
/// EEXIST (verified on this kernel in an isolated netns: no-prio duplicates
/// succeed silently, a pinned-prio re-add returns `File exists`); a pinned `del`
/// also removes exactly this rule, never another program's same-fwmark rule.
/// The two faces share the priority but never the spec (different fwmark), so
/// their pinned re-adds cannot collide.
pub(super) const FWMARK_RULE_PRIO: u32 = super::transparent::TPROXY_RULE_PRIO;
// Stay clear of the system-reserved main priority (32766) so the pinned rule is
// actually consulted; a compile-time guard keeps the bound honest.
const _: () = assert!(
    FWMARK_RULE_PRIO < 32766,
    "FWMARK_RULE_PRIO must stay below the main rule priority 32766"
);

/// Parses the first line of `ip route show default table main` output into the
/// escape-table default-route template (the part after `default `, e.g.
/// `via 192.168.1.1 dev eth0 proto dhcp`); no default route (empty / not a
/// default line / blank only) -> None (the escape table has no exit, skip the
/// escape face). probe and unit tests share this pure function to avoid
/// parsing-criteria drift
fn parse_escape_route_template(text: &str) -> Option<&str> {
    text.lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("default "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Executed configuration steps - the source of truth for apply's reverse-order
/// undo and clear_routing (tun-dataplane.md §1.3: ip addr/link/route replace
/// are all idempotent; undo uses the corresponding del/down)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppliedStep {
    /// Address configured on the interface by `ip addr replace`
    AddrReplaced { interface: String, cidr: String },
    /// Interface brought up by `ip link set up`
    LinkUp { interface: String },
    /// Route installed into the main table by `ip route replace`
    RouteReplaced {
        cidr: String,
        interface: String,
        metric: u32,
    },
    /// `ip rule add fwmark <mark> table <escape> prio <prio>` (pinned priority
    /// makes the re-add hit EEXIST, which is tolerated = idempotent; iproute2 has
    /// no rule replace, a repeated add reporting File exists is considered in
    /// effect; `prio` is kept in the step so undo deletes exactly this rule)
    FwmarkRule { mark: u32, table: u32, prio: u32 },
    /// `ip route replace default <via_dev> table <escape>` (escape table's
    /// default route, with via_dev taken from the main table's first default
    /// route - marked packets need an exit in the escape table or they are
    /// dropped)
    EscapeRoute { table: u32, via_dev: String },
}

impl AppliedStep {
    /// Forward execution argv (shared by apply execution and REST/CLI step
    /// rendering - the planner only builds steps, and argv is reconstructed
    /// from the step to guarantee "plan = execute" with no second construction
    /// path)
    pub fn argv(&self) -> Vec<String> {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => ip_argv_addr_replace(cidr, interface),
            AppliedStep::LinkUp { interface } => vec![
                "ip".into(),
                "link".into(),
                "set".into(),
                "dev".into(),
                interface.clone(),
                "up".into(),
            ],
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => ip_argv_route_replace(cidr, interface, *metric),
            AppliedStep::FwmarkRule { mark, table, prio } => vec![
                "ip".into(),
                "rule".into(),
                "add".into(),
                "fwmark".into(),
                mark.to_string(),
                "table".into(),
                table.to_string(),
                "prio".into(),
                prio.to_string(),
            ],
            AppliedStep::EscapeRoute { table, via_dev } => vec![
                "ip".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                via_dev.clone(),
                "table".into(),
                table.to_string(),
            ],
        }
    }

    /// Reverse-order undo argv (shared by clear and mid-apply rollback -
    /// del/down)
    pub fn undo_argv(&self) -> Vec<String> {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => ip_argv_addr_del(cidr, interface),
            AppliedStep::LinkUp { interface } => ip_argv_link_down_name(interface),
            AppliedStep::RouteReplaced {
                cidr, interface, ..
            } => ip_argv_route_del(cidr, interface),
            AppliedStep::FwmarkRule { mark, table, prio } => vec![
                "ip".into(),
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                mark.to_string(),
                "table".into(),
                table.to_string(),
                "prio".into(),
                prio.to_string(),
            ],
            AppliedStep::EscapeRoute { table, .. } => vec![
                "ip".into(),
                "route".into(),
                "del".into(),
                "default".into(),
                "table".into(),
                table.to_string(),
            ],
        }
    }

    /// Whether EEXIST counts as success (only `ip rule add` - iproute2 has no
    /// rule replace, a repeated add reporting File exists means the rule is
    /// already in effect, idempotent semantics; false for all other steps)
    pub fn eexist_ok(&self) -> bool {
        matches!(self, AppliedStep::FwmarkRule { .. })
    }
}

impl fmt::Display for AppliedStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => {
                write!(f, "AddrReplaced({cidr} dev {interface})")
            }
            AppliedStep::LinkUp { interface } => write!(f, "LinkUp({interface})"),
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => write!(f, "RouteReplaced({cidr} dev {interface} metric {metric})"),
            AppliedStep::FwmarkRule { mark, table, prio } => {
                write!(f, "FwmarkRule(fwmark {mark:#x} table {table} prio {prio})")
            }
            AppliedStep::EscapeRoute { table, via_dev } => {
                write!(f, "EscapeRoute(default {via_dev} table {table})")
            }
        }
    }
}

/// E10 criterion (network-route.md §6): TunIngress is not running / has exited
/// (interface not created)
pub const E10_TUN_DISABLED: &str = "TUN not enabled (check network config and logs)";

/// apply outcome (network-route.md §2.3): with dry_run=true, executed and
/// rolled_back are empty
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub planned: Vec<AppliedStep>,
    pub executed: Vec<AppliedStep>,
    pub rolled_back: Vec<AppliedStep>,
}

/// Typed apply failure (§6 E7) - the control-plane error response must carry
/// both the error text and the steps already rolled back in reverse order
/// (anyhow cannot hold a structured payload; endpoints consume this shape)
#[derive(Debug)]
pub struct ApplyFailure {
    pub error: anyhow::Error,
    pub rolled_back: Vec<AppliedStep>,
}

/// Booked step (step + record time - the source of the status response's at
/// field)
#[derive(Debug, Clone)]
pub struct AppliedRecord {
    pub step: AppliedStep,
    pub at: SystemTime,
}

/// Route-plane status snapshot (§2.3; sync read without holding the write lock)
#[derive(Debug, Clone)]
pub struct RouteStatus {
    pub device: Option<String>,
    pub mtu: Option<u16>,
    pub up: bool,
    pub applied: Vec<AppliedRecord>,
}

/// Compute the auto-bypass set (§2.7):
/// - resolved addresses of the egress server/endpoint
/// - mesh listen_address and registered peer addresses
/// - control.api_bind
/// - the tun's own network (TunConfig.ipv4_addr/ipv6_addr + prefix)
///
/// These prefixes are **not written** into include routes and go into the
/// in-process fallback list.
fn compute_auto_bypass(
    _routing_config: &RoutingConfig,
    tun_config: Option<&TunConfig>,
) -> Vec<RouteDestination> {
    let mut bypass = Vec::new();

    // Note: private/loopback/multicast default bypass is not in this set -
    // those are carried by BypassRule::matches (default_bypass_rules) of packet
    // loop ②; this set only collects the §2.7 explicit prefixes "not written
    // into include routes" (tun network + runtime-injected extra).

    // The tun's own network (if an address is configured)
    if let Some(tun) = tun_config {
        if let Some(v4) = tun.ipv4_addr {
            if let Some(netmask) = tun.ipv4_netmask {
                let prefix = u32::from(netmask).leading_ones() as u8;
                bypass.push(RouteDestination::Ipv4Network {
                    network: v4,
                    prefix,
                });
            }
        }
        if let Some(v6) = tun.ipv6_addr {
            if let Some(prefix) = tun.ipv6_prefix_len {
                bypass.push(RouteDestination::Ipv6Network {
                    network: v6,
                    prefix,
                });
            }
        }
    }

    // TODO: egress/mesh/control address resolution (runtime injection; this is
    // a static-config placeholder) - RoutingConfig itself does not carry these
    // fields; the real auto-bypass is assembled by TunIngress at runtime and then filtered

    bypass
}

/// Take the destination's "head address" (Host is itself, a network is its
/// network field); Default has no head
fn destination_head(d: &RouteDestination) -> Option<IpAddr> {
    match d {
        RouteDestination::Ipv4Network { network, .. } => Some(IpAddr::V4(*network)),
        RouteDestination::Ipv6Network { network, .. } => Some(IpAddr::V6(*network)),
        RouteDestination::Host { address } => Some(*address),
        RouteDestination::Default => None,
    }
}

/// Whether two route destinations overlap (§2.7: the exclusion test between
/// include rules and the auto-bypass set).
/// - The pairwise relation of two CIDRs is always "nested or disjoint" ->
///   checking whether one side's head address falls within the other's mask is
///   exact;
/// - Host vs network containment (folded through the same arm in both
///   directions);
/// - Default overlaps everything (`0.0.0.0/0`-style inclusion is always
///   skipped when an auto-bypass is present).
fn overlaps(a: &RouteDestination, b: &RouteDestination) -> bool {
    use RouteDestination::*;
    match (a, b) {
        (Default, _) | (_, Default) => true,
        (Host { address }, Host { address: b_addr }) => address == b_addr,
        (Host { address }, net) | (net, Host { address }) => net.matches(*address),
        (Ipv4Network { .. }, Ipv6Network { .. }) | (Ipv6Network { .. }, Ipv4Network { .. }) => {
            false
        }
        (net_a, net_b) => match (destination_head(net_a), destination_head(net_b)) {
            (Some(ha), Some(hb)) => net_a.matches(hb) || net_b.matches(ha),
            _ => false,
        },
    }
}

/// Linux system route manager (tun-dataplane.md §1.3)
///
/// MVP = explicit-route include semantics on the main table (does not change
/// the default route, does not use ip rule, needs no fwmark); `ip` command
/// subprocess execution (netlink is deferred to V2).
#[derive(Debug)]
pub struct LinuxRouteManager {
    config: RoutingConfig,
    /// Read/written by apply/clear from T2 on (records executed steps for
    /// reverse-order undo - including record time, the status at field;
    /// §5 dedup: the same argv already booked is not booked again)
    applied: Mutex<Vec<AppliedRecord>>,
    /// Tun config (computes the tun's own network for auto-bypass)
    tun_config: Option<TunConfig>,
    /// Actual interface name (read back by TUNGETIFF after create_interface,
    /// used by route operations)
    interface_name: Option<String>,
    /// Device up state (set after TunIngress's up_interface succeeds / cleared
    /// on teardown; the device lifecycle owner is still TunIngress, this only
    /// carries the status up field)
    device_up: AtomicBool,
    /// §2.7 extra auto-bypass (injected at build time: egress literal
    /// addresses + api_bind + mesh listen; domain-resolution results are
    /// merged in at the start of run()) - merged with the tun network it forms
    /// the complete auto-bypass set
    extra_auto_bypass: Vec<RouteDestination>,
    /// Escape-table default-route template (networking.md §2 half ②): probe
    /// reads the main table's first default route into it (the part after
    /// `default ` in `ip route show default table main`); None = not probed /
    /// no default route (skip the escape face). The probe runs only when the
    /// field is None - an explicitly injected value (builder/test) is not
    /// overwritten
    escape_default_route: Mutex<Option<String>>,
    /// §7.1 mock executor: when present, exec/undo do not run the real ip,
    /// only record the call sequence, and a nonzero exit can be injected at
    /// step k (E7 semantics unit test; present only in test builds)
    #[cfg(test)]
    mock_exec: Option<Arc<Mutex<Vec<Vec<String>>>>>,
    #[cfg(test)]
    mock_fail_at: Option<usize>,
    /// §7.1 mock: return a failure containing "File exists" at step k (EEXIST
    /// tolerance semantics unit test; None = no injection)
    #[cfg(test)]
    mock_eexist_at: Option<usize>,
    /// §7.1 test hook: skip the probe (control the escape_default_route field
    /// directly, avoiding a real environment's default route interfering with
    /// the no-default-route test)
    #[cfg(test)]
    skip_probe: bool,
}

impl LinuxRouteManager {
    /// Creates the route manager (does not touch system routes; the first
    /// change happens in `apply_routing`)
    pub fn new(config: RoutingConfig) -> Self {
        Self {
            config,
            applied: Mutex::new(Vec::new()),
            tun_config: None,
            interface_name: None,
            device_up: AtomicBool::new(false),
            extra_auto_bypass: Vec::new(),
            escape_default_route: Mutex::new(None),
            #[cfg(test)]
            mock_exec: None,
            #[cfg(test)]
            mock_fail_at: None,
            #[cfg(test)]
            mock_eexist_at: None,
            #[cfg(test)]
            skip_probe: false,
        }
    }

    /// Inject the escape-table default-route template (builder form; for tests
    /// and potential callers - an explicit value is not overwritten by
    /// [`Self::probe_escape_default_route`])
    pub fn with_escape_default_route(self, via_dev: Option<String>) -> Self {
        *self.escape_default_route.lock().unwrap() = via_dev;
        self
    }

    /// Sets the tun config (used to compute the tun's own network for
    /// auto-bypass)
    pub fn with_tun_config(mut self, tun_config: TunConfig) -> Self {
        self.tun_config = Some(tun_config);
        self
    }

    /// Inject the §2.7 auto-bypass append set (builder form)
    pub fn with_auto_bypass(mut self, v: Vec<RouteDestination>) -> Self {
        self.extra_auto_bypass = v;
        self
    }

    /// Overwrite the §2.7 auto-bypass append set (used when merging
    /// domain-resolution results at the start of run())
    pub fn set_auto_bypass(&mut self, v: Vec<RouteDestination>) {
        self.extra_auto_bypass = v;
    }

    /// The complete auto-bypass set = compute_auto_bypass (tun network) ∪ the
    /// extra injected set
    pub fn merged_auto_bypass(&self) -> Vec<RouteDestination> {
        let mut all = compute_auto_bypass(&self.config, self.tun_config.as_ref());
        all.extend(self.extra_auto_bypass.iter().cloned());
        all
    }

    /// §2.7 in-process fallback: whether the destination IP falls into the
    /// auto-bypass set (including the tun network and the runtime-injected
    /// set; a hit at packet loop ② is dropped + counted)
    pub fn is_auto_bypass_ip(&self, ip: IpAddr) -> bool {
        self.merged_auto_bypass().iter().any(|d| d.matches(ip))
    }

    /// Sets the actual interface name (called after create_interface, with
    /// the TUNGETIFF read-back name)
    pub fn set_interface_name(&mut self, name: String) {
        self.interface_name = Some(name);
    }

    /// Clears the interface name (called by TunIngress teardown - the device
    /// is destroyed, so a later apply gets the explicit E10 error instead of a
    /// bare ip failure)
    pub fn clear_interface_name(&mut self) {
        self.interface_name = None;
    }

    /// Backfills the device up state (the status up field; see the struct
    /// comment)
    pub fn set_device_up(&self, up: bool) {
        self.device_up.store(up, Ordering::Relaxed);
    }

    fn get_interface_name(&self) -> Result<String> {
        self.interface_name.clone().ok_or_else(|| {
            anyhow!("interface name not set - call set_interface_name or create_interface first")
        })
    }

    /// Planner (§2.3 dry-run face): builds the expected step sequence - the
    /// addr step (when tun_config is present) + include-rule steps (enabled,
    /// auto-bypass-overlap removal). Same origin as execution (apply_desired
    /// runs the planned argv one by one) - there is no second decision path;
    /// interface not created -> E10.
    fn plan_steps(&self) -> Result<Vec<AppliedStep>> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let interface = self
            .get_interface_name()
            .map_err(|_| anyhow!(E10_TUN_DISABLED))?;
        let auto_bypass = self.merged_auto_bypass();
        let mut planned = Vec::new();

        // 0. escape steps (networking.md §2 half ②: rillane's own outbound
        //    SO_MARK escapes the include self-loop) - when fwmark != 0 and the
        //    main table has a default route, first build the `ip rule fwmark`
        //    escape rule + the escape-table default route (marked packets look
        //    up the escape table and take the real default gateway, skipping
        //    the main table's include routes)
        if let Some(via_dev) = &*self.escape_default_route.lock().unwrap() {
            let mark = rillane_core::net_mark::egress_fwmark();
            if mark != 0 {
                planned.push(AppliedStep::FwmarkRule {
                    mark,
                    table: ESCAPE_TABLE,
                    prio: FWMARK_RULE_PRIO,
                });
                planned.push(AppliedStep::EscapeRoute {
                    table: ESCAPE_TABLE,
                    via_dev: via_dev.clone(),
                });
            }
        }

        // 1. Address step (configure_ip already did it in LinuxTunProvider;
        //    repeating replace here is idempotently harmless and lets clear
        //    restore the address along with the rest)
        if let Some(tun) = &self.tun_config {
            if let Some(v4) = tun.ipv4_addr {
                let prefix = tun
                    .ipv4_netmask
                    .map(|nm| u32::from(nm).leading_ones() as u8)
                    .unwrap_or(32);
                planned.push(AppliedStep::AddrReplaced {
                    interface: interface.clone(),
                    cidr: format!("{v4}/{prefix}"),
                });
            }
            if let Some(v6) = tun.ipv6_addr {
                let prefix = tun.ipv6_prefix_len.unwrap_or(128);
                planned.push(AppliedStep::AddrReplaced {
                    interface: interface.clone(),
                    cidr: format!("{v6}/{prefix}"),
                });
            }
        }

        // 2. Route steps (ascending by priority: a smaller number = higher
        //    priority)
        let mut rules = self.config.rules.clone();
        rules.sort_by_key(|r| r.priority);
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if auto_bypass.iter().any(|b| overlaps(&rule.destination, b)) {
                debug!(target: "rillane::route", name = %rule.name, dest = %rule.destination.as_string(), "skipping include target overlapping the auto-bypass set");
                continue;
            }
            let interface = rule.interface.clone().unwrap_or_else(|| interface.clone());
            if interface.is_empty() {
                return Err(anyhow!(
                    "route rule {} has no interface (tun not configured)",
                    rule.name
                ));
            }
            planned.push(AppliedStep::RouteReplaced {
                cidr: rule.destination.as_string(),
                interface,
                metric: rule.metric.unwrap_or(0),
            });
        }
        Ok(planned)
    }

    /// Executes a single step (§7.1 mock executor hook point: when the mock is
    /// present, records the call sequence and can inject a nonzero exit at
    /// step fail_at and File exists at step eexist_at - E7/EEXIST semantics
    /// testable without privilege)
    async fn exec_step(&self, _idx: usize, step: &AppliedStep) -> Result<()> {
        #[cfg(test)]
        {
            if let Some(log) = &self.mock_exec {
                log.lock().unwrap().push(step.argv());
                if self.mock_fail_at == Some(_idx) {
                    return Err(anyhow!("mock ip nonzero exit (injected E7)"));
                }
                if self.mock_eexist_at == Some(_idx) {
                    // Emulate the real executor's EEXIST tolerance: FwmarkRule
                    // is tolerated, the other steps are not
                    if step.eexist_ok() {
                        return Ok(());
                    } else {
                        return Err(anyhow!(
                            "mock ip nonzero exit (injected EEXIST): RTNETLINK answers: File exists"
                        ));
                    }
                }
                return Ok(());
            }
        }
        let argv = step.argv();
        run_ip(&argv).await.or_else(|e| {
            // ip rule add idempotency: a rule that already exists (File
            // exists) is considered in effect - iproute2 has no rule replace,
            // so a repeated apply must not trigger an E7 rollback on EEXIST
            if step.eexist_ok() && e.to_string().contains("File exists") {
                Ok(())
            } else {
                Err(e)
            }
        })
    }

    /// Undo a single step's argv (with the mock present, only records and
    /// always succeeds - a best-effort mirror of the undo phase)
    async fn undo_step(&self, argv: &[String]) -> Result<()> {
        #[cfg(test)]
        {
            if let Some(log) = &self.mock_exec {
                log.lock().unwrap().push(argv.to_vec());
                return Ok(());
            }
        }
        run_ip(argv).await
    }

    /// Probes the main table's first default route as the escape-table route
    /// template (networking.md §2 half ②) - the part after `default ` in
    /// `ip route show default table main` output (e.g. `via 192.168.1.1 dev
    /// eth0 proto dhcp`); no default route / probe failure -> None (skip the
    /// escape face, never self-destruct startup over the escape feature). Runs
    /// only when the field is None - an explicitly injected value
    /// (builder/test) is not overwritten
    async fn probe_escape_default_route(&self) {
        #[cfg(test)]
        if self.skip_probe {
            return;
        }
        if self.escape_default_route.lock().unwrap().is_some() {
            return;
        }
        let out = match Command::new("ip")
            .args(["route", "show", "default", "table", "main"])
            .output()
            .await
        {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "probing the main table's default route failed, skipping the fwmark escape face");
                return;
            }
        };
        if !out.status.success() {
            tracing::warn!(
                status = %out.status,
                "ip route show nonzero exit, skipping the fwmark escape face"
            );
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        match parse_escape_route_template(&text) {
            Some(v) => {
                *self.escape_default_route.lock().unwrap() = Some(v.to_string());
            }
            None => {
                // No default route in the main table -> no exit in the escape
                // table, skip the escape face
                debug!(target: "rillane::route", "no default route in the main table, skipping the fwmark escape face");
            }
        }
    }

    /// Idempotent replay of the desired route set (network-route.md §2.3/§5) -
    /// the single entry for both the CLI apply and the startup apply. With
    /// dry_run=true, only the planner runs: no execution, no booking; on
    /// execution failure, this batch's executed steps are undone in reverse
    /// order (E7, booked steps untouched) and Err carries rolled_back; on
    /// success, steps are booked with dedup (the same argv already booked is
    /// not booked again, keeping status stable).
    pub async fn apply_desired(
        &self,
        dry_run: bool,
    ) -> std::result::Result<ApplyOutcome, ApplyFailure> {
        // Escape-face probe (needed for dry_run too - the plan must include
        // the escape steps; runs only when the field is None)
        self.probe_escape_default_route().await;
        let planned = match self.plan_steps() {
            Ok(p) => p,
            Err(e) => {
                return Err(ApplyFailure {
                    error: e,
                    rolled_back: Vec::new(),
                })
            }
        };
        if dry_run {
            return Ok(ApplyOutcome {
                planned,
                executed: Vec::new(),
                rolled_back: Vec::new(),
            });
        }
        let mut executed: Vec<AppliedStep> = Vec::new();
        for (idx, step) in planned.iter().enumerate() {
            if let Err(e) = self.exec_step(idx, step).await {
                let mut rolled_back = Vec::new();
                for s in executed.iter().rev() {
                    let _ = self.undo_step(&s.undo_argv()).await; // best-effort undo
                    rolled_back.push(s.clone());
                }
                return Err(ApplyFailure {
                    error: e.context(format!(
                        "apply step {} failed (E7), {} step(s) rolled back in reverse order",
                        idx + 1,
                        rolled_back.len()
                    )),
                    rolled_back,
                });
            }
            executed.push(step.clone());
        }
        {
            let mut applied = self.applied.lock().unwrap();
            for s in &executed {
                if !applied.iter().any(|r| r.step == *s) {
                    applied.push(AppliedRecord {
                        step: s.clone(),
                        at: SystemTime::now(),
                    });
                }
            }
        }
        Ok(ApplyOutcome {
            planned,
            executed,
            rolled_back: Vec::new(),
        })
    }

    /// Undoes all booked steps in reverse order and clears the ledger (§2.3;
    /// §5 "full restore" = restore the steps rillane added, not wiping the
    /// system route tables); with no steps, Ok with an empty table (E8
    /// idempotent)
    pub async fn clear(&self) -> Result<Vec<AppliedStep>> {
        let records = {
            let mut applied = self.applied.lock().unwrap();
            applied.drain(..).rev().collect::<Vec<_>>()
        };
        let mut undone = Vec::new();
        for r in records {
            let _ = self.undo_step(&r.step.undo_argv()).await; // best-effort
            undone.push(r.step);
        }
        Ok(undone)
    }

    /// Status snapshot (§2.3 sync read): device state + the applied-step table
    pub fn status(&self) -> RouteStatus {
        RouteStatus {
            device: self.interface_name.clone(),
            mtu: self.tun_config.as_ref().map(|t| t.mtu),
            up: self.device_up.load(Ordering::Relaxed),
            applied: self.applied.lock().unwrap().clone(),
        }
    }

    /// Enables the §7.1 mock executor (returns the call-record handle; fail_at
    /// = index of the forward step to inject a nonzero exit into, eexist_at =
    /// inject a File exists failure, None = always succeeds)
    #[cfg(test)]
    pub(crate) fn enable_mock_exec(
        &mut self,
        fail_at: Option<usize>,
    ) -> Arc<Mutex<Vec<Vec<String>>>> {
        self.enable_mock_exec_with_eexist(fail_at, None)
    }

    /// Fully enables the §7.1 mock executor (both injection points, fail_at +
    /// eexist_at)
    #[cfg(test)]
    pub(crate) fn enable_mock_exec_with_eexist(
        &mut self,
        fail_at: Option<usize>,
        eexist_at: Option<usize>,
    ) -> Arc<Mutex<Vec<Vec<String>>>> {
        let log = Arc::new(Mutex::new(Vec::new()));
        self.mock_exec = Some(Arc::clone(&log));
        self.mock_fail_at = fail_at;
        self.mock_eexist_at = eexist_at;
        log
    }

    /// Applies a single route (used by the add_route dynamic face; apply_desired
    /// takes the batch path and does not go through this)
    async fn apply_step(&self, step: AppliedStep) -> Result<()> {
        match &step {
            AppliedStep::AddrReplaced { interface, cidr } => {
                run_ip(&ip_argv_addr_replace(cidr, interface)).await?;
            }
            AppliedStep::LinkUp { interface: _ } => {
                // LinkUp was already handled in up_interface; only record here
            }
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => {
                run_ip(&ip_argv_route_replace(cidr, interface, *metric)).await?;
            }
            // Escape steps (the dynamic face does not go through this - escape
            // only takes the apply batch face; the match needs exhaustiveness,
            // semantics consistent with argv execution)
            AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. } => {
                run_ip(&step.argv()).await?;
            }
        }
        self.applied.lock().unwrap().push(AppliedRecord {
            step,
            at: SystemTime::now(),
        });
        Ok(())
    }
}

#[async_trait]
impl RouteManager for LinuxRouteManager {
    fn config(&self) -> &RoutingConfig {
        &self.config
    }

    fn stats(&self) -> RouteStats {
        let applied = self.applied.lock().unwrap();
        RouteStats {
            active_routes: applied
                .iter()
                .filter(|r| matches!(r.step, AppliedStep::RouteReplaced { .. }))
                .count(),
            total_routes: applied.len(),
            ..Default::default()
        }
    }

    /// §5 "startup apply ≡ CLI apply": the trait faces existing consumers like
    /// enable_route; internally it is the apply_desired(false) single write
    /// path (planner/execution/dedup booking share one origin)
    async fn apply_routing(&self) -> Result<()> {
        self.apply_desired(false)
            .await
            .map(|_| ())
            .map_err(|f| f.error)
    }

    async fn clear_routing(&self) -> Result<()> {
        self.clear().await.map(|_| ())
    }

    async fn add_route(&self, rule: RouteRule) -> Result<()> {
        let auto_bypass = self.merged_auto_bypass();
        if auto_bypass.iter().any(|b| overlaps(&rule.destination, b)) {
            return Err(anyhow!(
                "destination {} overlaps the auto-bypass set, not writing a route",
                rule.destination.as_string()
            ));
        }
        let interface = rule
            .interface
            .unwrap_or_else(|| self.get_interface_name().unwrap_or_default());
        if interface.is_empty() {
            return Err(anyhow!("route rule {} has no interface", rule.name));
        }
        let metric = rule.metric.unwrap_or(0);
        let cidr = rule.destination.as_string();
        let step = AppliedStep::RouteReplaced {
            cidr: cidr.clone(),
            interface: interface.clone(),
            metric,
        };
        self.apply_step(step).await?;
        Ok(())
    }

    async fn remove_route(&self, name: &str) -> Result<()> {
        // Find and take out the step first, release the lock, then await
        let step = {
            let mut applied = self.applied.lock().unwrap();
            if let Some(idx) = applied.iter().position(|r| {
                matches!(r.step, AppliedStep::RouteReplaced { .. })
                    && r.step.to_string().contains(name)
            }) {
                applied.remove(idx).step
            } else {
                return Err(anyhow!("route rule not found: {name}"));
            }
        };
        if let AppliedStep::RouteReplaced {
            cidr,
            interface,
            metric: _,
        } = step
        {
            run_ip(&ip_argv_route_del(&cidr, &interface)).await?;
        }
        Ok(())
    }

    async fn modify_route(&self, rule: RouteRule) -> Result<()> {
        // Simplified: delete then add (the idempotent replace could also be
        // applied directly)
        let _ = self.remove_route(&rule.name).await;
        self.add_route(rule).await
    }

    async fn get_routing_table(&self) -> Result<Vec<RouteRule>> {
        // Rebuild RouteRule from applied (simplified version, containing only
        // applied routes)
        let applied = self.applied.lock().unwrap();
        Ok(applied
            .iter()
            .filter_map(|r| {
                if let AppliedStep::RouteReplaced {
                    cidr,
                    interface,
                    metric,
                } = &r.step
                {
                    let dest = parse_cidr(cidr).ok()?;
                    Some(
                        RouteRule::new(format!("route-{cidr}"), dest)
                            .with_interface(interface.clone())
                            .with_metric(*metric),
                    )
                } else {
                    None
                }
            })
            .collect())
    }

    async fn lookup_route(&self, destination: IpAddr) -> Result<Option<RouteRule>> {
        let applied = self.applied.lock().unwrap();
        for r in applied.iter() {
            if let AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } = &r.step
            {
                if let Ok(dest) = parse_cidr(cidr) {
                    if dest.matches(destination) {
                        return Ok(Some(
                            RouteRule::new(format!("route-{cidr}"), dest)
                                .with_interface(interface.clone())
                                .with_metric(*metric),
                        ));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn enable_route(&self, name: &str, enabled: bool) -> Result<()> {
        if enabled {
            // Re-apply (idempotent)
            self.apply_routing().await
        } else {
            self.remove_route(name).await
        }
    }

    async fn flush_cache(&self) -> Result<()> {
        // MVP: no route cache to flush
        Ok(())
    }

    async fn monitor_changes(&self) -> Result<Box<dyn RouteMonitor>> {
        Err(anyhow!(
            "Linux route-change monitoring belongs to T2+ (tun-dataplane.md §1.3)"
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, time::Duration};

    use super::*;

    /// Global test lock: `apply_desired`'s planner reads the global `net_mark`
    /// singleton (escape-step generation depends on the mark value) - parallel
    /// tests would trample each other, so hold the lock to serialize.
    /// async-aware (tokio Mutex): holding the guard across await is legal
    static ROUTE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // ---------- unit tests (§4.1: unprivileged, any environment) ----------

    #[test]
    fn iff_request_build_and_readback() {
        let req = build_iff_request("rillane0").unwrap();
        assert_eq!(ifreq_name(&req), "rillane0");
        assert_eq!(
            // Reading the union field needs unsafe (the write point is
            // initialized in build_iff_request)
            unsafe { req.ifr_ifru.ifru_flags },
            (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short
        );

        // Empty name = kernel-assigned (tun%d) - all-zero ifr_name
        let empty = build_iff_request("").unwrap();
        assert_eq!(ifreq_name(&empty), "");

        // Legal up to 15 bytes, too long from 16 bytes on (IFNAMSIZ=16
        // including NUL)
        assert!(build_iff_request(&"a".repeat(15)).is_ok());
        let err = build_iff_request(&"a".repeat(16)).unwrap_err();
        assert!(
            err.to_string().contains("too long"),
            "an over-long name should be intercepted early: {err}"
        );
    }

    #[test]
    fn netmask_prefix_conversion() {
        assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 0, 0)), 16);
        assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 255, 255)), 32);
        assert_eq!(netmask_prefix(Ipv4Addr::new(0, 0, 0, 0)), 0);
    }

    #[test]
    fn ip_argv_constructors() {
        assert_eq!(
            ip_argv_link_up("tun0", 1400),
            ["ip", "link", "set", "dev", "tun0", "up", "mtu", "1400"]
        );
        assert_eq!(
            ip_argv_link_down("tun0"),
            ["ip", "link", "set", "dev", "tun0", "down"]
        );
        assert_eq!(
            ip_argv_addr_replace("10.66.0.1/24", "tun0"),
            ["ip", "addr", "replace", "10.66.0.1/24", "dev", "tun0"]
        );
    }

    /// §2.7 overlaps test: Host equality / network containment in both
    /// directions, CIDR nesting or disjointness, version mismatch disjoint,
    /// Default overlapping everything (`0.0.0.0/0`-style inclusion is always
    /// skipped)
    #[test]
    fn auto_bypass_overlap_semantics() {
        let host = |s: &str| RouteDestination::host(s.parse().unwrap());
        let v4net = |s: &str| {
            let (a, p) = s.split_once('/').unwrap();
            RouteDestination::ipv4(a.parse().unwrap(), p.parse().unwrap()).unwrap()
        };
        let v6net = |s: &str| {
            let (a, p) = s.split_once('/').unwrap();
            RouteDestination::ipv6(a.parse().unwrap(), p.parse().unwrap()).unwrap()
        };

        // Host vs Host: equal values overlap, different values are disjoint
        assert!(overlaps(&host("1.1.1.1"), &host("1.1.1.1")));
        assert!(!overlaps(&host("1.1.1.1"), &host("1.1.1.2")));

        // Host vs network: containment in both directions (falling within the
        // network means overlap)
        assert!(overlaps(&host("10.1.2.3"), &v4net("10.0.0.0/8")));
        assert!(overlaps(&v4net("10.0.0.0/8"), &host("10.1.2.3")));
        assert!(!overlaps(&host("192.0.2.1"), &v4net("10.0.0.0/8")));

        // CIDR: nesting in both directions (include wider / auto wider) all
        // overlap - an egress host falling inside a wider include must skip
        // the whole rule (anti-loop, §2.7)
        assert!(overlaps(&v4net("10.0.0.0/8"), &v4net("10.1.2.3/32")));
        assert!(overlaps(&v4net("10.1.2.3/32"), &v4net("10.0.0.0/8")));
        assert!(overlaps(&v4net("10.0.0.0/8"), &v4net("10.0.0.0/8")));
        // Disjoint -> false
        assert!(!overlaps(&v4net("10.0.0.0/8"), &v4net("192.168.0.0/16")));
        assert!(!overlaps(&v4net("10.1.0.0/16"), &v4net("10.2.0.0/16")));

        // Version mismatch (v4 vs v6 network) is always disjoint
        assert!(!overlaps(&v4net("0.0.0.0/0"), &v6net("2001:db8::/32")));
        assert!(overlaps(&v6net("2001:db8::/32"), &v6net("2001:db8:1::/48")));

        // Default overlaps everything (both orders)
        assert!(overlaps(&RouteDestination::Default, &host("1.1.1.1")));
        assert!(overlaps(&host("1.1.1.1"), &RouteDestination::Default));
        assert!(overlaps(&RouteDestination::Default, &v4net("10.0.0.0/8")));
    }

    /// §2.7 auto-bypass set assembly (§4.1): tun network ∪ extra injected set
    /// (runtime-injected forms from egress literals + api_bind + mesh listen)
    /// and both states of the `is_auto_bypass_ip` in-process fallback test
    #[test]
    fn merged_auto_bypass_and_ip_check() {
        let routing = RoutingConfig {
            enabled: true,
            ..RoutingConfig::default()
        };
        let tun = TunConfig {
            ipv4_addr: Some(Ipv4Addr::new(10, 255, 0, 1)),
            ipv4_netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            ..TunConfig::default()
        };
        // extra = egress server literals + control.api_bind (build-time
        // injection form)
        let extra = vec![
            RouteDestination::host("203.0.113.9".parse().unwrap()),
            RouteDestination::host("127.0.0.1".parse().unwrap()),
        ];
        let mgr = LinuxRouteManager::new(routing)
            .with_tun_config(tun)
            .with_auto_bypass(extra);

        let merged = mgr.merged_auto_bypass();
        assert_eq!(merged.len(), 3, "tun network + 2 injected hosts");
        assert!(
            merged
                .iter()
                .any(|d| matches!(d, RouteDestination::Ipv4Network { prefix: 24, .. })),
            "the tun's own network should be in the set"
        );

        // In-process fallback test: all three hit, out-of-set does not
        assert!(mgr.is_auto_bypass_ip("203.0.113.9".parse().unwrap()));
        assert!(mgr.is_auto_bypass_ip("127.0.0.1".parse().unwrap()));
        assert!(
            mgr.is_auto_bypass_ip("10.255.0.77".parse().unwrap()),
            "a hit inside the tun network"
        );
        assert!(
            !mgr.is_auto_bypass_ip("198.51.100.1".parse().unwrap()),
            "out-of-set does not hit"
        );

        // set_auto_bypass overwrite form (the entry that merges
        // domain-resolution results at the start of run())
        let mut mgr2 = LinuxRouteManager::new(RoutingConfig::default());
        assert!(!mgr2.is_auto_bypass_ip("198.51.100.1".parse().unwrap()));
        mgr2.set_auto_bypass(vec![RouteDestination::host(
            "198.51.100.1".parse().unwrap(),
        )]);
        assert!(mgr2.is_auto_bypass_ip("198.51.100.1".parse().unwrap()));
    }

    // ---------- RouteControl contract (network-route.md §2.3/§5/§7.1) ----------

    /// Contract test base: 1 tun address + 2 include rules (one normal TEST-NET-2,
    /// one falling inside the tun network that should be removed by §2.7)
    fn route_control_routing() -> RoutingConfig {
        let mut routing = RoutingConfig {
            enabled: true,
            ..RoutingConfig::default()
        };
        routing.rules.push(
            RouteRule::new(
                "include[0]".into(),
                RouteDestination::ipv4(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap(),
            )
            .with_metric(7),
        );
        routing.rules.push(RouteRule::new(
            "include[1]".into(),
            RouteDestination::ipv4(Ipv4Addr::new(10, 90, 0, 55), 32).unwrap(),
        ));
        routing
    }

    fn route_control_tun() -> TunConfig {
        TunConfig {
            ipv4_addr: Some(Ipv4Addr::new(10, 90, 0, 1)),
            ipv4_netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            mtu: 1400,
            ..TunConfig::default()
        }
    }

    /// dry-run (§2.3/§7.1): the planner produces addr+include steps (with
    /// auto-bypass overlaps removed), without executing or booking; the status
    /// snapshot has all fields
    #[tokio::test]
    async fn apply_desired_dry_run_plans_without_exec_or_record() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        let mut mgr =
            LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
        mgr.set_interface_name("rillaneR2dry".into());

        let out = mgr
            .apply_desired(true)
            .await
            .expect("dry-run should succeed");
        assert_eq!(
            out.planned.len(),
            2,
            "addr + 1 non-overlapping include (the target inside the tun network is removed): {:?}",
            out.planned
        );
        assert_eq!(
            out.planned[0].argv(),
            [
                "ip",
                "addr",
                "replace",
                "10.90.0.1/24",
                "dev",
                "rillaneR2dry"
            ]
        );
        assert_eq!(
            out.planned[1].argv(),
            [
                "ip",
                "route",
                "replace",
                "198.51.100.0/24",
                "dev",
                "rillaneR2dry",
                "metric",
                "7"
            ]
        );
        assert!(out.executed.is_empty() && out.rolled_back.is_empty());

        let st = mgr.status();
        assert!(st.applied.is_empty(), "dry-run does not book");
        assert_eq!(st.device.as_deref(), Some("rillaneR2dry"));
        assert_eq!(st.mtu, Some(1400));
        assert!(!st.up, "device up state not set");
    }

    /// E10 (§6): interface not created (TunIngress not running / exited) -> Err
    /// carries the explicit criterion
    #[tokio::test]
    async fn apply_desired_without_interface_errors_e10() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        let mgr = LinuxRouteManager::new(RoutingConfig {
            enabled: true,
            ..RoutingConfig::default()
        });
        let f = mgr
            .apply_desired(false)
            .await
            .expect_err("interface not created should be E10");
        assert!(
            f.error.to_string().contains(E10_TUN_DISABLED),
            "E10 criterion: {}",
            f.error
        );
        assert!(f.rolled_back.is_empty());
    }

    /// E7 (§5/§7.1 mock executor): injecting a nonzero exit at step 2 -> the
    /// preceding step receives the reverse-order undo argv, ledger cleared (a
    /// failed batch is not booked)
    #[tokio::test]
    async fn apply_desired_e7_rolls_back_batch_in_reverse() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        let mut mgr =
            LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
        mgr.set_interface_name("rillaneR2e7".into());
        let log = mgr.enable_mock_exec(Some(1));

        let f = mgr
            .apply_desired(false)
            .await
            .expect_err("an injected failure should be E7");
        assert!(
            format!("{:#}", f.error).contains("mock ip nonzero exit"),
            "the error chain should contain the injection root cause: {:#}",
            f.error
        );
        assert_eq!(
            f.rolled_back.len(),
            1,
            "the preceding step (addr) should be rolled back"
        );
        assert_eq!(
            f.rolled_back[0].undo_argv(),
            ["ip", "addr", "del", "10.90.0.1/24", "dev", "rillaneR2e7"]
        );
        // Call sequence: forward addr, forward route#0 (fails), reverse undo addr
        let calls = log.lock().unwrap().clone();
        assert_eq!(calls.len(), 3, "mock call sequence: {calls:?}");
        assert_eq!(
            calls[2],
            ["ip", "addr", "del", "10.90.0.1/24", "dev", "rillaneR2e7"]
        );
        assert!(
            mgr.status().applied.is_empty(),
            "a failed batch is not booked (the ledger is clean after E7)"
        );
    }

    /// §5 idempotency: repeated apply books with dedup (status stable); clear
    /// fully undoes in reverse order + E8 empty-table idempotency
    #[tokio::test]
    async fn apply_desired_idempotent_record_and_clear_e8() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        let mut mgr =
            LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
        mgr.set_interface_name("rillaneR2idem".into());
        let _log = mgr.enable_mock_exec(None);

        mgr.apply_desired(false)
            .await
            .expect("the first call should succeed");
        mgr.apply_desired(false)
            .await
            .expect("the replay should succeed (replace idempotent)");
        let st = mgr.status();
        assert_eq!(
            st.applied.len(),
            2,
            "the ledger stays deduplicated after replay (the same argv is not booked twice): {:?}",
            st.applied
        );

        let undone = mgr.clear().await.expect("clear should succeed");
        assert_eq!(undone.len(), 2, "full undo in reverse order");
        assert_eq!(
            undone[0].undo_argv(),
            [
                "ip",
                "route",
                "del",
                "198.51.100.0/24",
                "dev",
                "rillaneR2idem"
            ]
        );
        assert!(
            mgr.status().applied.is_empty(),
            "ledger cleared after clear"
        );
        assert!(
            mgr.clear().await.unwrap().is_empty(),
            "with no steps, Ok with an empty table (E8 idempotent)"
        );
    }

    /// Real exec-face E7 (runnable unprivileged): a nonexistent interface name
    /// -> the first ip command exits nonzero, the failure is not booked (the
    /// rollback face is covered by the mocked path; here we pin the same
    /// bookkeeping semantics on the real run_ip)
    #[tokio::test]
    async fn apply_desired_real_exec_failure_keeps_ledger_clean() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        let mut mgr =
            LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
        mgr.set_interface_name(format!("rillaneN{:x}", std::process::id()));

        let f = mgr
            .apply_desired(false)
            .await
            .expect_err("a nonexistent device must fail");
        assert!(
            f.rolled_back.is_empty(),
            "failing on the first step leaves no steps to roll back"
        );
        assert!(
            mgr.status().applied.is_empty(),
            "a failed batch is not booked"
        );
    }

    // ---------- fwmark escape face (networking.md §2 half ②) ----------

    /// Escape step argv/undo_argv shape + eexist_ok only for FwmarkRule
    #[test]
    fn escape_step_argv_undo_and_eexist_flag() {
        let rule = AppliedStep::FwmarkRule {
            mark: 0x5E45,
            table: ESCAPE_TABLE,
            prio: FWMARK_RULE_PRIO,
        };
        assert_eq!(
            rule.argv(),
            ["ip", "rule", "add", "fwmark", "24133", "table", "100", "prio", "27000"]
        );
        // The undo carries the same priority: a pinned del removes exactly this
        // rule and never another program's same-fwmark rule.
        assert_eq!(
            rule.undo_argv(),
            ["ip", "rule", "del", "fwmark", "24133", "table", "100", "prio", "27000"]
        );
        assert!(
            rule.eexist_ok(),
            "ip rule add idempotency requires tolerating EEXIST"
        );
        // The escape face shares one pinned policy-rule priority with the
        // transparent face, so a drift between the two is a compile error.
        assert_eq!(
            FWMARK_RULE_PRIO,
            crate::network::transparent::TPROXY_RULE_PRIO,
            "the two faces must share one pinned policy-rule priority"
        );

        let route = AppliedStep::EscapeRoute {
            table: ESCAPE_TABLE,
            via_dev: "via 192.168.1.1 dev eth0 proto dhcp".into(),
        };
        assert_eq!(
            route.argv(),
            [
                "ip",
                "route",
                "replace",
                "default",
                "via 192.168.1.1 dev eth0 proto dhcp",
                "table",
                "100"
            ]
        );
        assert_eq!(
            route.undo_argv(),
            ["ip", "route", "del", "default", "table", "100"]
        );
        assert!(
            !route.eexist_ok(),
            "route replace is itself idempotent and needs no EEXIST tolerance"
        );

        // All other steps do not tolerate EEXIST
        let addr = AppliedStep::AddrReplaced {
            interface: "tun0".into(),
            cidr: "10.0.0.1/24".into(),
        };
        assert!(!addr.eexist_ok());
        let link = AppliedStep::LinkUp {
            interface: "tun0".into(),
        };
        assert!(!link.eexist_ok());
        let route_replaced = AppliedStep::RouteReplaced {
            cidr: "1.2.3.0/24".into(),
            interface: "tun0".into(),
            metric: 7,
        };
        assert!(!route_replaced.eexist_ok());

        // Display rendering
        assert_eq!(
            rule.to_string(),
            "FwmarkRule(fwmark 0x5e45 table 100 prio 27000)"
        );
        assert_eq!(
            route.to_string(),
            "EscapeRoute(default via 192.168.1.1 dev eth0 proto dhcp table 100)"
        );
    }

    /// mark ≠ 0 + default route present -> planned contains the escape steps
    /// (before addr); mock execution all succeeds, booking includes the two
    /// escape steps
    #[tokio::test]
    async fn escape_steps_planned_and_applied_with_mark() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        rillane_core::net_mark::set_egress_fwmark(0x5E45);
        let mut mgr = LinuxRouteManager::new(route_control_routing())
            .with_tun_config(route_control_tun())
            .with_escape_default_route(Some("via 192.168.1.1 dev eth0 proto dhcp".into()));
        mgr.set_interface_name("rillaneR2esc".into());
        let _log = mgr.enable_mock_exec(None);

        let out = mgr.apply_desired(false).await.expect("should succeed");
        // planned: FwmarkRule + EscapeRoute + addr + 1 non-overlapping include
        assert_eq!(
            out.planned.len(),
            4,
            "includes the two escape steps: {:?}",
            out.planned
        );
        assert_eq!(
            out.planned[0].argv(),
            ["ip", "rule", "add", "fwmark", "24133", "table", "100", "prio", "27000"]
        );
        assert_eq!(
            out.planned[1].argv(),
            [
                "ip",
                "route",
                "replace",
                "default",
                "via 192.168.1.1 dev eth0 proto dhcp",
                "table",
                "100"
            ]
        );
        // The addr step still comes after escape
        assert_eq!(
            out.planned[2].argv(),
            [
                "ip",
                "addr",
                "replace",
                "10.90.0.1/24",
                "dev",
                "rillaneR2esc"
            ]
        );

        let st = mgr.status();
        assert_eq!(st.applied.len(), 4, "the two escape steps are booked");

        // clear in reverse order: route/addr first, then EscapeRoute, finally
        // FwmarkRule
        let undone = mgr.clear().await.expect("clear should succeed");
        assert_eq!(undone.len(), 4);
        assert_eq!(
            undone[3].undo_argv(),
            ["ip", "rule", "del", "fwmark", "24133", "table", "100", "prio", "27000"]
        );
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// mark = 0 (default) -> no escape steps (zero diff)
    #[tokio::test]
    async fn escape_steps_absent_when_mark_zero() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        rillane_core::net_mark::set_egress_fwmark(0);
        let mut mgr = LinuxRouteManager::new(route_control_routing())
            .with_tun_config(route_control_tun())
            .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
        mgr.set_interface_name("rillaneR2noesc".into());

        let out = mgr
            .apply_desired(true)
            .await
            .expect("dry-run should succeed");
        assert!(
            !out.planned.iter().any(|s| matches!(
                s,
                AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. }
            )),
            "mark=0 must not have escape steps: {:?}",
            out.planned
        );
        assert_eq!(out.planned.len(), 2, "addr + 1 non-overlapping include");
    }

    /// No default route (no exit in the main table) -> no escape steps (an exitless
    /// escape table would drop packets)
    #[tokio::test]
    async fn escape_steps_absent_without_default_route() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        rillane_core::net_mark::set_egress_fwmark(0x5E45);
        let mut mgr = LinuxRouteManager::new(route_control_routing())
            .with_tun_config(route_control_tun())
            .with_escape_default_route(None);
        mgr.skip_probe = true; // skip the probe; the field stays None = no default route
        mgr.set_interface_name("rillaneR2nrt".into());

        let out = mgr
            .apply_desired(true)
            .await
            .expect("dry-run should succeed");
        assert!(
            !out.planned.iter().any(|s| matches!(
                s,
                AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. }
            )),
            "no default route must not produce escape steps: {:?}",
            out.planned
        );
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// EEXIST tolerance: injecting File exists at the FwmarkRule step -> treated
    /// as success (idempotent), the following steps keep executing
    #[tokio::test]
    async fn fwmark_rule_eexist_tolerated_keeps_batch_going() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        rillane_core::net_mark::set_egress_fwmark(0x5E45);
        let mut mgr = LinuxRouteManager::new(route_control_routing())
            .with_tun_config(route_control_tun())
            .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
        mgr.set_interface_name("rillaneR2eexist".into());
        let log = mgr.enable_mock_exec_with_eexist(None, Some(0));

        // Step 0 (FwmarkRule) injected with File exists -> tolerated as success
        let out = mgr
            .apply_desired(false)
            .await
            .expect("EEXIST should be tolerated");
        assert_eq!(out.planned.len(), 4);
        assert_eq!(
            out.executed.len(),
            4,
            "all steps executed (EEXIST does not interrupt)"
        );
        assert_eq!(mgr.status().applied.len(), 4, "all booked");

        // Call sequence: 4 forward steps (step 0's File exists is injected at
        // the mock layer and produces no extra undo calls)
        let calls = log.lock().unwrap().clone();
        assert_eq!(calls.len(), 4, "no rollback calls: {calls:?}");
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// Injecting File exists at a non-FwmarkRule step -> not tolerated, a normal
    /// E7 rollback
    #[tokio::test]
    async fn non_fwmark_step_eexist_triggers_e7_rollback() {
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);
        rillane_core::net_mark::set_egress_fwmark(0x5E45);
        let mut mgr = LinuxRouteManager::new(route_control_routing())
            .with_tun_config(route_control_tun())
            .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
        mgr.set_interface_name("rillaneR2ex2".into());
        let _log = mgr.enable_mock_exec_with_eexist(None, Some(2));

        // Step 2 (addr) injected with File exists -> not tolerated -> E7 rolls
        // back the preceding 2 steps
        let f = mgr.apply_desired(false).await.expect_err("should be E7");
        assert_eq!(f.rolled_back.len(), 2, "the preceding 2 steps rolled back");
        assert!(
            mgr.status().applied.is_empty(),
            "a failed batch is not booked"
        );
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// Probe parsing (the shared pure function): `default via ... dev ...` ->
    /// via_dev is the part after `default `; empty output / blank only / a
    /// first line that is not default -> None (skip the escape face; an
    /// exitless escape table would drop packets)
    #[test]
    fn probe_parses_default_route_output() {
        // With a default route (typical dhcp output)
        assert_eq!(
            parse_escape_route_template(
                "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100\n"
            ),
            Some("via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100")
        );

        // No default route (empty output)
        assert_eq!(parse_escape_route_template(""), None);

        // Blank lines only
        assert_eq!(parse_escape_route_template("\n"), None);

        // First line not default (e.g. only include routes) -> None
        assert_eq!(
            parse_escape_route_template("10.90.0.0/24 dev rillaneTun0 scope link\n"),
            None
        );
    }

    #[test]
    fn parse_tun_packet_v4_udp_golden() {
        // Minimal IPv4 (20B, ihl=5, proto=17) + the first 4 bytes of the UDP header
        // (sport/dport)
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0x1C, // ver/ihl, tos, total_len
            0x00, 0x00, 0x00, 0x00, // id, flags
            0x40, 0x11, 0x00, 0x00, // ttl, proto=UDP, csum
            1, 2, 3, 4, // src 1.2.3.4
            5, 6, 7, 8, // dst 5.6.7.8
            0x04, 0xD2, // sport 1234
            0x00, 0x50, // dport 80
        ];
        pkt.extend_from_slice(&[0u8; 4]); // UDP len/csum
        let info = parse_tun_packet(&pkt).unwrap();
        assert_eq!(info.packet_type, PacketType::Ipv4);
        assert_eq!(info.src_ip, Some("1.2.3.4".parse().unwrap()));
        assert_eq!(info.dst_ip, Some("5.6.7.8".parse().unwrap()));
        assert_eq!(info.protocol, Some(17));
        assert_eq!(info.src_port, Some(1234));
        assert_eq!(info.dst_port, Some(80));
        assert_eq!(info.length, pkt.len());
        assert!(info.is_udp() && !info.is_tcp());
    }

    #[test]
    fn parse_tun_packet_v6_and_rejects() {
        // IPv6(40B, next=6/TCP) + TCP sport/dport
        let mut pkt = vec![0x60, 0, 0, 0, 0, 4, 6, 60]; // next=6(TCP), hop=60
        pkt.extend_from_slice(&[0u8; 16]); // src
        pkt.extend_from_slice(&[0u8; 16]); // dst
        pkt.extend_from_slice(&[0x1F, 0x90, 0x01, 0xBB]); // port 8080 -> 443
        let info = parse_tun_packet(&pkt).unwrap();
        assert_eq!(info.packet_type, PacketType::Ipv6);
        assert_eq!(info.protocol, Some(6));
        assert_eq!(info.src_port, Some(8080));
        assert_eq!(info.dst_port, Some(443));
        assert!(info.is_tcp());

        // Rejection face: empty / truncated / unknown version
        assert!(parse_tun_packet(&[]).is_err());
        let truncated = [0x45u8; 10];
        assert!(parse_tun_packet(&truncated).is_err());
        let unknown_ver = [0x30u8; 24];
        let err = parse_tun_packet(&unknown_ver).unwrap_err();
        assert!(err.to_string().contains("unsupported IP version"), "{err}");
    }

    // ---------- Linux integration (§4.2: cfg(linux) is guaranteed by the
    //          file-level cfg; runtime skip guards - without /dev/net/tun or
    //          without CAP_NET_ADMIN -> print skip and return, not a
    //          failure) ----------

    /// Probes /dev/net/tun availability (ENOENT / EACCES -> skip)
    fn tun_device_available() -> bool {
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
        {
            Ok(_) => true,
            Err(e) => {
                eprintln!(
                    "skip: /dev/net/tun unavailable ({:?}) - needs modprobe tun / the container must map the device node",
                    e.kind()
                );
                false
            }
        }
    }

    /// Whether the error is "no CAP_NET_ADMIN" (skip rather than fail)
    fn is_permission_skip(err: &anyhow::Error) -> bool {
        err.chain().any(|e| e.to_string().contains("CAP_NET_ADMIN"))
    }

    #[tokio::test]
    async fn device_lifecycle_and_capture() {
        if !tun_device_available() {
            return;
        }

        // Cycle A: forced name (§4.2 create/forced name) + up/addr/mtu assertions +
        // the capture pin
        let forced = format!("rillane1{:x}", std::process::id());
        let mut tun =
            LinuxTunProvider::new(TunConfig::default().with_name(forced.clone()).with_ipv4(
                Ipv4Addr::new(10, 66, 0, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                Ipv4Addr::new(10, 66, 0, 1),
            ));
        if let Err(e) = tun.create_interface().await {
            if is_permission_skip(&e) {
                eprintln!("skip: no CAP_NET_ADMIN - {e}");
                return;
            }
            panic!("create_interface failed: {e:#}");
        }
        assert_eq!(
            tun.name(),
            forced,
            "the forced name should take effect verbatim (§4.2)"
        );

        tun.up_interface().await.expect("up_interface");
        assert!(tun.is_up());
        tun.configure_ip().await.expect("configure_ip");

        // ip command read-back assertions (§4.2: up/addr/mtu)
        let out = Command::new("ip")
            .args(["addr", "show", "dev", tun.name()])
            .output()
            .await
            .expect("ip addr show");
        let addr_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            addr_text.contains("10.66.0.1/24"),
            "addr assertion failed: {addr_text}"
        );
        let out = Command::new("ip")
            .args(["link", "show", "dev", tun.name()])
            .output()
            .await
            .expect("ip link show");
        let link_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            link_text.contains(&format!("mtu {}", tun.mtu())),
            "mtu assertion failed: {link_text}"
        );

        // Capture pin (P1-1 acceptance core, provider half): an application socket
        // sends to 10.66.0.2:9999 -> the kernel injects it into the tun fd via
        // the connected route -> read_packet receives it. Send first, then read
        // (the tun queue buffers, nothing lost); the loop filters for the
        // target 5-tuple - after link up the kernel may inject other packets
        // (e.g. IPv6 RS); non-target packets are ignored and not counted in
        // the assertion
        let sock = tokio::net::UdpSocket::bind("10.66.0.1:0")
            .await
            .expect("bind 10.66.0.1");
        let local_port = sock.local_addr().unwrap().port();
        let sent = sock
            .send_to(b"rillane-t1", (Ipv4Addr::new(10, 66, 0, 2), 9999))
            .await
            .expect("send_to");
        assert_eq!(sent, 7, "the application side sent 7 bytes");

        let captured = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (bytes, info) = tun.read_packet().await.expect("read_packet");
                if info.dst_ip == Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)))
                    && info.dst_port == Some(9999)
                {
                    return (bytes, info);
                }
            }
        })
        .await
        .expect("target IP packet not captured within 5s - the kernel did not inject into the tun");
        let (bytes, info) = captured;

        assert_eq!(info.packet_type, PacketType::Ipv4);
        assert_eq!(info.src_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1))));
        assert_eq!(info.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2))));
        assert_eq!(info.src_port, Some(local_port));
        assert_eq!(info.dst_port, Some(9999));
        assert_eq!(info.protocol, Some(17));
        assert_eq!(info.length, bytes.len());
        assert!(
            bytes.ends_with(b"rillane-t1"),
            "the UDP payload should be at the end of the packet"
        );
        let stats = tun.stats();
        assert!(
            stats.packets_received >= 1,
            "the read count should include the target packet (possibly with link noise)"
        );
        assert!(stats.bytes_received >= stats.packets_received);

        tun.down_interface().await.expect("down_interface");
        assert!(!tun.is_up());
        tun.destroy_interface().await.expect("destroy_interface");

        // destroy = dropping the fd -> reclaimed by the kernel (§1.1)
        let gone = Command::new("ip")
            .args(["link", "show", "dev", &forced])
            .output()
            .await
            .expect("ip link show after destroy");
        assert!(
            !gone.status.success(),
            "the interface should be reclaimed by the kernel after destroy, still present: {}",
            String::from_utf8_lossy(&gone.stdout)
        );

        // Cycle B: automatic-name read-back (§4.2 create/auto-name read-back ->
        // tun%d)
        let mut auto = LinuxTunProvider::new(TunConfig::default());
        auto.create_interface().await.expect("auto create");
        assert!(
            auto.name().starts_with("tun"),
            "the kernel-assigned name should have the form tun%%d: {}",
            auto.name()
        );
        auto.destroy_interface().await.expect("auto destroy");
    }

    /// §7.2 integration (skip guards same as §4.2): full apply/clear
    /// reconciliation - dry-run with zero changes -> apply x2 idempotent
    /// (unique prefix + dedup booking) -> status reconciliation -> clear
    /// restore (only rillane-added lines disappear, device stays up) -> E8
    /// empty-table idempotency. The include uses a pid-derived /32 host route
    /// (multiple sessions share the kernel route table, so exclusive naming
    /// prevents collisions)
    #[tokio::test]
    async fn route_apply_clear_roundtrip() {
        if !tun_device_available() {
            return;
        }
        // The planner reads the global net_mark singleton - serialize with other
        // apply_desired tests; explicitly set mark=0 (this test does not
        // exercise the escape face, avoiding real ip rule changes)
        let _guard = ROUTE_TEST_LOCK.lock().await;
        rillane_core::net_mark::set_egress_fwmark(0);

        async fn route_show(query: &str) -> String {
            let out = Command::new("ip")
                .args(["route", "show", query])
                .output()
                .await
                .expect("ip route show");
            String::from_utf8_lossy(&out.stdout).into_owned()
        }

        let pid = std::process::id();
        let iface = format!("rillane2{pid:x}");
        let octet = ((pid % 200) + 20) as u8; // 20..=219, avoiding 0/1/255
        let prefix = format!("198.51.100.{octet}/32");

        let tun_cfg = TunConfig::default().with_name(iface.clone()).with_ipv4(
            Ipv4Addr::new(10, 197, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 197, 0, 1),
        );
        let mut tun = LinuxTunProvider::new(tun_cfg.clone());
        if let Err(e) = tun.create_interface().await {
            if is_permission_skip(&e) {
                eprintln!("skip: no CAP_NET_ADMIN - {e}");
                return;
            }
            panic!("create_interface failed: {e:#}");
        }
        tun.up_interface().await.expect("up_interface");

        let mut routing = RoutingConfig {
            enabled: true,
            ..RoutingConfig::default()
        };
        routing.rules.push(
            RouteRule::new(
                "include[0]".into(),
                RouteDestination::ipv4(Ipv4Addr::new(198, 51, 100, octet), 32).unwrap(),
            )
            .with_metric(77),
        );
        let mut mgr = LinuxRouteManager::new(routing).with_tun_config(tun_cfg);
        mgr.set_interface_name(iface.clone());
        mgr.set_device_up(true);

        // Baseline (also compatible with historical residue from pid reuse: all
        // assertions are relative to the baseline)
        let baseline = route_show(&prefix).await;

        // dry-run: planned includes the include host route, zero route-table
        // changes (§7.2)
        let out = mgr
            .apply_desired(true)
            .await
            .expect("dry-run should succeed");
        assert!(out.executed.is_empty() && out.rolled_back.is_empty());
        assert!(
            out.planned.iter().any(|s| s.argv().contains(&prefix)),
            "planned should contain the include host route: {:?}",
            out.planned
        );
        assert_eq!(
            route_show(&prefix).await,
            baseline,
            "dry-run makes no changes"
        );

        // apply x2: idempotent (replace + dedup booking) - unique prefix with
        // dev/metric in place
        mgr.apply_desired(false).await.expect("first apply");
        mgr.apply_desired(false)
            .await
            .expect("replay apply (idempotent)");
        let after = route_show(&prefix).await;
        let lines: Vec<&str> = after.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 1, "the prefix is unique after replay: {after}");
        assert!(
            lines[0].contains(&format!("dev {iface}")) && lines[0].contains("metric 77"),
            "dev/metric in place: {}",
            lines[0]
        );

        // status reconciliation: dedup booking is stable (addr + route, 2 entries),
        // device state complete
        let st = mgr.status();
        assert_eq!(st.applied.len(), 2, "dedup booking: {:?}", st.applied);
        assert!(st.applied.iter().any(|r| matches!(
            &r.step,
            AppliedStep::RouteReplaced { cidr, interface, .. }
                if *cidr == prefix && *interface == iface
        )));
        assert_eq!(st.device.as_deref(), Some(iface.as_str()));
        assert_eq!(st.mtu, Some(tun.config().mtu));
        assert!(st.up);

        // clear restore: only rillane-added lines disappear (back to baseline), the
        // ledger is cleared, the device stays up (§5)
        let undone = mgr.clear().await.expect("clear should succeed");
        assert_eq!(undone.len(), 2, "full undo in reverse order: {undone:?}");
        assert_eq!(
            route_show(&prefix).await,
            baseline,
            "back to baseline after clear"
        );
        let st = mgr.status();
        assert!(st.applied.is_empty());
        assert!(
            st.up,
            "the device stays up after clear (data face idles, §5)"
        );
        assert!(
            mgr.clear().await.unwrap().is_empty(),
            "with no steps, Ok with an empty table (E8 idempotent)"
        );

        // teardown: ledger to zero + device reclaimed
        mgr.set_device_up(false);
        mgr.clear_interface_name();
        tun.down_interface().await.expect("down_interface");
        tun.destroy_interface().await.expect("destroy_interface");
    }
}
