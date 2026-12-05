//! Split from network/linux.rs (>2000-line redline batch 2026-12-05): TUN device
//! plane (T1: /dev/net/tun ioctl, AsyncFd read/write, ip link/addr subprocesses).
//! Contents moved verbatim; no behavior or API change.
use std::{
    fmt, fs, io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, OwnedFd},
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use nix::{errno::Errno, libc};
use tokio::{io::unix::AsyncFd, process::Command};
use tracing::debug;

use crate::network::tun::{InterfaceStats, PacketInfo, PacketType, TunConfig, TunProvider};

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
pub(crate) fn build_iff_request(name: &str) -> Result<libc::ifreq> {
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
pub(crate) fn ifreq_name(req: &libc::ifreq) -> String {
    let raw: Vec<u8> = req
        .ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&raw).into_owned()
}

/// IPv4 dotted netmask -> prefix length (the CIDR half of `ip addr replace`)
pub(crate) fn netmask_prefix(netmask: Ipv4Addr) -> u8 {
    u32::from(netmask).leading_ones() as u8
}

/// §4.1: `ip` command construction and execution are separated - the
/// constructors below only assemble argv (including the program name) and do
/// not execute; execution goes through [`run_ip`] uniformly (E6/E7 semantics)
pub(crate) fn ip_argv_link_up(name: &str, mtu: u16) -> Vec<String> {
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

pub(crate) fn ip_argv_link_down(name: &str) -> Vec<String> {
    vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        "dev".into(),
        name.into(),
        "down".into(),
    ]
}

pub(crate) fn ip_argv_addr_replace(cidr: &str, name: &str) -> Vec<String> {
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
pub(crate) async fn run_ip(argv: &[String]) -> Result<()> {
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
pub(crate) fn ip_argv_route_replace(cidr: &str, iface: &str, metric: u32) -> Vec<String> {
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
pub(crate) fn ip_argv_route_del(cidr: &str, iface: &str) -> Vec<String> {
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
pub(crate) fn ip_argv_addr_del(cidr: &str, iface: &str) -> Vec<String> {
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
pub(crate) fn ip_argv_link_down_name(iface: &str) -> Vec<String> {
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
pub(crate) fn parse_tun_packet(data: &[u8]) -> Result<PacketInfo> {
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
