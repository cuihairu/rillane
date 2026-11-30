//! WireGuard egress connector implementation (system-level interface)
//!
//! Notes:
//! - This implementation creates/configures a WireGuard interface and injects routes
//!   (wg-quick style); it depends on system privileges.
//! - The forwarding stage dials via `net_mark::connect_tcp` (unified SO_MARK dial face);
//!   system routing then directs traffic into the WireGuard interface.

use std::{net::IpAddr, str::FromStr, sync::Arc};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use defguard_wireguard_rs::{net::IpAddrMask, Userspace, WGApi};
// Windows: defguard_wireguard_rs (0.8 through now) gates `mod wgapi_userspace` behind
// #[cfg(unix)] — `WGApi<Userspace>` has no `WireguardInterfaceApi` impl (the windows
// side only ships `WGApi<Kernel>` targeting the wireguard-windows service), so the
// interface-configuration symbols compile on unix only (see the ensure_interface gate below)
#[cfg(not(windows))]
use defguard_wireguard_rs::{key::Key, peer::Peer, InterfaceConfiguration, WireguardInterfaceApi};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
#[cfg(not(windows))]
use sha1::{Digest, Sha1};
use tokio::sync::OnceCell;

// on windows, ensure_interface takes the Err gate and interface-config fields are never read
#[cfg_attr(windows, allow(dead_code))]
pub struct WireguardConnector {
    egress_name: String,
    endpoint: String,
    private_key: String,
    public_key: String,
    address: String,
    allowed_ips: Option<Vec<String>>,
    preshared_key: Option<String>,
    persistent_keepalive: Option<u16>,
    listen_port: Option<u16>,
    mtu: Option<u16>,
    dns: Option<Vec<String>>,
    api: OnceCell<tokio::sync::Mutex<WGApi<Userspace>>>,
}

impl WireguardConnector {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        egress_name: String,
        endpoint: String,
        private_key: String,
        public_key: String,
        address: String,
        allowed_ips: Option<Vec<String>>,
        preshared_key: Option<String>,
        persistent_keepalive: Option<u16>,
        listen_port: Option<u16>,
        mtu: Option<u16>,
        dns: Option<Vec<String>>,
    ) -> Self {
        Self {
            egress_name,
            endpoint,
            private_key,
            public_key,
            address,
            allowed_ips,
            preshared_key,
            persistent_keepalive,
            listen_port,
            mtu,
            dns,
            api: OnceCell::new(),
        }
    }

    #[cfg(not(windows))]
    fn iface_candidates(&self) -> Vec<String> {
        let mut seed = [0u8; 8];
        {
            let mut hasher = Sha1::new();
            hasher.update(self.egress_name.as_bytes());
            let digest = hasher.finalize();
            seed.copy_from_slice(&digest[..8]);
        }

        #[cfg(target_os = "macos")]
        {
            // On macOS userspace implementation uses utunX interfaces.
            let start = u16::from_be_bytes([seed[0], seed[1]]) % 200 + 10;
            (0..32).map(|i| format!("utun{}", start + i)).collect()
        }

        #[cfg(not(target_os = "macos"))]
        {
            // Linux/FreeBSD: interface name length is typically <= 15.
            let hex = hex8(&seed);
            let mut name = format!("rillanewg-{}", &hex[..6]);
            if name.len() > 15 {
                name.truncate(15);
            }
            vec![name]
        }
    }

    #[cfg(not(windows))]
    fn parse_addresses(&self) -> Result<Vec<IpAddrMask>> {
        let parts = self
            .address
            .split([',', ' ', '\n', '\t', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        if parts.is_empty() {
            return Err(anyhow!("WireGuard address must not be empty"));
        }
        let mut out = Vec::new();
        for p in parts {
            let m =
                IpAddrMask::from_str(p).map_err(|_| anyhow!("invalid WireGuard address: {p}"))?;
            out.push(m);
        }
        Ok(out)
    }

    #[cfg(not(windows))]
    fn parse_allowed_ips(&self) -> Result<Vec<IpAddrMask>> {
        let Some(ips) = self.allowed_ips.clone() else {
            return Err(anyhow!(
                "WireGuard is missing allowed_ips (e.g. [\"10.0.0.0/24\"] or [\"0.0.0.0/0\", \"::/0\"])"
            ));
        };
        if ips.is_empty() {
            return Err(anyhow!(
                "WireGuard allowed_ips must not be empty (e.g. [\"0.0.0.0/0\", \"::/0\"])"
            ));
        };
        let mut out = Vec::new();
        for s in ips {
            let m = IpAddrMask::from_str(s.trim())
                .map_err(|_| anyhow!("invalid WireGuard allowed_ips: {s}"))?;
            out.push(m);
        }
        Ok(out)
    }

    #[cfg(not(windows))]
    fn parse_dns(&self) -> Result<Vec<IpAddr>> {
        let mut out = Vec::new();
        for s in self.dns.clone().unwrap_or_default() {
            let ip: IpAddr = s.parse().with_context(|| format!("invalid DNS IP: {s}"))?;
            out.push(ip);
        }
        Ok(out)
    }

    /// Windows side (compile-time gate + runtime Err, same stance as the four network
    /// factories that always Err off Linux): `WGApi<Userspace>` has no platform impl on
    /// windows; this connector is built around Userspace (wg-quick style), and Windows
    /// support will land with the platform face (V2).
    #[cfg(windows)]
    async fn ensure_interface(&self) -> Result<()> {
        Err(anyhow!(
            "WireGuard egress is not yet supported on Windows (WGApi<Userspace> has no platform impl)"
        ))
    }

    #[cfg(not(windows))]
    async fn ensure_interface(&self) -> Result<()> {
        self.api
            .get_or_try_init(|| async {
                let candidates = self.iface_candidates();
                let endpoint = self.endpoint.clone();
                let private_key = self.private_key.clone();
                let public_key = self.public_key.clone();
                let preshared_key = self.preshared_key.clone();
                let persistent_keepalive = self.persistent_keepalive;
                let listen_port = self.listen_port.unwrap_or(0);
                let mtu = self.mtu.map(u32::from);
                let addresses = self.parse_addresses()?;
                let allowed_ips = self.parse_allowed_ips()?;
                let dns = self.parse_dns()?;

                tokio::task::spawn_blocking(
                    move || -> Result<tokio::sync::Mutex<WGApi<Userspace>>> {
                        let mut last_err: Option<anyhow::Error> = None;
                        for ifname in candidates {
                            let mut wgapi = WGApi::<Userspace>::new(ifname.clone())
                                .context("failed to create WGApi")?;
                            match wgapi.create_interface() {
                                Ok(()) => {
                                    let mut peer = Peer::new(
                                        Key::try_from(public_key.as_str())
                                            .context("invalid WireGuard public_key")?,
                                    );
                                    peer.set_endpoint(&endpoint)
                                        .context("invalid WireGuard endpoint")?;
                                    peer.set_allowed_ips(allowed_ips.clone());
                                    if let Some(psk) = &preshared_key {
                                        peer.preshared_key = Some(
                                            Key::try_from(psk.as_str())
                                                .context("invalid WireGuard preshared_key")?,
                                        );
                                    }
                                    peer.persistent_keepalive_interval = persistent_keepalive;

                                    let iface = InterfaceConfiguration {
                                        name: ifname.clone(),
                                        prvkey: private_key.clone(),
                                        addresses: addresses.clone(),
                                        port: listen_port,
                                        peers: vec![peer.clone()],
                                        mtu,
                                        // New field since 0.11: None = leave the system FwMark untouched
                                        fwmark: None,
                                    };

                                    wgapi.configure_interface(&iface).map_err(|e| {
                                        anyhow!("failed to configure WireGuard interface: {e}")
                                    })?;

                                    // Add routes for AllowedIPs (wg-quick style).
                                    wgapi.configure_peer_routing(&iface.peers).map_err(|e| {
                                        anyhow!("failed to configure WireGuard peer routing: {e}")
                                    })?;

                                    if !dns.is_empty() {
                                        wgapi.configure_dns(&dns, &[]).map_err(|e| {
                                            anyhow!("failed to configure WireGuard DNS: {e}")
                                        })?;
                                    }

                                    tracing::info!(
                                        target: "rillane::wireguard",
                                        ifname = %ifname,
                                        endpoint = %endpoint,
                                        "WireGuard interface initialized"
                                    );

                                    return Ok(tokio::sync::Mutex::new(wgapi));
                                }
                                Err(e) => {
                                    last_err = Some(anyhow!(
                                        "failed to create WireGuard interface ({ifname}): {e}"
                                    ));
                                    continue;
                                }
                            }
                        }
                        Err(last_err
                            .unwrap_or_else(|| anyhow!("unable to create WireGuard interface")))
                    },
                )
                .await
                .context("WireGuard initialization task failed")?
            })
            .await?;

        Ok(())
    }
}

#[async_trait]
impl EgressConnector for WireguardConnector {
    fn name(&self) -> &'static str {
        "wireguard"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => {
                return Err(anyhow!(
                    "WireGuard connector currently supports TCP forwarding only"
                ))
            }
        }

        self.ensure_interface().await?;

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        // Unified dial via net_mark (SO_MARK escape face, networking.md §2; default 0 = no difference)
        let mut outbound = rillane_core::net_mark::connect_tcp(target.clone())
            .await
            .with_context(|| format!("failed to connect to target {target}"))?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(all(not(target_os = "macos"), not(windows)))]
fn hex8(bytes: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// WireGuard UDP egress connector (see udp-relay-path.md §3.5 notes).
///
/// Same architecture as the TCP face: this is a system interface (wg-quick style); the
/// UDP face does not build IP packets by hand — the local UDP socket `connect`s to the
/// target and kernel routing steers traffic into the wg interface.
/// - `allowed_ips` precheck: target IP outside every subnet → Route-class error
///   (§3.6: close mapping + clear decision); subnets are parsed at construction, so
///   config errors surface at startup.
/// - MTU cap: 80B is reserved for wg encapsulation overhead (worst-case IPv6);
///   oversized packets are dropped (R8) and classified as Timeout (mapping kept
///   until idle reclamation, drop counted as send_failed).
pub struct WireguardUdpConnector {
    allowed_ips: Vec<IpAddrMask>,
    mtu_cap: usize,
}

impl WireguardUdpConnector {
    pub fn new(allowed_ips: Option<Vec<String>>, mtu: Option<u16>) -> Result<Self> {
        let mut parsed = Vec::new();
        if let Some(ips) = &allowed_ips {
            for s in ips {
                let m = IpAddrMask::from_str(s.trim())
                    .map_err(|_| anyhow!("invalid WireGuard allowed_ips: {s}"))?;
                parsed.push(m);
            }
        }
        // interface MTU minus wg encapsulation overhead (worst case 80B); default to a conservative 1400
        let mtu_cap = match mtu {
            Some(m) if m >= 100 => (m as usize) - 80,
            Some(m) => return Err(anyhow!("WireGuard mtu is too small: {m}")),
            None => 1400,
        };
        Ok(Self {
            allowed_ips: parsed,
            mtu_cap,
        })
    }

    async fn resolve_target(&self, target: &FlowTarget) -> Result<std::net::SocketAddr> {
        let addr = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .with_context(|| format!("failed to resolve target {}:{}", target.host, target.port))?
            .next()
            .ok_or_else(|| anyhow!("failed to resolve target {}:{}", target.host, target.port))?;
        Ok(addr)
    }

    fn allowed_ips_contain(&self, ip: std::net::IpAddr) -> bool {
        if self.allowed_ips.is_empty() {
            return true; // no subnets configured: skip precheck, let kernel routing decide
        }
        self.allowed_ips.iter().any(|m| cidr_contains(m, ip))
    }
}

struct WgUdpRelay {
    socket: tokio::net::UdpSocket,
    target: FlowTarget,
    mtu_cap: usize,
}

#[async_trait]
impl rillane_core::udp::EgressUdpConnector for WireguardUdpConnector {
    fn name(&self) -> &str {
        "wireguard"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn rillane_core::udp::UdpRelay>> {
        let addr = self.resolve_target(&ctx.target).await?;
        if !self.allowed_ips_contain(addr.ip()) {
            return Err(anyhow!(
                "route unreachable: target {addr} is not within wireguard allowed_ips subnets"
            ));
        }
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = tokio::net::UdpSocket::bind(bind).await?;
        socket.connect(addr).await?;
        Ok(Arc::new(WgUdpRelay {
            socket,
            target: ctx.target,
            mtu_cap: self.mtu_cap,
        }))
    }
}

#[async_trait]
impl rillane_core::udp::UdpRelay for WgUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        if buf.len() > self.mtu_cap {
            return Err(anyhow!(
                "wireguard MTU limit exceeded: {} bytes > cap {} (excess dropped per R8)",
                buf.len(),
                self.mtu_cap
            ));
        }
        // already connected: kernel routing steers into the wg interface (target arg matches construction)
        Ok(self.socket.send(buf).await.map(|_| ())?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let n = self.socket.recv(buf).await?;
        Ok((self.target.clone(), n))
    }
}

/// CIDR subnet containment check (IpAddrMask in defguard_wireguard_rs 0.8 has no contains).
/// Address-family mismatch counts as not contained (a v4 subnet never contains a v6
/// target, and vice versa).
fn cidr_contains(m: &IpAddrMask, ip: std::net::IpAddr) -> bool {
    match (m.address, ip) {
        (IpAddr::V4(net), IpAddr::V4(a)) => {
            let cidr = m.cidr.min(32);
            let mask = if cidr == 0 {
                0
            } else {
                u32::MAX << (32 - cidr)
            };
            (u32::from(net) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(a)) => {
            let cidr = m.cidr.min(128);
            let mask = if cidr == 0 {
                0
            } else {
                u128::MAX << (128 - cidr)
            };
            (u128::from(net) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}
