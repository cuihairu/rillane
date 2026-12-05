//! Windows TUN device provider (RIL-044 production assembly): implements the
//! platform-neutral [`TunProvider`] trait over the RIL-033 Wintun capture
//! ring ([`super::win_tun`]) — the Windows counterpart of LinuxTunProvider
//! (network/linux/tun.rs §1.1/§1.2).
//!
//! Lifecycle (the method contract mirrors the Linux provider):
//! - `create_interface` = resolve wintun.dll (RILLANE_WINTUN_DLL env, else
//!   exe-adjacent) → `WintunApi::load` → `WintunDevice::create` (existing
//!   name → `open` reuse, E3 EEXIST mirror) → `start_session` → spawn the
//!   dedicated reader thread;
//! - `read_packet` = the reader thread drains the ring (`has_packet_ready`
//!   poll + `receive`) into a tokio channel; this side just awaits the
//!   channel and integrates `PacketInfo` (E9 bad packets dropped + counted
//!   without breaking the stream — same as Linux);
//! - `write_packet` = `WintunSession::send` (send is thread-safe per the
//!   wintun discipline; ring-full = ERROR_BUFFER_OVERFLOW, a transient
//!   condition → dropped + counted, never killing the loop — unlike the
//!   Linux fd face where a write error means the device is gone and is
//!   propagated);
//! - `configure_ip` = netsh static address per family through
//!   [`super::win_net::win_step_executor`] (route/DNS decisions stay with
//!   the Windows route manager — `configure_routing` delegates, same as
//!   Linux);
//! - `destroy_interface` = stop the reader (bounded join ≤ poll period),
//!   drop the session (EndSession) then the adapter (CloseAdapter) — the
//!   reader never outlives the session, so no receive-after-end race.
//!
//! Honest notes:
//! - the reader poll is a 20 ms `has_packet_ready` loop (the readiness
//!   event handle supports blocking waits — a WaitForSingleObject-based
//!   wait is the latency polish, fine for the MVP batch);
//! - `up_interface`/`down_interface` only flip the bookkeeping flag: a
//!   Wintun adapter is admin-up from creation (there is no `ip link set`
//!   equivalent to run).
//!
//! cfg windows: the whole module dereferences the wintun FFI surface and is
//! real-machine-verified on the imac acceptance batch (evidence:
//! docs/acceptance-evidence/ril-044-process-e2e.md once wired).

use std::{
    fmt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::debug;

use super::tun::{parse_ip_packet, InterfaceStats, PacketInfo, TunConfig, TunProvider};
use super::win_net::win_step_executor;
use super::win_tun::{WintunApi, WintunDevice, WintunSession};

/// Reader → run-loop channel capacity (packet burst buffer; the Linux face
/// is an fd with kernel backpressure, this is the userspace equivalent)
const READER_CHANNEL_CAP: usize = 1024;
/// Reader poll interval when the ring is empty (see the module header note
/// on the blocking-wait polish)
const READER_POLL: Duration = Duration::from_millis(20);
/// Session ring capacity (4 MiB — comfortably above the 128 KiB minimum,
/// ~2700 full-MTU packets; bounded well below the 64 MiB maximum)
const RING_CAPACITY: u32 = 0x400000;
/// ERROR_BUFFER_OVERFLOW (ring full at send — transient, dropped + counted)
const ERROR_BUFFER_OVERFLOW: i32 = 111;
/// Default adapter name when TunConfig.name is absent (the route manager
/// resolves the If index from this same name)
const DEFAULT_ADAPTER_NAME: &str = "rillane";

/// Windows TUN device provider: owns the Wintun adapter + session and the
/// reader-thread bridge (see the module header for the lifecycle).
pub struct WinTunProvider {
    config: TunConfig,
    /// Adapter name (the one given to WintunCreateAdapter — the route
    /// manager and netsh address both key off this name)
    name: String,
    /// The adapter must outlive the session (CloseAdapter invalidates the
    /// ring); field order matters for Drop: session first, adapter last
    session: Option<Arc<WintunSession>>,
    adapter: Option<Arc<WintunDevice>>,
    /// Reader thread handle (exits on `stop` or receiver disconnect)
    reader: Option<std::thread::JoinHandle<()>>,
    /// Reader → read_packet channel (recreated per create_interface)
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    /// Reader stop flag
    stop: Arc<AtomicBool>,
    up: bool,
    stats: InterfaceStats,
}

impl fmt::Debug for WinTunProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The session/adapter hold raw FFI handles; render only open/closed
        // state (same discipline as the Linux provider's Debug).
        f.debug_struct("WinTunProvider")
            .field("name", &self.name)
            .field("session_open", &self.session.is_some())
            .field("up", &self.up)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WinTunProvider {
    /// Creates the provider (does not touch the device; adapter + session
    /// happen in [`Self::create_interface`])
    pub fn new(config: TunConfig) -> Self {
        Self {
            name: config
                .name
                .clone()
                .unwrap_or_else(|| DEFAULT_ADAPTER_NAME.to_string()),
            config,
            session: None,
            adapter: None,
            reader: None,
            rx: None,
            stop: Arc::new(AtomicBool::new(false)),
            up: false,
            stats: InterfaceStats::default(),
        }
    }

    /// wintun.dll resolution: RILLANE_WINTUN_DLL env var first, else
    /// exe-adjacent (`<exe dir>\wintun.dll`) — the deployment contract is
    /// "the dll sits next to rillaned.exe" (the e2e evidence documents the
    /// placement); neither present → explicit error with both faces named.
    fn resolve_dll() -> Result<PathBuf> {
        if let Ok(p) = std::env::var("RILLANE_WINTUN_DLL") {
            let path = PathBuf::from(&p);
            if path.is_file() {
                return Ok(path);
            }
            return Err(anyhow!(
                "RILLANE_WINTUN_DLL={p} does not point at an existing file"
            ));
        }
        let exe = std::env::current_exe().context("failed to locate the current exe")?;
        let dir = exe
            .parent()
            .ok_or_else(|| anyhow!("exe path has no parent directory"))?;
        let path = dir.join("wintun.dll");
        if path.is_file() {
            return Ok(path);
        }
        Err(anyhow!(
            "wintun.dll not found: set RILLANE_WINTUN_DLL or place wintun.dll \
             next to the executable ({})",
            path.display()
        ))
    }

    fn ensure_created(&self) -> Result<Arc<WintunSession>> {
        self.session
            .clone()
            .ok_or_else(|| anyhow!("TUN device not created - call create_interface first"))
    }

    /// Stops and joins the reader thread (bounded: the poll loop checks the
    /// flag every READER_POLL). Must run before the session/adapter are
    /// dropped so the thread never touches an ended session.
    fn stop_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            self.stop.store(true, Ordering::Relaxed);
            let _ = reader.join();
            debug!(target: "rillane::tun", name = %self.name, "reader thread stopped");
        }
        self.rx = None;
    }
}

#[async_trait]
impl TunProvider for WinTunProvider {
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
        if self.session.is_some() {
            return Ok(()); // idempotent (same criterion as E16)
        }

        let dll = Self::resolve_dll()?;
        let api = Arc::new(
            WintunApi::load(dll.to_string_lossy().as_ref())
                .with_context(|| format!("failed to load wintun.dll from {}", dll.display()))?,
        );

        let requested = self
            .config
            .name
            .clone()
            .unwrap_or_else(|| DEFAULT_ADAPTER_NAME.to_string());
        // Same-name adapter left over from a previous crashed run: create
        // fails → reuse it (the E3 EEXIST mirror; opening keeps the session
        // semantics identical)
        let adapter = match WintunDevice::create(&api, &requested, "rillane") {
            Ok(adapter) => adapter,
            Err(create_err) => WintunDevice::open(&api, &requested).map_err(|open_err| {
                anyhow!(
                    "Wintun adapter {requested:?} create failed ({create_err}) \
                         and open-for-reuse failed too ({open_err})"
                )
            })?,
        };
        let adapter = Arc::new(adapter);
        let session = Arc::new(
            adapter
                .start_session(RING_CAPACITY)
                .context("failed to start the Wintun session")?,
        );

        // Reader-thread bridge (see the module header): owns the receive
        // face exclusively (wintun receive is single-thread discipline),
        // exits on stop or receiver disconnect. Adapter name readback: the
        // name is the one we gave (Wintun keeps it) — no TUNGETIFF
        // equivalent to wait for.
        self.name = requested;
        let (tx, rx) = mpsc::channel(READER_CHANNEL_CAP);
        let stop = Arc::new(AtomicBool::new(false));
        let reader_session = Arc::clone(&session);
        let reader_stop = Arc::clone(&stop);
        let reader_name = self.name.clone();
        let reader = std::thread::Builder::new()
            .name(format!("win-tun-read-{reader_name}"))
            .spawn(move || loop {
                if reader_stop.load(Ordering::Relaxed) {
                    break;
                }
                if !reader_session.has_packet_ready() {
                    std::thread::sleep(READER_POLL);
                    continue;
                }
                match reader_session.receive() {
                    Ok(Some(pkt)) => {
                        if tx.blocking_send(pkt).is_err() {
                            // receiver gone: the provider was destroyed
                            break;
                        }
                    }
                    // Empty ring: readiness race between the event poll and
                    // another (none expected — we are the only receiver),
                    // keep polling
                    Ok(None) => continue,
                    Err(e) => {
                        // Session dead (adapter gone): exit, read_packet
                        // surfaces E8 on the next await
                        debug!(target: "rillane::tun", name = %reader_name, error = %e, "reader exiting on session error");
                        break;
                    }
                }
            })
            .context("failed to spawn the Wintun reader thread")?;

        self.session = Some(session);
        self.adapter = Some(adapter);
        self.reader = Some(reader);
        self.rx = Some(rx);
        self.stop = stop;
        debug!(target: "rillane::tun", name = %self.name, mtu = self.config.mtu, "Windows TUN device created");
        Ok(())
    }

    async fn destroy_interface(&mut self) -> Result<()> {
        if self.session.is_some() {
            // Reader first (see stop_reader: no receive-after-EndSession)
            self.stop_reader();
            // Drop session (EndSession) then adapter (CloseAdapter) — field
            // order gives the right sequence
            self.session = None;
            self.adapter = None;
            debug!(target: "rillane::tun", name = %self.name, "Windows TUN device destroyed");
        }
        self.up = false;
        Ok(())
    }

    async fn up_interface(&mut self) -> Result<()> {
        self.ensure_created()?;
        // A Wintun adapter is admin-up from creation; no link-state command
        // exists to run (honest bookkeeping only)
        self.up = true;
        Ok(())
    }

    async fn down_interface(&mut self) -> Result<()> {
        if self.session.is_none() {
            return Ok(()); // idempotent (E16)
        }
        self.up = false;
        Ok(())
    }

    async fn configure_ip(&mut self) -> Result<()> {
        let exec = win_step_executor();
        let name = self.name.clone();
        let mut configured = false;
        if let Some(v4) = self.config.ipv4_addr {
            let mask = self
                .config
                .ipv4_netmask
                .map(|m| m.to_string())
                .unwrap_or_else(|| "255.255.255.255".to_string());
            let argv = vec![
                "netsh".to_string(),
                "interface".to_string(),
                "ipv4".to_string(),
                "set".to_string(),
                "address".to_string(),
                format!("name={name}"),
                "source=static".to_string(),
                format!("addr={v4}"),
                format!("mask={mask}"),
            ];
            exec(&argv).map_err(|e| anyhow!("netsh ipv4 set address failed: {e}"))?;
            configured = true;
        }
        if let Some(v6) = self.config.ipv6_addr {
            let argv = vec![
                "netsh".to_string(),
                "interface".to_string(),
                "ipv6".to_string(),
                "set".to_string(),
                "address".to_string(),
                format!("interface={name}"),
                format!("address={v6}"),
            ];
            exec(&argv).map_err(|e| anyhow!("netsh ipv6 set address failed: {e}"))?;
            configured = true;
        }
        if !configured {
            debug!(target: "rillane::tun", name = %self.name, "no address to configure, passing through");
        }
        Ok(())
    }

    async fn configure_routing(&mut self) -> Result<()> {
        // Delegation point = WinRouteManager (TunIngress owns device+routes,
        // §2.6/§6-7 — same shape as the Linux provider)
        Err(anyhow!(
            "configure_routing delegates to WinRouteManager - routing lands there (tun-dataplane.md §1.3)"
        ))
    }

    async fn configure_dns(&mut self) -> Result<()> {
        // MVP passthrough (mirror of the Linux face): TunConfig.dns_servers
        // is only recorded; the route plane owns any DNS compensation
        Ok(())
    }

    async fn read_packet(&mut self) -> Result<(Bytes, PacketInfo)> {
        let rx = self
            .rx
            .as_mut()
            .ok_or_else(|| anyhow!("TUN device not created - call create_interface first"))?;
        loop {
            let data = rx.recv().await.ok_or_else(|| {
                anyhow!(
                    "TUN packet read failed (E8): reader thread exited \
                     (session closed or adapter gone)"
                )
            })?;
            // PacketInfo integration (E9: bad packets dropped + counted,
            // without breaking the read stream — same as Linux)
            let info = match parse_ip_packet(&data) {
                Ok(info) => info,
                Err(e) => {
                    self.stats.receive_errors += 1;
                    debug!(target: "rillane::tun", error = %e, "TUN packet parse failed, dropped (E9)");
                    continue;
                }
            };
            self.stats.packets_received += 1;
            self.stats.bytes_received += data.len() as u64;
            return Ok((Bytes::from(data), info));
        }
    }

    async fn write_packet(&mut self, packet: Bytes) -> Result<()> {
        let session = self.ensure_created()?;
        match session.send(packet.as_ref()) {
            Ok(()) => {
                self.stats.packets_sent += 1;
                self.stats.bytes_sent += packet.len() as u64;
                Ok(())
            }
            Err(e) if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW) => {
                // Ring full = the stack is not draining fast enough: a
                // transient condition on the wintun face — drop + count,
                // never kill the run loop (the fd face propagates because a
                // TUN fd write error means the device is gone; this one
                // recovers by itself)
                self.stats.send_errors += 1;
                debug!(target: "rillane::tun", len = packet.len(), "send ring full, packet dropped (transient overflow)");
                Ok(())
            }
            Err(e) => {
                self.stats.send_errors += 1;
                Err(anyhow!(e).context("TUN packet write failed"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Provider construction must not touch the system (no dll load, no
    /// adapter); name resolution from the config, defaulting to the
    /// route-manager-visible adapter name.
    #[test]
    fn new_resolves_adapter_name() {
        let mut cfg = TunConfig::default();
        cfg.name = Some("rillane-e2e".to_string());
        let p = WinTunProvider::new(cfg.clone());
        assert_eq!(p.name(), "rillane-e2e");
        assert!(!p.is_up());
        assert_eq!(p.mtu(), cfg.mtu);

        let p2 = WinTunProvider::new(TunConfig::default());
        assert_eq!(
            p2.name(),
            DEFAULT_ADAPTER_NAME,
            "unnamed config -> default adapter name"
        );
    }

    /// Method calls before create_interface fail with the E16-precondition
    /// wording (same contract as the Linux provider).
    #[tokio::test]
    async fn pre_create_calls_fail_cleanly() {
        let mut p = WinTunProvider::new(TunConfig::default());
        let err = p.read_packet().await.err().expect("read fails").to_string();
        assert!(err.contains("create_interface first"), "got: {err}");
        let err = p
            .write_packet(Bytes::from_static(b"\x45"))
            .await
            .err()
            .expect("write fails")
            .to_string();
        assert!(err.contains("create_interface first"), "got: {err}");

        let err = p
            .configure_routing()
            .await
            .err()
            .expect("configure_routing delegates to the route manager");
        assert!(err.to_string().contains("WinRouteManager"), "got: {err}");

        // configure_dns = MVP passthrough
        p.configure_dns().await.expect("dns passthrough");
    }
}
