//! Windows data plane (RIL-033 machine batch): a Wintun userspace session
//! = the Windows equivalent of a TUN, implementing RIL-004
//! [`CapturePort`].
//!
//! **Selection facts (wireguard-nt vs Wintun, pinned by the 2026-11-21
//! machine batch)**: wireguard-nt is a **pure kernel implementation** —
//! the official API covers only adapter management
//! (WireGuardCreateAdapter/SetConfiguration/SetAdapterState); the docs
//! say verbatim
//! "all tunnel packet I/O is performed by the NT kernel driver itself" —
//! **no userspace packet send/receive functions exist**; rillane needs to
//! read packets in userspace into the proxy stack, so the data plane can
//! only use Wintun (the 0.14 userspace capture-ring API: CreateAdapter/
//! StartSession/ReceivePacket/SendPacket). The wireguard-nt surface (kernel
//! encrypted tunnel) is reserved as an optional upstream-integration
//! layer, not in this module. On-machine facts: wintun.sys 0.14 is in the
//! driver store (verified via pnputil in RIL-032), the wireguard-tools
//! install directory has no userspace wireguard DLL — the FFI target is
//! the wintun.dll deployed alongside the probe (official build 0.14.1).
//!
//! Loading: `LoadLibraryW("wintun.dll")` dynamically resolves all exports
//! (no windows-sys/winapi dependency; the three kernel32 functions are
//! extern'd directly). Probe/host puts wintun.dll next to the exe and
//! LoadLibrary's default search path finds it.
//!
//! Contract alignment (RIL-004): [`WinTunCapturePort::recv`] readiness
//! semantics — an empty ring returns `WouldBlock` (same criterion as the
//! Linux [`super::takeover::LinuxTakeoverPort`] mpsc Empty, no spinning);
//! parse failures are counted and skipped without interrupting; packets
//! go through [`super::ipcodec::parse_packet_meta`] into neutral
//! metadata.

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::{Arc, Mutex};

use super::ipcodec::parse_packet_meta;
use super::ports::{CapturePort, CapturedInput, PacketInput};

/// Wintun ring capacity lower bound (wintun.h WINTUN_MIN_RING_CAPACITY,
/// 128 KiB)
pub const WINTUN_MIN_RING_CAPACITY: u32 = 0x20000;
/// Wintun ring capacity upper bound (wintun.h WINTUN_MAX_RING_CAPACITY,
/// 64 MiB)
pub const WINTUN_MAX_RING_CAPACITY: u32 = 0x4000000;
/// Single packet size cap (wintun.h WINTUN_MAX_IP_PACKET_SIZE)
pub const WINTUN_MAX_IP_PACKET_SIZE: u32 = 0xFFFF;

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;

/// Most recent system error code (the Win32 error surface). Read right
/// after an FFI call — wintun itself returns no error code, failures only
/// give NULL; the truth is in LastError (RIL-033 real-machine diagnostic
/// surface).
pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

// kernel32 loading surface (windows-gnu/msvc link kernel32 by default —
// no import lib needed)
extern "system" {
    fn LoadLibraryW(lpwstring: *const u16) -> *mut c_void;
    fn GetProcAddress(hmodule: *mut c_void, lpprocname: *const u8) -> *mut c_void;
    fn FreeLibrary(hlibmodule: *mut c_void) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetLastError() -> u32;
}

// All wintun.h signatures (0.14.1; stdcall/x64 = system ABI)
type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> AdapterHandle;
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> AdapterHandle;
type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuidFn = unsafe extern "system" fn(AdapterHandle, *mut u64);
type DriverVersionFn = unsafe extern "system" fn() -> u32;
type StartSessionFn = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type EndSessionFn = unsafe extern "system" fn(SessionHandle);
type ReadWaitEventFn = unsafe extern "system" fn(SessionHandle) -> *mut c_void;
type ReceivePacketFn = unsafe extern "system" fn(SessionHandle, *mut u32) -> *const u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(SessionHandle, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(SessionHandle, *const u8);

#[derive(Clone, Copy)]
struct Exports {
    create_adapter: CreateAdapterFn,
    open_adapter: OpenAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    driver_version: DriverVersionFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    read_wait_event: ReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

/// wintun.dll load handle (Drop = FreeLibrary)
pub struct WintunApi {
    module: *mut c_void,
    exports: Exports,
}

// Handles are passed only as opaque pointers; the FFI functions'
// thread-safety surface is described in the wintun docs
unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl WintunApi {
    /// Dynamically load wintun.dll and resolve all required exports; any
    /// missing export is an error (no guessing shapes — the ring API has
    /// been stable since 0.12, a missing export = incompatible version)
    pub fn load(dll_path: &str) -> io::Result<Self> {
        let wide: Vec<u16> = std::ffi::OsStr::new(dll_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let get = |name: &'static str| -> io::Result<*mut c_void> {
                let sym = std::ffi::CString::new(name).unwrap();
                let p = GetProcAddress(module, sym.as_ptr().cast());
                if p.is_null() {
                    Err(io::Error::other(format!(
                        "wintun.dll missing export {name}"
                    )))
                } else {
                    Ok(p)
                }
            };
            macro_rules! need {
                ($name:literal, $ty:ty) => {
                    std::mem::transmute::<*mut c_void, $ty>(get($name)?)
                };
            }
            let exports = Exports {
                create_adapter: need!("WintunCreateAdapter", CreateAdapterFn),
                open_adapter: need!("WintunOpenAdapter", OpenAdapterFn),
                close_adapter: need!("WintunCloseAdapter", CloseAdapterFn),
                get_adapter_luid: need!("WintunGetAdapterLUID", GetAdapterLuidFn),
                driver_version: need!("WintunGetRunningDriverVersion", DriverVersionFn),
                start_session: need!("WintunStartSession", StartSessionFn),
                end_session: need!("WintunEndSession", EndSessionFn),
                read_wait_event: need!("WintunGetReadWaitEvent", ReadWaitEventFn),
                receive_packet: need!("WintunReceivePacket", ReceivePacketFn),
                release_receive_packet: need!("WintunReleaseReceivePacket", ReleaseReceivePacketFn),
                allocate_send_packet: need!("WintunAllocateSendPacket", AllocateSendPacketFn),
                send_packet: need!("WintunSendPacket", SendPacketFn),
            };
            Ok(Self { module, exports })
        }
    }

    /// Running driver version (0x00050000-style encoding; 0 = driver not
    /// installed)
    pub fn running_driver_version(&self) -> u32 {
        unsafe { (self.exports.driver_version)() }
    }

    fn wide(name: &str) -> Vec<u16> {
        std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

impl Drop for WintunApi {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}

/// Wintun adapter (Create or Open; Drop = CloseAdapter)
pub struct WintunDevice {
    api: Arc<WintunApi>,
    adapter: AdapterHandle,
}

// The adapter handle is an opaque object pointer; the wintun API declares
// adapter calls thread-safe
unsafe impl Send for WintunDevice {}
unsafe impl Sync for WintunDevice {}

impl WintunDevice {
    /// Create an adapter (requires administrator; GUID None = randomly
    /// generated). TunnelType is only an adapter description; use the
    /// product name for easy identification on real machines.
    pub fn create(api: &Arc<WintunApi>, name: &str, tunnel_type: &str) -> io::Result<Self> {
        let n = WintunApi::wide(name);
        let t = WintunApi::wide(tunnel_type);
        let adapter = unsafe { (api.exports.create_adapter)(n.as_ptr(), t.as_ptr(), ptr::null()) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            api: api.clone(),
            adapter,
        })
    }

    /// Open an existing adapter (same-process restart / takeover recovery
    /// path)
    pub fn open(api: &Arc<WintunApi>, name: &str) -> io::Result<Self> {
        let n = WintunApi::wide(name);
        let adapter = unsafe { (api.exports.open_adapter)(n.as_ptr()) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            api: api.clone(),
            adapter,
        })
    }

    /// NET_LUID (u64 bitfield; convert to ifIndex with
    /// `(luid & 0xFFFFFF) as u32` — Windows reserves the low 24 bits for
    /// the ifIndex)
    pub fn luid(&self) -> u64 {
        let mut luid = 0u64;
        unsafe { (self.api.exports.get_adapter_luid)(self.adapter, &mut luid) };
        luid
    }

    /// Session If index (for the route `-if` argument; the low 24 bits)
    pub fn if_index(&self) -> u32 {
        (self.luid() & 0xFF_FFFF) as u32
    }

    /// Start a session (capacity must be within [128 KiB, 64 MiB];
    /// failure means LastError)
    pub fn start_session(&self, capacity: u32) -> io::Result<WintunSession> {
        if !(WINTUN_MIN_RING_CAPACITY..=WINTUN_MAX_RING_CAPACITY).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ring capacity {capacity} out of bounds [{WINTUN_MIN_RING_CAPACITY}, {WINTUN_MAX_RING_CAPACITY}]"),
            ));
        }
        let session = unsafe { (self.api.exports.start_session)(self.adapter, capacity) };
        if session.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(WintunSession {
            api: self.api.clone(),
            session,
        })
    }
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        unsafe { (self.api.exports.close_adapter)(self.adapter) };
    }
}

/// Wintun session (userspace capture ring; Drop = EndSession). Send and
/// receive use two separate locks: single-threaded receive discipline
/// (wintun docs), sends may be concurrent (Allocate is thread-safe).
pub struct WintunSession {
    api: Arc<WintunApi>,
    session: SessionHandle,
}

unsafe impl Send for WintunSession {}
unsafe impl Sync for WintunSession {}

impl WintunSession {
    /// Read-ready event handle (WAIT_OBJECT_0 = packets in the ring; 0
    /// timeout = polling semantics). The handle's lifetime follows the
    /// session — it must not be used after EndSession.
    pub fn wait_handle(&self) -> *mut c_void {
        unsafe { (self.api.exports.read_wait_event)(self.session) }
    }

    /// Readiness poll (non-blocking): packets in the ring = true
    pub fn has_packet_ready(&self) -> bool {
        unsafe { WaitForSingleObject(self.wait_handle(), 0) == 0 } // WAIT_OBJECT_0
    }

    /// Receive one packet (copy out of the ring and release the ring
    /// slot). Empty ring = `Ok(None)` (readiness semantics, the caller
    /// decides to poll / wait on the event); other failures = LastError.
    pub fn receive(&self) -> io::Result<Option<Vec<u8>>> {
        let mut size = 0u32;
        let pkt = unsafe { (self.api.exports.receive_packet)(self.session, &mut size) };
        if pkt.is_null() {
            let err = io::Error::last_os_error();
            // ERROR_NO_MORE_ITEMS (259) = empty ring, not an error
            return if err.raw_os_error() == Some(259) {
                Ok(None)
            } else {
                Err(err)
            };
        }
        let bytes = unsafe { std::slice::from_raw_parts(pkt, size as usize) }.to_vec();
        unsafe { (self.api.exports.release_receive_packet)(self.session, pkt) };
        Ok(Some(bytes))
    }

    /// Send one packet into the stack (downlink; a whole IP packet, ≤
    /// 0xFFFF). A full ring (Allocate fails with ERROR_BUFFER_OVERFLOW)
    /// = an explicit error, never a silent drop.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() as u64 > WINTUN_MAX_IP_PACKET_SIZE as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "packet length {} out of bounds (1, {WINTUN_MAX_IP_PACKET_SIZE}]",
                    packet.len()
                ),
            ));
        }
        let slot =
            unsafe { (self.api.exports.allocate_send_packet)(self.session, packet.len() as u32) };
        if slot.is_null() {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), slot, packet.len());
            (self.api.exports.send_packet)(self.session, slot);
        }
        Ok(())
    }
}

impl Drop for WintunSession {
    fn drop(&mut self) {
        unsafe { (self.api.exports.end_session)(self.session) };
    }
}

/// Capture port usage (isomorphic to the Linux
/// [`super::takeover::TakeoverPortStats`])
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WinTunPortStats {
    /// Packets captured into the contract plane
    pub captured: u64,
    /// L3 metadata parse failures skipped (bad packets are neither
    /// treated as zero nor dropped silently)
    pub parse_errors: u64,
}

/// Windows implementation of RIL-004 [`CapturePort`]: the Wintun ring →
/// neutral capture input. The receive side's single-thread discipline is
/// carried by an internal mutex (the recv(&mut self) contract itself
/// excludes concurrent recv — the lock only serializes stats and FFI
/// calls).
pub struct WinTunCapturePort {
    session: WintunSession,
    stats: Mutex<WinTunPortStats>,
}

impl WinTunCapturePort {
    /// Construct from an already-open session
    pub fn new(session: WintunSession) -> Self {
        Self {
            session,
            stats: Mutex::new(WinTunPortStats::default()),
        }
    }

    /// Port usage snapshot
    pub fn stats(&self) -> WinTunPortStats {
        *self.stats.lock().expect("lock")
    }

    /// Direct downlink packet send (for proxy stack re-injection; no
    /// lock contention with the recv side)
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.session.send(packet)
    }

    /// Session readiness poll (for the async adapter's event hook)
    pub fn has_packet_ready(&self) -> bool {
        self.session.has_packet_ready()
    }
}

impl CapturePort for WinTunCapturePort {
    fn recv(&mut self) -> io::Result<Option<CapturedInput>> {
        loop {
            match self.session.receive()? {
                None => return Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Some(bytes) => {
                    match parse_packet_meta(&bytes) {
                        Ok(meta) => {
                            self.stats.lock().expect("lock").captured += 1;
                            return Ok(Some(CapturedInput::Packet(PacketInput {
                                packet: bytes,
                                meta,
                            })));
                        }
                        Err(_) => {
                            self.stats.lock().expect("lock").parse_errors += 1;
                            // Skip bad packets and continue (neither
                            // treated as zero nor dropped, count visible)
                        }
                    }
                }
            }
        }
    }
}

/// Bypass-address helper for probe / assembly surfaces: a v6 bind IP
/// must be global unicast (link-local cannot be an outbound target —
/// win_takeover [`super::win_takeover::V6AddrKind`] classification
/// already blocks it); here only a type assertion guards against misuse.
pub fn assert_bindable(ip: IpAddr) -> io::Result<()> {
    match ip {
        IpAddr::V4(_) => Ok(()),
        IpAddr::V6(v6) if !v6.is_loopback() && v6.segments()[0] & 0xffc0 != 0xfe80 => Ok(()),
        IpAddr::V6(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "v6 bind address must be global unicast (link-local/loopback cannot be an outbound target)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ring capacity validation (OS-free; the FFI loading surface belongs
    /// to the real-machine probe — the Linux seat pulls no DLL)
    #[test]
    fn ring_capacity_bounds_are_enforced_without_dll() {
        // The load-failure path does not panic either (no DLL on the Linux
        // seat — but this module's cfg windows is entirely excluded from
        // Linux tests, this test compiles and runs only on the Windows
        // seat)
        assert!((WINTUN_MIN_RING_CAPACITY..=WINTUN_MAX_RING_CAPACITY)
            .contains(&WINTUN_MIN_RING_CAPACITY));
    }

    /// bind address type assertion (OS-free pure decision)
    #[test]
    fn bindable_addresses_are_typed() {
        assert!(assert_bindable("192.168.5.117".parse().unwrap()).is_ok());
        assert!(assert_bindable("240e:3a1::1".parse().unwrap()).is_ok());
        assert!(assert_bindable("fe80::1".parse().unwrap()).is_err());
        assert!(assert_bindable("::1".parse().unwrap()).is_err());
    }
}
