//! Windows process-ownership real-machine IO plane (RIL-034 machine
//! batch): iphlpapi table probe + kernel32 identity source, assembled into
//! [`super::win_owner::WinOwnerResolver::with_real_sources`].
//!
//! FFI surface (same discipline as [`super::win_tun`]: iphlpapi is not a
//! default-linked library so it goes through `LoadLibraryW`/
//! `GetProcAddress` dynamic resolution, kernel32 is extern'd directly, no
//! windows-sys/winapi dependency):
//! - **Table probe** `GetExtendedTcpTable`/`GetExtendedUdpTable`
//!   (`*_OWNER_PID` table classes — OWNER_MODULE's start-time column is
//!   the connection creation time, not the process start time, so the gap
//!   noted in the module header does not disappear by switching table
//!   class; take the simpler OWNER_PID). Byte order (to be verified on
//!   real machines, self-checked by probe P0): addresses network order
//!   (`Ipv4Addr::from(u32::from_be(raw))`), ports take the low 16 bits in
//!   network order (`u16::from_be((raw & 0xFFFF) as u16)`) — any decode
//!   error would leave the probe unable to find its own row by known
//!   port, surfacing immediately on the machine.
//! - **Identity source** `OpenProcess`(PROCESS_QUERY_LIMITED_INFORMATION)
//!   and `GetProcessTimes`(creation time FILETIME→Unix ms) +
//!   `QueryFullProcessImageNameW`(full path). OpenProcess failure (process
//!   already exited / protected process PPL refusal) → `None` — contract
//!   criterion (win_owner module header): any identity source miss is
//!   NotFound, no distinction between "just exited" and "denied"; the
//!   decision layer's PermissionDenied comes only from the table probe's
//!   Denied.
//! - **Error mapping**: table read `ERROR_ACCESS_DENIED`(5) → `Denied`;
//!   insufficient buffer (122) retries with the returned size (up to 5
//!   times, the table can grow between calls); other non-zero codes →
//!   print diagnostics then conservatively treat as `Denied` (prefer a
//!   PermissionDenied that probes fresh every query over poisoning the
//!   NotFound negative cache — mislabeling "socket closed" would pollute
//!   the negative cache).
//! - The UDP table has no remote column, match by local side (address +
//!   port); TCP matches on the local+remote four-tuple (TIME_WAIT rows
//!   carry OwningPid=0; pid 0 into the identity source will always fail
//!   OpenProcess → NotFound, semantically correct with no special case).
//! - Named gaps: `user_id` is always None (the Windows token RID criterion
//!   belongs to a later batch, not disguised with Linux uid semantics);
//!   `comm_truncated` is always false (Windows paths have no Linux comm
//!   15-char truncation semantics).

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr;
use std::sync::{Arc, OnceLock};

use super::owner::{ConnectionKey, ProcessIdentity};
use super::ports::TransportProtocol;
use super::win_owner::{TableProbe, WinIdentitySource, WinTableProbe};

// kernel32 (default-linked by windows-gnu/msvc — no import lib needed)
extern "system" {
    fn LoadLibraryW(lpwstring: *const u16) -> *mut c_void;
    fn GetProcAddress(hmodule: *mut c_void, lpprocname: *const u8) -> *mut c_void;
    fn OpenProcess(dwdesiredaccess: u32, binherithandle: i32, dwprocessid: u32) -> *mut c_void;
    fn GetProcessTimes(
        hprocess: *mut c_void,
        lpcreationtime: *mut FileTime,
        lpexittime: *mut FileTime,
        lpkernelfiletime: *mut FileTime,
        lpusertime: *mut FileTime,
    ) -> i32;
    fn QueryFullProcessImageNameW(
        hprocess: *mut c_void,
        dwflags: u32,
        lpexename: *mut u16,
        lpdwsize: *mut u32,
    ) -> i32;
    fn CloseHandle(hobject: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

/// FILETIME (100ns units since 1601-01-01; two DWORDs, see `unix_ms` for
/// how it is read)
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

/// FILETIME → Unix milliseconds (1601→1970 differs by 11_644_473_600 s)
fn filetime_unix_ms(ft: &FileTime) -> Option<u64> {
    let ticks = (ft.high as u64) << 32 | ft.low as u64;
    (ticks / 10_000).checked_sub(11_644_473_600_000)
}

/// PROCESS_QUERY_LIMITED_INFORMATION (Vista+; enough to query time and
/// image path, always refused for PPL protected processes — the
/// real-machine permission-failure evidence surface)
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
/// TCP_TABLE_OWNER_PID_ALL (all states; LISTEN rows are skipped in the
/// row walk). OWNER_PID_CONNECTIONS (=4) carries ESTABLISHED rows only,
/// while TCP attribution runs at the flow's first SYN — the client socket
/// is still in SYN_SENT then and the row only exists in the ALL table.
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
/// MIB_TCP_STATE_LISTEN (dwState / dw6State value; excluded rows)
const MIB_TCP_STATE_LISTEN: u32 = 2;
/// UDP_TABLE_OWNER_PID
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERROR_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ACCESS_DENIED: u32 = 5;

type GetExtendedTableFn =
    unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32;

struct IpHelperFns {
    get_extended_tcp_table: GetExtendedTableFn,
    get_extended_udp_table: GetExtendedTableFn,
}

static IPHLPAPI: OnceLock<Result<IpHelperFns, String>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn iphlpapi() -> &'static Result<IpHelperFns, String> {
    IPHLPAPI.get_or_init(|| unsafe {
        let lib = LoadLibraryW(wide("iphlpapi.dll").as_ptr());
        if lib.is_null() {
            return Err(format!("LoadLibraryW(iphlpapi.dll) err={}", GetLastError()));
        }
        let tcp = GetProcAddress(lib, c"GetExtendedTcpTable".as_ptr().cast());
        let udp = GetProcAddress(lib, c"GetExtendedUdpTable".as_ptr().cast());
        if tcp.is_null() || udp.is_null() {
            return Err(format!(
                "iphlpapi exports missing tcp={} udp={} err={}",
                !tcp.is_null(),
                !udp.is_null(),
                GetLastError()
            ));
        }
        Ok(IpHelperFns {
            get_extended_tcp_table: std::mem::transmute::<*mut c_void, GetExtendedTableFn>(tcp),
            get_extended_udp_table: std::mem::transmute::<*mut c_void, GetExtendedTableFn>(udp),
        })
    })
}

// —— IP Helper table rows (MSDN MIB_*_OWNER_PID; all read as byte
//    slices, no pointer-aligned conversion) ——

/// MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr,
/// remotePort, owningPid (each a u32, row width 24)
const TCP_ROW_LEN: usize = 24;
/// MIB_UDPROW_OWNER_PID: localAddr, localPort, owningPid (row width 12)
const UDP_ROW_LEN: usize = 12;
/// MIB_TCP6ROW_OWNER_PID: localAddr[16], localScopeId, remoteAddr[16],
/// remoteScopeId, state, localPort, remotePort, owningPid (row width 56)
const TCP6_ROW_LEN: usize = 56;
/// MIB_UDP6ROW_OWNER_PID: localAddr[16], localScopeId, localPort,
/// owningPid (row width 28)
const UDP6_ROW_LEN: usize = 28;

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(buf[off..off + 4].try_into().expect("u32 slice"))
}

/// DWORD network-order address → Ipv4Addr (the low byte is the first
/// octet — the MSDN sample conversion criterion)
fn ipv4_at(buf: &[u8], off: usize) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(u32_at(buf, off)))
}

/// DWORD network-order port (low 16 bits valid) → u16
fn port_at(buf: &[u8], off: usize) -> u16 {
    u16::from_be((u32_at(buf, off) & 0xFFFF) as u16)
}

fn v4_sockaddr(buf: &[u8], addr_off: usize, port_off: usize) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(
        ipv4_at(buf, addr_off),
        port_at(buf, port_off),
    ))
}

fn v6_sockaddr(buf: &[u8], addr_off: usize, port_off: usize) -> SocketAddr {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&buf[addr_off..addr_off + 16]);
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(bytes),
        port_at(buf, port_off),
        0,
        0,
    ))
}

/// A single table read: probe the size with an empty buffer (122 → grow
/// to the returned size) and retry, up to 5 times.
/// `bOrder=FALSE` — full row scan with self-matching, no reliance on
/// ordering.
fn read_table(get_fn: GetExtendedTableFn, table_class: u32, af: u32) -> Result<Vec<u8>, u32> {
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..5 {
        let mut size = buf.len() as u32;
        let rc = unsafe {
            get_fn(
                if buf.is_empty() {
                    ptr::null_mut()
                } else {
                    buf.as_mut_ptr() as *mut c_void
                },
                &mut size,
                0,
                af,
                table_class,
                0,
            )
        };
        if rc == ERROR_SUCCESS {
            buf.truncate(size as usize);
            return Ok(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return Err(rc);
        }
        if buf.len() < size as usize {
            buf.resize(size as usize, 0);
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

/// Table read error → probe result: 5=Denied; everything else
/// conservatively Denied + diagnostic print
/// (never into the NotFound negative cache, see module header)
fn table_error(rc: u32) -> TableProbe {
    if rc != ERROR_ACCESS_DENIED {
        eprintln!("win_owner_ffi: table read err={rc} -> denied(conservative)");
    }
    TableProbe::Denied
}

/// TCP four-tuple match (local+remote; v6 keys go to the v6 table). In
/// the window where multiple rows share the four-tuple (a TIME_WAIT
/// residue with OwningPid=0 plus a new SO_REUSEADDR connection), non-zero
/// pids win — the live owner outranks kernel residue; when only pid 0 rows
/// remain, return Pid(0) truthfully
/// (the identity source's OpenProcess(0) always fails → NotFound,
/// semantically correct, see module header).
fn probe_tcp(key: &ConnectionKey, get_fn: GetExtendedTableFn) -> TableProbe {
    if matches!(key.local, SocketAddr::V6(_)) {
        return probe_tcp6(key, get_fn);
    }
    match read_table(get_fn, TCP_TABLE_OWNER_PID_ALL, AF_INET) {
        Ok(buf) => {
            let count = u32_at(&buf, 0) as usize;
            let mut zero_pid: Option<TableProbe> = None;
            for i in 0..count {
                let base = 4 + i * TCP_ROW_LEN;
                if base + TCP_ROW_LEN > buf.len() {
                    break;
                }
                let row = &buf[base..base + TCP_ROW_LEN];
                if u32_at(row, 0) == MIB_TCP_STATE_LISTEN {
                    continue;
                }
                if v4_sockaddr(row, 4, 8) == key.local && v4_sockaddr(row, 12, 16) == key.remote {
                    let pid = u32_at(row, 20);
                    if pid != 0 {
                        return TableProbe::Pid(pid);
                    }
                    zero_pid = Some(TableProbe::Pid(0));
                }
            }
            zero_pid.unwrap_or(TableProbe::Absent)
        }
        Err(rc) => table_error(rc),
    }
}

fn probe_tcp6(key: &ConnectionKey, get_fn: GetExtendedTableFn) -> TableProbe {
    match read_table(get_fn, TCP_TABLE_OWNER_PID_ALL, AF_INET6) {
        Ok(buf) => {
            let count = u32_at(&buf, 0) as usize;
            let mut zero_pid: Option<TableProbe> = None;
            for i in 0..count {
                let base = 4 + i * TCP6_ROW_LEN;
                if base + TCP6_ROW_LEN > buf.len() {
                    break;
                }
                let row = &buf[base..base + TCP6_ROW_LEN];
                // localAddr@0 localScope@16 remoteAddr@20 remoteScope@36
                // state@40 localPort@44 remotePort@48 pid@52
                if u32_at(row, 40) == MIB_TCP_STATE_LISTEN {
                    continue;
                }
                if v6_sockaddr(row, 0, 44) == key.local && v6_sockaddr(row, 20, 48) == key.remote {
                    let pid = u32_at(row, 52);
                    if pid != 0 {
                        return TableProbe::Pid(pid);
                    }
                    zero_pid = Some(TableProbe::Pid(0));
                }
            }
            zero_pid.unwrap_or(TableProbe::Absent)
        }
        Err(rc) => table_error(rc),
    }
}

/// UDP local-side match (the table has no remote column — key.remote does
/// not participate, see module header)
fn probe_udp(key: &ConnectionKey, get_fn: GetExtendedTableFn) -> TableProbe {
    if matches!(key.local, SocketAddr::V6(_)) {
        return probe_udp6(key, get_fn);
    }
    match read_table(get_fn, UDP_TABLE_OWNER_PID, AF_INET) {
        Ok(buf) => {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let base = 4 + i * UDP_ROW_LEN;
                if base + UDP_ROW_LEN > buf.len() {
                    break;
                }
                let row = &buf[base..base + UDP_ROW_LEN];
                if v4_sockaddr(row, 0, 4) == key.local {
                    return TableProbe::Pid(u32_at(row, 8));
                }
            }
            TableProbe::Absent
        }
        Err(rc) => table_error(rc),
    }
}

fn probe_udp6(key: &ConnectionKey, get_fn: GetExtendedTableFn) -> TableProbe {
    match read_table(get_fn, UDP_TABLE_OWNER_PID, AF_INET6) {
        Ok(buf) => {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let base = 4 + i * UDP6_ROW_LEN;
                if base + UDP6_ROW_LEN > buf.len() {
                    break;
                }
                let row = &buf[base..base + UDP6_ROW_LEN];
                // localAddr@0 localScope@16 localPort@20 pid@24
                if v6_sockaddr(row, 0, 20) == key.local {
                    return TableProbe::Pid(u32_at(row, 24));
                }
            }
            TableProbe::Absent
        }
        Err(rc) => table_error(rc),
    }
}

/// Real-machine table probe source: iphlpapi OWNER_PID tables →
/// [`TableProbe`]
pub fn real_table_probe() -> WinTableProbe {
    Arc::new(move |key: &ConnectionKey| match key.transport {
        TransportProtocol::Tcp => match iphlpapi() {
            Ok(fns) => probe_tcp(key, fns.get_extended_tcp_table),
            Err(e) => {
                eprintln!("win_owner_ffi: {e}");
                TableProbe::Denied
            }
        },
        TransportProtocol::Udp => match iphlpapi() {
            Ok(fns) => probe_udp(key, fns.get_extended_udp_table),
            Err(e) => {
                eprintln!("win_owner_ffi: {e}");
                TableProbe::Denied
            }
        },
    })
}

/// Real-machine identity source: OpenProcess(QUERY_LIMITED) +
/// GetProcessTimes + QueryFullProcessImageNameW. Failure (exited / PPL
/// refusal / insufficient permissions) → None
/// — contract criterion is always NotFound (see module header). The
/// diagnostic print includes GetLastError for real-machine evidence
/// citation.
pub fn real_identity_source() -> WinIdentitySource {
    Arc::new(move |pid: u32| {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            eprintln!("win_owner_ffi: OpenProcess({pid}) failed err={}", unsafe {
                GetLastError()
            });
            return None;
        }
        let mut creation = FileTime { low: 0, high: 0 };
        let mut exit = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        let times_ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        let started_at_unix_ms = if times_ok != 0 {
            filetime_unix_ms(&creation)
        } else {
            None
        };
        let mut name_buf = [0u16; 1024];
        let mut name_len = name_buf.len() as u32;
        let name_ok =
            unsafe { QueryFullProcessImageNameW(handle, 0, name_buf.as_mut_ptr(), &mut name_len) };
        unsafe { CloseHandle(handle) };
        if times_ok == 0 && name_ok == 0 {
            eprintln!("win_owner_ffi: OpenProcess({pid}) ok but times/name both failed");
            return None;
        }
        let executable_path = if name_ok != 0 {
            let s = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let trimmed = s.trim_end_matches('\0');
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        } else {
            None
        };
        let process_name = executable_path
            .as_ref()
            .map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string());
        Some(ProcessIdentity {
            pid,
            started_at_unix_ms,
            executable_path,
            process_name,
            comm_truncated: false,
            user_id: None,
        })
    })
}
