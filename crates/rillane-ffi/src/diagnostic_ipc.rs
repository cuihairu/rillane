//! RIL-044 stage 4: bounded diagnostic IPC for mobile hosts (core half).
//!
//! Design basis `docs/architecture/control.md`: mobile does not run MCP by default; provide
//! authorized host IPC or redacted diagnostic export first, with no new default inbound
//! management port on the phone. This module implements the core side of that authorized
//! host IPC: the host (Android VpnService / iOS NE) explicitly calls `start(handle, path)`
//! to start a read-only diagnostic bridge on a host-chosen UDS path.
//!
//! ## Bounded semantics (all verifiable, each pinned down in the gate)
//! - **No default listener**: `start` requires an explicit path to start a listener; no call = zero listening surface.
//!   Starting again with the same path = a stable `ipc.start.duplicate_path` refusal (no rebind, no silence).
//! - **Read-only**: request verb allowlist = stats/routing/nodes/dns_stats/dns_resolvers/
//!   flows (pagination + total cap, same as the C query surface); write/probe/config/unknown verbs are all
//!   rejected with `ipc.request.unknown_verb`, never bypassing the MCP write surface.
//! - **Line framing + length caps**: one request per line, `MAX_REQUEST_BYTES` / `MAX_RESPONSE_BYTES`
//!   truncate both directions; over-limit drops the connection (`ipc.request.oversize`).
//! - **One request per connection**: close the connection after the request is answered - no half-open
//!   connection or pipeline buildup surface.
//! - **Timeouts**: `REQUEST_TIMEOUT` per request; the accept loop observes the stop flag within 100ms.
//! - **Bounded threads**: one dedicated host thread for the accept loop; one `thread::scope` stack
//!   thread per connection, reclaimed when the connection ends.
//! - **Does not cut in-flight forwarding streams**: the diagnostic bridge only consumes read-only
//!   snapshots sourced identically to the C query surface.
//!
//! Honest boundary: this module is the core half. Host-side wiring (Android Service explicitly
//! starting the bridge, a matching bridge inside iOS NE) and real-device authorization surface
//! (consent/arm64/Wi-Fi-to-cellular switching) belong to the RIL-043 mobile real-device batch and
//! RIL-046 batch; this gate verifies all bounded semantics in-process on the host with a Unix
//! listener and real connection round-trips.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::{FfiHandle, IpcHandle};

/// Maximum request-line bytes (exceeding it counts as a bounded violation; drop the connection)
const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// Maximum single-line response bytes (truncated at a valid UTF-8 boundary + newline)
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Per-request processing timeout / accept poll interval (stop visible within 100ms)
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Diagnostic bridge run state (stop sets the flag; the accept thread holds the listener and exits on its own)
struct RunningState {
    stop: Arc<AtomicBool>,
    path: String,
}

/// Diagnostic bridge singleton (one bridge per process - multiple bridges = multiple listening surfaces,
/// violating bounded semantics; duplicate start is refused with a stable code rather than silently rebinding)
static STATE: Mutex<Option<RunningState>> = Mutex::new(None);

fn lock_state() -> MutexGuard<'static, Option<RunningState>> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Request verb allowlist (read-only surface; write/probe/config always refused)
const VERBS: [&str; 6] = [
    "stats",
    "routing",
    "nodes",
    "dns_stats",
    "dns_resolvers",
    "flows",
];

/// Diagnostic bridge stable error codes (hosts branch on the code; same family discipline as secret.* / tun)
const ERR_DUPLICATE_PATH: &str = "ipc.start.duplicate_path";
const ERR_UNKNOWN_VERB: &str = "ipc.request.unknown_verb";
const ERR_OVERSIZE: &str = "ipc.request.oversize";
pub(crate) const ERR_NULL_HANDLE: &str = "ipc.start.null_handle";
pub(crate) const ERR_ALREADY_STOPPED: &str = "ipc.stop.already_stopped";
const ERR_BAD_PATH: &str = "ipc.start.bad_path";
const ERR_BIND: &str = "ipc.start.bind";
const ERR_OVERSIZE_RESPONSE: &str = "ipc.response.oversize";

/// Bounded diagnostic IPC start (`#[no_mangle]` wrapper lives in lib.rs - the header gate scans lib.rs);
/// both handle and path are required. Returns Ok(()) or Err(stable code) (the caller writes last_error).
pub(crate) fn ipc_start(handle: &FfiHandle, path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(ERR_BAD_PATH.to_string());
    }
    let mut guard = lock_state();
    if guard.is_some() {
        return Err(ERR_DUPLICATE_PATH.to_string());
    }
    let listener = UnixListener::bind(Path::new(path)).map_err(|_| ERR_BIND.to_string())?;
    listener
        .set_nonblocking(true)
        .expect("set_nonblocking should be settable");
    let stop = Arc::new(AtomicBool::new(false));
    *guard = Some(RunningState {
        stop: stop.clone(),
        path: path.to_string(),
    });
    let handle = crate::clone_handle_for_ipc(handle);
    thread::spawn(move || accept_loop(listener, handle, stop));
    Ok(())
}

/// Stop the diagnostic bridge (not started = Err stable code, the caller writes last_error).
pub(crate) fn ipc_stop() -> Result<(), String> {
    let mut guard = lock_state();
    let Some(state) = guard.as_mut() else {
        return Err(ERR_ALREADY_STOPPED.to_string());
    };
    state.stop.store(true, Ordering::Release);
    let _ = std::fs::remove_file(&state.path);
    *guard = None;
    Ok(())
}

/// Accept loop: non-blocking poll of the stop flag (visible within 100ms); one request-answer then close per connection.
fn accept_loop(listener: UnixListener, handle: IpcHandle, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let h = handle.clone();
                thread::scope(|s| {
                    s.spawn(|| serve_connection(stream, h));
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
}

/// Serve a single connection: read one request line -> dispatch -> write one response line -> close.
fn serve_connection(mut stream: UnixStream, handle: IpcHandle) {
    let _ = stream.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    // Bounded read: if accumulation reaches MAX_REQUEST_BYTES with no newline, drop as oversize
    let mut oversize = false;
    let mut line_end = None;
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break, // peer closed
            Ok(n) => n,
            Err(_) => return,
        };
        let remaining = MAX_REQUEST_BYTES.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..n.min(remaining)]);
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            line_end = Some(pos);
            break;
        }
        if buf.len() >= MAX_REQUEST_BYTES {
            oversize = true;
            break;
        }
    }
    let response = if oversize {
        format!("{{\"error\":\"{ERR_OVERSIZE}\"}}")
    } else {
        let end = line_end.unwrap_or(buf.len());
        let verb = String::from_utf8_lossy(&buf[..end]).into_owned();
        let verb = verb.trim();
        if !VERBS.contains(&verb) {
            format!("{{\"error\":\"{ERR_UNKNOWN_VERB}\"}}")
        } else {
            match handle.dispatch(verb) {
                Ok(s) => s,
                Err(code) => format!("{{\"error\":\"{code}\"}}"),
            }
        }
    };
    let _ = write_line(&mut stream, &response);
    // Half-close the write side only: shutdown(Both) sends an RST while the read side may still have
    // unread request lines, which can discard the answer too (one request per connection: a second
    // line is ignored by design).
    let _ = stream.shutdown(Shutdown::Write);
}

/// Write one response line (truncated at a valid MAX_RESPONSE_BYTES boundary + newline)
fn write_line(stream: &mut UnixStream, body: &str) -> std::io::Result<()> {
    let mut out = body.to_string();
    if out.len() > MAX_RESPONSE_BYTES {
        let mut cut = MAX_RESPONSE_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out = format!("{{\"error\":\"{ERR_OVERSIZE_RESPONSE}\"}}");
    }
    out.push('\n');
    stream.write_all(out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verb_allowlist_is_read_only() {
        assert_eq!(VERBS.len(), 6);
        for forbidden in ["write", "probe", "config", "apply", "reload", ""] {
            assert!(
                !VERBS.contains(&forbidden),
                "write/probe verbs must not enter the allowlist: {forbidden}"
            );
        }
    }
}
