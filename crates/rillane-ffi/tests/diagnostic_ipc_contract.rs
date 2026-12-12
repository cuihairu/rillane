//! RIL-044 segment four: bounded diagnostic IPC contract gate (locally
//! verifiable face).
//!
//! The mobile boundary in `docs/architecture/control.md` is "do not run MCP by
//! default / do not add a phone inbound admin port — authorize host IPC or
//! sanitized export". This gate pins the bounded semantics after the host
//! explicitly starts the bridge, via a **real Unix-domain round trip**: zero
//! listeners by default, stable rejection on a double start, read-only verb
//! allowlist, stable codes for unknown/oversized requests, one request per
//! connection, named idempotence on stop, automatic bridge teardown when the
//! handle is retired; the JSON for the six read-only verbs is the same source
//! and shape as the C query faces (routing/nodes/dns/flows byte-identical;
//! stats key set is covered by the schema_v1 live-face gate).
//!
//! Honest boundary: this is the core half inside the host process. Host wiring
//! (the authorization decision in Android Service / iOS NE that explicitly
//! starts the bridge) and the device face (consent, arm64, Wi-Fi ↔ cellular
//! switching) belong to RIL-043/RIL-046 device batches; the parent checkbox
//! stays off. The singleton runtime state means stateful cases run serially
//! within the same test (parallel runs collide with the bridge singleton —
//! which is exactly the "one process, one bridge" semantic).

// The bridge itself is `#[cfg(unix)]` (Unix-domain sockets); on other platforms
// there is no surface to exercise, so this whole gate is Unix-only.
#![cfg(unix)]

use std::ffi::CString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

const CONTROL_PORT: u16 = 27993;
const SOCKS_PORT: u16 = 27603;

fn test_config() -> String {
    format!(
        r#"
control:
  api_bind: 127.0.0.1:{CONTROL_PORT}
  uds_path: null
  admin_token: contract-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:{SOCKS_PORT}
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
"#
    )
}

fn socket_path(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rillane-ipc-{}-{}-{tag}.sock",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_file(&path); // clean up a previous run's residue (this test owns the path)
    path
}

fn c_string(s: &str) -> CString {
    CString::new(s).expect("path/verb contains no NUL")
}

fn last_error() -> String {
    let raw = unsafe { rillane_ffi::rillane_ffi_last_error() };
    assert!(!raw.is_null(), "a failure face must have a last_error");
    let msg = unsafe { std::ffi::CStr::from_ptr(raw) }
        .to_str()
        .expect("UTF-8")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    msg
}

/// Sends a request as line frames and reads **one line** of response; also
/// returns the raw lines (used to check one request per connection).
fn request_lines(path: &Path, payload: &[u8]) -> Vec<String> {
    let mut stream = UnixStream::connect(path).expect("connect to the host-chosen UDS path");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    stream.write_all(payload).expect("send request line");
    let _ = stream.shutdown(std::net::Shutdown::Write); // tell the peer this connection's request is complete
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            // A trailing RST may remain after the peer's shutdown; already-read lines stay valid
            Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset && !lines.is_empty() => {
                break
            }
            Err(e) => panic!("read response line: {e}"),
        };
        if n == 0 {
            break;
        }
        lines.push(line.trim_end_matches('\n').to_string());
    }
    lines
}

fn request(path: &Path, verb: &str) -> Value {
    let lines = request_lines(path, format!("{verb}\n").as_bytes());
    assert_eq!(
        lines.len(),
        1,
        "one request + one response per connection, got {lines:?}"
    );
    serde_json::from_str(&lines[0])
        .unwrap_or_else(|e| panic!("response is not JSON: {} ({e})", lines[0]))
}

fn c_json(raw: *mut std::os::raw::c_char) -> Value {
    assert!(!raw.is_null(), "C query face returned NULL");
    let s = unsafe { std::ffi::CStr::from_ptr(raw) }
        .to_str()
        .expect("UTF-8")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    serde_json::from_str(&s).expect("C query face JSON")
}

/// Full round trip: this test owns the bridge singleton and pins every bounded
/// semantic step by step.
#[test]
fn bounded_ipc_real_roundtrip_and_stop_ordering() {
    let yaml = test_config();
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(
        !h.is_null(),
        "contract config should start successfully (clear ports on collision)"
    );
    let path = socket_path("roundtrip");
    let path_c = c_string(path.to_str().expect("path UTF-8"));

    // Zero listeners by default: connecting before an explicit start must fail
    // (no default admin port)
    assert!(
        UnixStream::connect(&path).is_err(),
        "a listener exists before start — violates the no-default-inbound-face rule"
    );

    // NULL handle: named rejection, not confused with success
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_start(std::ptr::null(), path_c.as_ptr()) },
        -1
    );
    assert_eq!(last_error(), "ipc.start.null_handle");

    // Empty path: stable rejection (no default path fallback; singleton not held)
    let empty = c_string("");
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_start(h, empty.as_ptr()) },
        -1
    );
    assert_eq!(last_error(), "ipc.start.bad_path");

    // Explicit start succeeds; a second start on the same path is stably
    // rejected (no rebinding, no silence)
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_start(h, path_c.as_ptr()) },
        0
    );
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_start(h, path_c.as_ptr()) },
        -1
    );
    assert_eq!(last_error(), "ipc.start.duplicate_path");

    // Six read-only verbs: byte-identical in shape with the C query faces
    // (stats' uptime changes, so only its key set is checked)
    for verb in ["routing", "nodes", "dns_stats", "dns_resolvers", "flows"] {
        let via_ipc = request(&path, verb);
        let via_c = match verb {
            "routing" => c_json(unsafe { rillane_ffi::rillane_ffi_routing_json(h) }),
            "nodes" => c_json(unsafe { rillane_ffi::rillane_ffi_nodes_json(h) }),
            "dns_stats" => c_json(unsafe { rillane_ffi::rillane_ffi_dns_stats_json(h) }),
            "dns_resolvers" => c_json(unsafe { rillane_ffi::rillane_ffi_dns_resolvers_json(h) }),
            "flows" => c_json(unsafe { rillane_ffi::rillane_ffi_flows_json(h, 0, 100) }),
            _ => unreachable!(),
        };
        assert_eq!(
            via_ipc, via_c,
            "IPC {verb} shape drifted from the C query face"
        );
    }
    let stats = request(&path, "stats");
    assert_eq!(stats["schema_version"], serde_json::Value::Null); // stats face has no schema_version (same as C face)
    for key in [
        "uptime_seconds",
        "total_connections",
        "active_connections",
        "total_bytes_transferred",
        "bytes_uploaded",
        "bytes_downloaded",
        "error_count",
        "is_running",
        "tun_fd",
    ] {
        assert!(stats.get(key).is_some(), "stats IPC face is missing {key}");
    }

    // Write/probe verbs and unknown verbs: everything outside the allowlist
    // gets unknown_verb (no bypass of the MCP write face)
    for verb in ["write", "probe", "config", "apply", "reload", "bogus"] {
        let resp = request(&path, verb);
        assert_eq!(
            resp["error"], "ipc.request.unknown_verb",
            "verb {verb} was not rejected"
        );
    }

    // Oversized request without a newline: the length cap triggers a stable
    // code (not an unbounded buffer)
    let oversized = vec![b'x'; 9 * 1024];
    let resp_lines = request_lines(&path, &oversized);
    assert_eq!(
        resp_lines.len(),
        1,
        "an oversized request still gets a single-line response"
    );
    let resp: Value = serde_json::from_str(&resp_lines[0]).expect("oversized JSON");
    assert_eq!(resp["error"], "ipc.request.oversize");

    // One request per connection: send two lines together, read only the
    // first — the second must not produce another response
    let lines = request_lines(&path, b"routing\nflows\n");
    assert_eq!(
        lines.len(),
        1,
        "the second line must not get a response on the same connection: {lines:?}"
    );
    assert!(
        lines[0].contains("\"schema_version\""),
        "the first line should be the routing response"
    );

    // stop: success + a named idempotence code + path unbind + connection failure
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_stop() }, 0);
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_stop() },
        -1
    );
    assert_eq!(last_error(), "ipc.stop.already_stopped");
    assert!(!path.exists(), "the UDS path must be unbound after stop");
    assert!(
        UnixStream::connect(&path).is_err(),
        "no connection should remain possible after stop"
    );

    // Handle retirement tears the bridge down automatically: restart the
    // bridge → stop(handle) → the path disappears, no dangling accept thread
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_diagnostic_ipc_start(h, path_c.as_ptr()) },
        0
    );
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);
    assert!(
        !path.exists(),
        "retiring the handle should tear down the bridge (UDS path unbound)"
    );
}

/// Comparator self-test: after injecting write into an allowlist copy, the
/// read-only assertion must name the failure
#[test]
#[should_panic(expected = "write/probe verbs must not be allowlisted")]
fn comparator_bites_on_injected_write_verb() {
    let verbs = [
        "stats",
        "routing",
        "nodes",
        "dns_stats",
        "dns_resolvers",
        "flows",
        "write",
    ];
    for forbidden in ["write", "probe", "config"] {
        assert!(
            !verbs.contains(&forbidden),
            "write/probe verbs must not be allowlisted: {forbidden}"
        );
    }
}
