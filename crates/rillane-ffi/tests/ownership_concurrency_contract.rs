//! RIL-043 segment three: FFI buffer ownership and concurrent-query face
//! contract.
//!
//! The locally verifiable half of the RIL-043 acceptance terms "buffer
//! ownership, threading, cancellation, ABI version" on the **pull-model FFI**
//! (no callbacks, no shared queue):
//!
//! - **Buffer ownership**: every `char*` returned by a query face is a separate
//!   heap allocation (two calls yield different pointers, each holding valid
//!   JSON of its own) that the host returns exactly once via
//!   `rillane_ffi_free_string`; `version()`'s pointer is process-static (same
//!   pointer across calls) and does **not** come from the heap — the two
//!   ownership families (heap-returned vs static read-only) are pinned per
//!   documentation; absence is encoded as NULL (invalid-handle queries return
//!   NULL, `free_string(NULL)` is tolerated); `last_error` is read-then-clear —
//!   each error string is handed over exactly once per thread, never twice.
//! - **Threading**: multi-threaded concurrent queries on one handle plus real
//!   data-plane traffic in flight — query faces do not block the data plane
//!   (bytes are echoed exactly), and every concurrent response carries
//!   `schema_version=1` (no tearing, no mixed generations).
//! - **ABI version**: `rillane_ffi_version()`'s string matches the root
//!   Cargo.toml's `[workspace.package].version` verbatim (workspace inheritance
//!   chain: `rillane-ffi` `version.workspace = true`) — a version bump that
//!   forgets this gate fails.
//!
//! Honest boundary: the fd bridge is already pinned by
//! tun_fd_injection_contract; the public packetFlow batch (iOS NE) and the
//! device ABI batch belong to RIL-094's device face and have not run; a
//! dangling-handle dereference is UB and cannot be tested — the host-side
//! "clear the reference after stop" discipline is pinned by host_lifecycle's
//! Kotlin text gate, which this gate does not impersonate.

use serde_json::Value;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Mutex;

const CONTROL_PORT: u16 = 27986;
const SOCKS_PORT: u16 = 27582;
const ECHO_PORT: u16 = 27583;

/// Two tests share fixed ports — cargo runs #[test] in parallel by default, so
/// they must be serialized (otherwise two start_runtime calls race to bind and
/// the loser's 5 retries may all land inside the winner's live window).
static PORT_GUARD: Mutex<()> = Mutex::new(());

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
udp:
  enabled: true
"#
    )
}

unsafe fn start_runtime() -> *mut rillane_ffi::FfiHandle {
    let yaml = test_config();
    // There's a race between start returning and the inbound listener binding
    // (ConnectionRefused seen under full parallel workspaces) — the bounded
    // retry only waits for the listener to be ready.
    for attempt in 0..5 {
        let h =
            unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast::<c_char>(), yaml.len()) };
        if !h.is_null() {
            // Return only once the listener is ready (up to ~2.5s).
            for _ in 0..50 {
                if std::net::TcpStream::connect(("127.0.0.1", SOCKS_PORT)).is_ok() {
                    return h;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            panic!("socks inbound did not listen within 2.5s after FFI start");
        }
        let _ = attempt; // back off and retry when the port is momentarily held by the parallel suite
        std::thread::sleep(std::time::Duration::from_millis(200));
        unsafe { rillane_ffi::rillane_ffi_last_error() }; // clear the error slot
    }
    panic!("FFI start still failed after retries");
}

unsafe fn read_json(s: *mut c_char) -> Value {
    assert!(
        !s.is_null(),
        "an absent query face should be NULL, not an empty string"
    );
    let raw = unsafe { CStr::from_ptr(s) }
        .to_str()
        .expect("returned string should be UTF-8 JSON")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(s) };
    serde_json::from_str(&raw).expect("returned string should be valid JSON")
}

fn workspace_version() -> String {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(&root).expect("read root Cargo.toml");
    let section = text
        .split("[workspace.package]")
        .nth(1)
        .expect("root Cargo.toml is missing [workspace.package]");
    for line in section.lines() {
        if let Some(v) = line.strip_prefix("version = \"") {
            return v.trim_end_matches('"').to_string();
        }
    }
    panic!("[workspace.package] is missing the version field");
}

/// Buffer ownership: separate heap allocations per call in the heap family +
/// exactly one return; same pointer for the static family (version); absence =
/// NULL; last_error is read-then-clear, handed over exactly once.
#[test]
fn string_buffers_follow_ownership_contract() {
    let _guard = PORT_GUARD.lock().expect("port guard");
    let h = unsafe { start_runtime() };

    // -- heap family: two stats_json calls allocate separately (different
    //    pointers, each valid on its own) --
    let p1 = unsafe { rillane_ffi::rillane_ffi_stats_json(h) };
    let p2 = unsafe { rillane_ffi::rillane_ffi_stats_json(h) };
    assert!(
        !p1.is_null() && !p2.is_null(),
        "a live handle's queries must not be absent"
    );
    assert_ne!(
        p1, p2,
        "two queries shared one buffer (a static string masquerading as heap-returned — the host frees once and breaks both)"
    );
    let v1 = unsafe { read_json(p1) };
    let v2 = unsafe { read_json(p2) };
    // stats_json is the stats subset face (no envelope schema_version key) —
    // check its shape against the frozen face's key set.
    for v in [&v1, &v2] {
        for k in [
            "uptime_seconds",
            "total_connections",
            "is_running",
            "tun_fd",
        ] {
            assert!(v.get(k).is_some(), "stats is missing frozen-face key {k}");
        }
        assert_eq!(
            v["is_running"], true,
            "a live handle's stats must report running"
        );
    }
    assert_eq!(v1, v2, "two stats reads at the same moment should match");

    // -- static family: version returns the same pointer twice (process-level,
    //    not managed by free_string) --
    let ver1 = unsafe { rillane_ffi::rillane_ffi_version() };
    let ver2 = unsafe { rillane_ffi::rillane_ffi_version() };
    assert_eq!(
        ver1, ver2,
        "version pointers differed across calls (documented as process-static)"
    );
    let ver = unsafe { CStr::from_ptr(ver1) }
        .to_str()
        .expect("version should be UTF-8");
    assert_eq!(
        ver,
        workspace_version(),
        "ABI version string drifted from the root Cargo.toml [workspace.package].version"
    );

    // -- absence encoding: a NULL-handle query → NULL; free_string(NULL) tolerated --
    assert!(
        unsafe { rillane_ffi::rillane_ffi_stats_json(std::ptr::null_mut()) }.is_null(),
        "an invalid-handle query must be NULL (absence encoding), never a garbage pointer"
    );
    unsafe { rillane_ffi::rillane_ffi_free_string(std::ptr::null_mut()) };

    // -- last_error read-then-clear: one failure hands over exactly one error string --
    let bad = CString::new("::not-yaml::").expect("bad config");
    let started = unsafe {
        rillane_ffi::rillane_ffi_start(bad.as_ptr().cast::<c_char>(), bad.as_bytes().len())
    };
    assert!(started.is_null(), "a bad config must fail to start");
    let err1 = unsafe { rillane_ffi::rillane_ffi_last_error() };
    assert!(
        !err1.is_null(),
        "last_error should be present after a failure"
    );
    let err2 = unsafe { rillane_ffi::rillane_ffi_last_error() };
    assert!(
        err2.is_null(),
        "last_error is read-then-clear — the same error must not be handed over twice"
    );
    let err_text = unsafe { CStr::from_ptr(err1) }
        .to_str()
        .expect("UTF-8")
        .to_string();
    assert!(!err_text.is_empty(), "the error string must not be empty");
    unsafe { rillane_ffi::rillane_ffi_free_string(err1) };

    unsafe { rillane_ffi::rillane_ffi_stop(h) };
    // After stop the handle dangles and must not be reused (host reference-clearing
    // discipline belongs to the host_lifecycle gate).
    unsafe { rillane_ffi::rillane_ffi_stop(std::ptr::null_mut()) };
}

/// Threading: 4 threads query one handle concurrently (25 rounds of three
/// queries + parse + return each), while a real SOCKS5→direct→echo transfer is
/// in flight — query faces must not stall the data plane (bytes echoed exactly)
/// and every concurrent response carries schema_version=1.
#[test]
fn concurrent_queries_do_not_stall_data_plane() {
    let _guard = PORT_GUARD.lock().expect("port guard");
    let h = unsafe { start_runtime() };
    let handle_addr = h as usize;

    // Data plane: echo service plus one real SOCKS5 transfer (runs to
    // completion on its own thread).
    let payload: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    let listener = std::net::TcpListener::bind(("127.0.0.1", ECHO_PORT)).expect("echo bind");
    // The echo side reads the full fixed length before replying (the payload
    // length is compiled into the thread to avoid single-read truncation).
    let echo_len = payload.len();
    let echo = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut sock, _) = listener.accept().expect("accept");
        let mut got = vec![0u8; 0];
        while got.len() < echo_len {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let _ = sock.write_all(&got);
        let _ = sock.flush();
        got.len()
    });
    let transfer = std::thread::spawn(move || -> Vec<u8> {
        use std::io::{Read, Write};
        let mut sock = (0..100)
            .find_map(|_| std::net::TcpStream::connect(("127.0.0.1", SOCKS_PORT)).ok())
            .expect("connect to socks inbound");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("read timeout");
        sock.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
        let mut reply = [0u8; 2];
        sock.read_exact(&mut reply).expect("method reply");
        assert_eq!(reply, [0x05, 0x00], "SOCKS5 unauthenticated negotiation");
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&ECHO_PORT.to_be_bytes());
        sock.write_all(&req).expect("connect request");
        let mut rep = [0u8; 4];
        sock.read_exact(&mut rep).expect("connect reply header");
        assert_eq!(rep[1], 0, "CONNECT must succeed");
        match rep[3] {
            1 => {
                let mut b = [0u8; 6];
                sock.read_exact(&mut b).expect("v4 tail");
            }
            3 => {
                let mut l = [0u8; 1];
                sock.read_exact(&mut l).expect("domain length");
                let mut b = vec![0u8; l[0] as usize + 2];
                sock.read_exact(&mut b).expect("domain tail");
            }
            4 => {
                let mut b = [0u8; 18];
                sock.read_exact(&mut b).expect("v6 tail");
            }
            x => panic!("unknown ATYP {x}"),
        }
        sock.write_all(&payload).expect("send payload");
        let expect_len = payload.len();
        let mut got = vec![0u8; 0];
        while got.len() < expect_len {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).expect("read back");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    });

    // Query face: 4 threads concurrently, alongside the transfer.
    let mut query_threads = Vec::new();
    for t in 0..4 {
        query_threads.push(std::thread::spawn(move || {
            let h = handle_addr as *mut rillane_ffi::FfiHandle;
            for i in 0..25 {
                let stats = unsafe { read_json(rillane_ffi::rillane_ffi_stats_json(h)) };
                assert!(
                    stats.get("is_running").is_some(),
                    "concurrent response shape drift @stats #{i}"
                );
                let flows = unsafe { read_json(rillane_ffi::rillane_ffi_flows_json(h, 0, 50)) };
                assert_eq!(
                    flows["schema_version"], 1u32,
                    "concurrent response generation tear @flows #{i}"
                );
                let nodes = unsafe { read_json(rillane_ffi::rillane_ffi_nodes_json(h)) };
                assert_eq!(
                    nodes["schema_version"], 1u32,
                    "concurrent response generation tear @nodes #{i}"
                );
            }
            t
        }));
    }
    let echoed = transfer.join().expect("transfer thread");
    let expect_payload: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    for th in query_threads {
        th.join().expect("query thread");
    }
    let echoed_n = echo.join().expect("echo thread");
    assert_eq!(echoed.len(), expect_payload.len(), "echo length mismatch");
    assert!(
        echoed == expect_payload,
        "echo bytes mismatch (query faces disturbed the data plane)"
    );
    assert_eq!(echoed_n, expect_payload.len(), "echo-side count mismatch");

    unsafe { rillane_ffi::rillane_ffi_stop(h) };
}
