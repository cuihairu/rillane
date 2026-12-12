//! RIL-043 segment two: TUN fd injection face contract (host-view integration
//! face, locally verifiable).
//!
//! The acceptance clause "the core does not assume the mobile VPN shares the
//! host's OS process" on the injection side: the host (Android VpnService)
//! holds the tun fd and hands it over via `rillane_ffi_tun_start(handle, fd)`.
//! This gate pins the injection face's behavior under faulty fds (called via
//! the public export surface, complementing the -1 returns / successful-mount
//! surface already covered by the lib.rs unit tests):
//! named rejection — a NULL handle / negative fd must leave a named
//! last_error (the host can diagnose it);
//! deterministic bad fd — an fd number far beyond RLIMIT/nr_open that no
//! process in this host could open (no race): failure must be named and must
//! not taint the handle — the observation face `tun_fd` stays at the
//! unmounted marker -1, remounting a real fd still succeeds (no half-mounted
//! state), stop cleanup still works;
//! idempotent — calling tun_stop on an unmounted tun always returns 0.
//!
//! Source-discipline text gate: try_clone must precede tun_fd mounting (EBADF
//! never reaches the store), and the handle's initial value as well as the
//! TUN thread's exit both use -1 as the unmounted marker.
//!
//! Honest boundary: the real TUN device data path (ICMP rotation + real tunnel
//! traffic) belongs to the device batch; the RIL-043 main checkbox stays
//! unchecked. Here socketpair only proves mountability.

// The injection face is `#[cfg(unix)]` (fd semantics); on other platforms there
// is no surface to exercise, so this whole gate is Unix-only.
#![cfg(unix)]

use std::ffi::CStr;
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::UnixStream;

/// An fd number far beyond RLIMIT_NOFILE/nr_open: impossible for a process in
/// this host to open (no race), dup fails deterministically, and close(EBADF)
/// is also a no-op.
const IMPOSSIBLE_FD: i32 = 1_000_000_000;

fn test_config(control: u16, socks: u16) -> String {
    format!(
        r#"
control:
  api_bind: 127.0.0.1:{control}
  uds_path: null
  admin_token: contract-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:{socks}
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

unsafe fn start(control: u16, socks: u16) -> *mut rillane_ffi::FfiHandle {
    let yaml = test_config(control, socks);
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(!h.is_null(), "contract config should start successfully");
    h
}

unsafe fn read_json(s: *mut std::os::raw::c_char) -> serde_json::Value {
    let raw = unsafe { CStr::from_ptr(s) }
        .to_str()
        .expect("UTF-8 JSON")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(s) };
    serde_json::from_str(&raw).expect("valid JSON")
}

/// Consumes the one-shot last_error (read-then-clear semantics)
unsafe fn last_error_msg() -> String {
    let err = unsafe { rillane_ffi::rillane_ffi_last_error() };
    assert!(!err.is_null(), "last_error should be left");
    let msg = unsafe { CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi::rillane_ffi_free_string(err) };
    msg
}

unsafe fn stats_tun_fd(h: *const rillane_ffi::FfiHandle) -> i64 {
    let v = unsafe { read_json(rillane_ffi::rillane_ffi_stats_json(h)) };
    v["tun_fd"]
        .as_i64()
        .expect("stats should carry the tun_fd observation face")
}

/// Named rejection: a NULL handle / negative fd rejection must leave a named
/// reason (the host's lastError can diagnose it); the rejection path must not
/// touch the tun_fd observation face; the NULL absence for tun_stop is likewise
/// named.
#[test]
fn invalid_injections_are_named_rejections() {
    unsafe {
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_start(std::ptr::null_mut(), 7),
            -1,
            "NULL handle should be rejected"
        );
        let msg = last_error_msg();
        assert!(
            msg.contains("invalid handle or fd"),
            "NULL injection absence reason should be named, got {msg:?}"
        );

        // Real handle + negative fd: the same named rejection path
        let h = start(27998, 27595);
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_start(h, -1),
            -1,
            "negative fd should be rejected"
        );
        let msg = last_error_msg();
        assert!(
            msg.contains("invalid handle or fd"),
            "negative fd absence reason should name the fd, got {msg:?}"
        );
        assert_eq!(
            stats_tun_fd(h),
            -1,
            "rejection path must not write the tun_fd observation face"
        );

        // tun_stop NULL: named absence (the documented path for idempotent cleanup)
        assert_eq!(rillane_ffi::rillane_ffi_tun_stop(std::ptr::null_mut()), -1);
        let msg = last_error_msg();
        assert!(
            msg.contains("null handle"),
            "tun_stop NULL should name the handle: {msg:?}"
        );
        assert_eq!(rillane_ffi::rillane_ffi_stop(h), 0);
    }
}

/// Deterministic bad fd: an fd number far beyond nr_open that this process
/// could not open (no race), dup must fail → a named "TUN start failed". After
/// the failure the handle is not tainted: the observation face stays at -1, the
/// handle remains alive, unmounted tun_stop is idempotent, and remounting a real
/// fd still succeeds (socketpair stand-in, natural EOF cleanup) — no
/// half-mounted state is left behind.
#[test]
fn impossible_fd_fails_named_without_tainting_handle() {
    unsafe {
        let h = start(27999, 27596);
        assert_eq!(
            stats_tun_fd(h),
            -1,
            "initial observation face = unmounted marker -1"
        );

        assert_eq!(
            rillane_ffi::rillane_ffi_tun_start(h, IMPOSSIBLE_FD),
            -1,
            "an fd impossible for the process to open must fail deterministically"
        );
        let msg = last_error_msg();
        assert!(
            msg.contains("TUN start failed"),
            "bad fd failure reason should be named, got {msg:?}"
        );

        // The failure path does not taint anything: observation face unchanged,
        // handle alive, tun_stop idempotent
        assert_eq!(
            stats_tun_fd(h),
            -1,
            "EBADF path must not write the tun_fd observation face"
        );
        assert_eq!(
            rillane_ffi::rillane_ffi_is_running(h),
            1,
            "handle should still be alive"
        );
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_stop(h),
            0,
            "unmounted stop is idempotent"
        );

        // Remount still succeeds (a bad fd must leave no half-mounted state)
        let (a, b) = UnixStream::pair().expect("socketpair");
        drop(a); // close the test-side half; the rotation thread exits on EOF
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_start(h, b.into_raw_fd()),
            0,
            "remount must succeed after a bad fd failure"
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(
            stats_tun_fd(h),
            -1,
            "observation face resets to -1 after EOF"
        );
        assert_eq!(rillane_ffi::rillane_ffi_tun_stop(h), 0);
        assert_eq!(rillane_ffi::rillane_ffi_stop(h), 0);
    }
}

/// Idempotence: repeated tun_stop calls on an unmounted handle always return 0,
/// the observation face does not move, and cleanup still works.
#[test]
fn unmounted_tun_stop_is_repeatable() {
    unsafe {
        let h = start(28000, 27597);
        assert_eq!(stats_tun_fd(h), -1);
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_stop(h),
            0,
            "first stop on unmounted should be 0"
        );
        assert_eq!(
            rillane_ffi::rillane_ffi_tun_stop(h),
            0,
            "repeated stop is still 0 (idempotent)"
        );
        assert_eq!(
            stats_tun_fd(h),
            -1,
            "idempotent stop must not move the observation face"
        );
        assert_eq!(rillane_ffi::rillane_ffi_stop(h), 0);
    }
}

/// Source-discipline text gate: mount order + unmounted marker.
/// unix `tun_start_inner` must try_clone first and `tun_fd.store(fd)` after
/// (an EBADF failure path never reaches the store, so the observation face is
/// not tainted); both handle construction and TUN thread exit must land on the
/// unmounted marker -1.
#[test]
fn fd_mount_discipline_is_pinned_in_source() {
    let lib = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read lib.rs");

    assert!(
        lib.contains("tun_fd: Arc::new(AtomicI32::new(-1))"),
        "initial handle tun_fd must be the unmounted marker -1 (observation face convention)"
    );
    let body_start = lib
        .find("fn tun_start_inner")
        .expect("missing tun_start_inner");
    let body = &lib[body_start..];
    let body_end = body
        .find("\n}\n")
        .expect("tun_start_inner body not closed (scanner boundary)");
    let body = &body[..body_end];
    let clone_pos = body
        .find("file.try_clone()?")
        .expect("tun_start_inner must try_clone first to confirm the fd is usable");
    let store_pos = body
        .find("h.tun_fd.store(fd")
        .expect("tun_start_inner must mount the tun_fd observation face");
    assert!(
        clone_pos < store_pos,
        "tun_fd may only be mounted after try_clone succeeds (EBADF failure path must not taint the observation face)"
    );

    let tun = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tun.rs"),
    )
    .expect("read tun.rs");
    assert!(
        tun.contains("tun_fd.store(-1"),
        "TUN thread exit must reset the unmounted marker -1 (observation face reclamation convention)"
    );
}

/// Comparator self-test: losing the try_clone verification before mounting →
/// this gate must name the failure.
#[test]
#[should_panic(expected = "tun_start_inner must try_clone first")]
fn comparator_bites_on_mount_without_clone() {
    let lib = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read lib.rs");
    // Simulate a regression: erase the try_clone verification line, then replay the order gate
    let tampered = lib.replacen("let writer = file.try_clone()?;", "", 1);
    let body_start = tampered
        .find("fn tun_start_inner")
        .expect("missing tun_start_inner");
    let body = &tampered[body_start..];
    let body_end = body.find("\n}\n").expect("tun_start_inner body not closed");
    let body = &body[..body_end];
    let clone_pos = body
        .find("file.try_clone()?")
        .expect("tun_start_inner must try_clone first to confirm the fd is usable");
    let store_pos = body
        .find("h.tun_fd.store(fd")
        .expect("must mount the tun_fd observation face");
    assert!(
        clone_pos < store_pos,
        "tun_fd may only be mounted after try_clone succeeds"
    );
}
