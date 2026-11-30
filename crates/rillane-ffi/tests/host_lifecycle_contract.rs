//! RIL-044 segment one: mobile host lifecycle contract (locally verifiable
//! face).
//!
//! The real-host test for the acceptance clause "stop is repeatable": start →
//! stop → stop again (passing NULL along the documented path — the Rust
//! contract: after stop the handle dangles, so the safety of repeated stops =
//! NULL tolerance + host-side handle zeroing) → every query face on the NULL
//! handle gives a stable absence answer (-1 / NULL), no crash, no UB
//! throughout; start → stop → start brings up a fresh instance again
//! (lifecycle is repeatable).
//!
//! The host-side discipline (`platforms/android/.../RillaneVpnService.kt`) is
//! pinned by the text-contract gate: `stopVpn()` guards the non-zero handle and
//! zeroes immediately after stop (the host half of repeated-stop safety),
//! onRevoke/onDestroy finish in order + an idempotent fallback.
//!
//! Honest boundary: this gate only pins the lifecycle stop face and the host
//! discipline; RIL-044's delivery face — "config / secret-reference injection",
//! "network change", "bounded diagnostic IPC" — needs RIL-043's device batch
//! (buffer ownership / thread / backpressure), and the main checkbox stays
//! off. "The core does not assume the mobile VPN shares the host's OS process"
//! is carried by the FFI fd injection boundary (the host holds the tun fd and
//! Rust receives it via `rillane_ffi_tun_start` — no shared stack objects, no
//! same-process VPN-face assumption).

use std::ffi::{CStr, CString};

const CONTROL_PORT: u16 = 27997;
const SOCKS_PORT: u16 = 27594;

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

unsafe fn start(yaml: &str) -> *mut rillane_ffi::FfiHandle {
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

/// "Stop is repeatable": stop(NULL) and a second finish through NULL are both
/// stable absences; every query face on a NULL handle is always -1/NULL; the
/// process does not crash.
#[test]
fn stop_is_repeatable_via_null_and_queries_stay_absent() {
    unsafe {
        // NULL stop: stable -1 + last_error (the documented idempotent-cleanup path)
        assert_eq!(rillane_ffi::rillane_ffi_stop(std::ptr::null_mut()), -1);
        let err = rillane_ffi::rillane_ffi_last_error();
        assert!(!err.is_null(), "NULL stop should leave a last_error");
        let msg = CStr::from_ptr(err).to_string_lossy().into_owned();
        rillane_ffi::rillane_ffi_free_string(err);
        assert!(
            msg.contains("null handle"),
            "NULL stop absence reason should name the handle, got {msg:?}"
        );

        // Every query face on a NULL handle: stable absence (-1 or NULL), no crash
        assert_eq!(rillane_ffi::rillane_ffi_is_running(std::ptr::null()), -1);
        assert!(rillane_ffi::rillane_ffi_stats_json(std::ptr::null()).is_null());
        assert!(rillane_ffi::rillane_ffi_routing_json(std::ptr::null()).is_null());
        assert!(rillane_ffi::rillane_ffi_nodes_json(std::ptr::null()).is_null());
        assert!(rillane_ffi::rillane_ffi_dns_stats_json(std::ptr::null()).is_null());
        assert!(rillane_ffi::rillane_ffi_dns_resolvers_json(std::ptr::null()).is_null());
        assert!(rillane_ffi::rillane_ffi_flows_json(std::ptr::null(), 0, 50).is_null());
        let id = CString::new("flow-lifecycle-absent").unwrap();
        assert!(rillane_ffi::rillane_ffi_flow_json(std::ptr::null(), id.as_ptr()).is_null());
        assert_eq!(rillane_ffi::rillane_ffi_tun_stop(std::ptr::null_mut()), -1);

        // Real start → stop → NULL second finish (the call shape after the host zeroes the handle)
        let yaml = test_config();
        let h = start(&yaml);
        assert_eq!(
            rillane_ffi::rillane_ffi_is_running(h),
            1,
            "should be running after start"
        );
        assert_eq!(
            rillane_ffi::rillane_ffi_stop(h),
            0,
            "first stop should succeed"
        );
        // After the handle dangles the host discipline is zeroing → the second stop passes NULL (must not touch the UB face)
        let zeroed: *mut rillane_ffi::FfiHandle = std::ptr::null_mut();
        assert_eq!(
            rillane_ffi::rillane_ffi_stop(zeroed),
            -1,
            "the second finish is a stable absence"
        );
        assert_eq!(rillane_ffi::rillane_ffi_is_running(zeroed), -1);
    }
}

/// Lifecycle is repeatable: within the same process start → stop → start
/// brings up a fresh instance as usual, queries answer as usual, and a further
/// stop finishes cleanly (the mobile host's "off then on" face).
#[test]
fn lifecycle_is_repeatable_start_stop_start() {
    unsafe {
        let yaml = test_config();
        let h1 = start(&yaml);
        let stats1 = read_json(rillane_ffi::rillane_ffi_stats_json(h1));
        assert_eq!(stats1["is_running"], serde_json::json!(true));
        assert_eq!(
            rillane_ffi::rillane_ffi_stop(h1),
            0,
            "first instance cleanup"
        );

        let h2 = start(&yaml);
        assert_eq!(
            rillane_ffi::rillane_ffi_is_running(h2),
            1,
            "second instance should run"
        );
        let routing = read_json(rillane_ffi::rillane_ffi_routing_json(h2));
        assert!(
            routing.is_object(),
            "second instance query response (lifecycle is repeatable)"
        );
        assert_eq!(
            rillane_ffi::rillane_ffi_stop(h2),
            0,
            "second instance cleanup"
        );
    }
}

/// Host-discipline contract gate (text scan, same discipline as the symbol
/// gate):
/// `stopVpn()` must guard the non-zero handle and zero immediately after stop
/// — the host half of repeated-stop safety (Rust contract: after stop the
/// handle dangles, and a second touch is UB); onRevoke and onDestroy must both
/// go through `stopVpn()` (ordered finish + idempotent fallback).
#[test]
fn kotlin_host_keeps_repeatable_stop_discipline() {
    let kt = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../platforms/android/app/src/main/java/com/rillane/rillane/RillaneVpnService.kt",
    ))
    .expect("read RillaneVpnService.kt");

    // stopVpn body: guard + stop + zero (order pinned — zeroing must follow stop immediately)
    let body_start = kt
        .find("private fun stopVpn()")
        .expect("missing stopVpn cleanup function");
    let body = &kt[body_start..];
    let body_end = body
        .find("\n    }\n")
        .expect("stopVpn function body not closed (scanner boundary)");
    let body = &body[..body_end];
    assert!(
        body.contains("if (ffiHandle != 0L)"),
        "stopVpn must guard the non-zero handle (0 = invalid/stopped; a second call is skipped)"
    );
    let stop_pos = body
        .find("RillaneFfi.stop(ffiHandle)")
        .expect("stopVpn must call RillaneFfi.stop");
    let zero_pos = body[stop_pos..].find("ffiHandle = 0").expect(
        "after stop the handle must be zeroed immediately (host half of repeated-stop safety)",
    );
    assert!(
        zero_pos < 120,
        "zeroing must follow stop immediately (no other FFI call may be inserted between — the handle is dangling)"
    );

    // onRevoke / onDestroy both go through stopVpn (ordered revoke finish + idempotent destroy fallback)
    for hook in ["override fun onRevoke()", "override fun onDestroy()"] {
        let pos = kt.find(hook).unwrap_or_else(|| panic!("missing {hook}"));
        let tail = &kt[pos..];
        let next_hook = tail[1..]
            .find("override fun ")
            .map(|p| p + 1)
            .unwrap_or(tail.len());
        assert!(
            tail[..next_hook].contains("stopVpn()"),
            "{hook} must go through stopVpn() (both revoke and destroy converge on the same idempotent finish)"
        );
    }
}

/// Comparator self-test: losing the zeroing discipline on the host → this gate
/// must name the failure.
#[test]
#[should_panic(expected = "after stop the handle must be zeroed immediately")]
fn comparator_bites_on_missing_handle_zeroing() {
    let kt = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../platforms/android/app/src/main/java/com/rillane/rillane/RillaneVpnService.kt",
    ))
    .expect("read RillaneVpnService.kt");
    // Simulate a host regression: erase the zeroing line, then replay the assertion
    let tampered = kt.replace("            ffiHandle = 0\n", "");
    let body_start = tampered
        .find("private fun stopVpn()")
        .expect("missing stopVpn cleanup function");
    let body = &tampered[body_start..];
    let body_end = body
        .find("\n    }\n")
        .expect("stopVpn function body not closed");
    let body = &body[..body_end];
    assert!(
        body.contains("if (ffiHandle != 0L)"),
        "stopVpn must guard the non-zero handle"
    );
    let stop_pos = body
        .find("RillaneFfi.stop(ffiHandle)")
        .expect("stopVpn must call RillaneFfi.stop");
    let zero_pos = body[stop_pos..].find("ffiHandle = 0").expect(
        "after stop the handle must be zeroed immediately (host half of repeated-stop safety)",
    );
    assert!(zero_pos < 120, "zeroing must follow stop immediately");
}
