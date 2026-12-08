//! Android JNI bridge: direct link to the Kotlin `RillaneFfi` object (package `com.rillane.rillane`).
//!
//! Symbol form `Java_com_rillane_rillane_RillaneFfi_<name>`; handles are passed as pointer-width
//! values in `jlong` (on ARM32 a jlong is still 64 bits, carrying pointers losslessly). Strings
//! round-trip via JNI UTF-8; errors are retrieved on the calling thread via `rillane_ffi_last_error`
//! (TLS semantics align with the single-threaded JNI calling convention). This module compiles
//! only for `target_os = "android"`, with zero host-side burden.

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use std::os::raw::c_char;

use crate::FfiHandle;
use crate::{
    rillane_ffi_diagnostic_ipc_start, rillane_ffi_diagnostic_ipc_stop,
    rillane_ffi_dns_resolvers_json, rillane_ffi_dns_stats_json, rillane_ffi_flow_json,
    rillane_ffi_flows_json, rillane_ffi_free_string, rillane_ffi_is_running,
    rillane_ffi_last_error, rillane_ffi_network_changed, rillane_ffi_nodes_json,
    rillane_ffi_probe_nodes_json, rillane_ffi_routing_json, rillane_ffi_stats_json,
    rillane_ffi_stop, rillane_ffi_subscription_config_yaml, rillane_ffi_subscription_nodes_json,
    rillane_ffi_tun_start, rillane_ffi_tun_stop,
};

fn handle_from(j: jlong) -> *mut FfiHandle {
    // jlong(64) -> usize -> pointer: pointer-width truncation is safe (the pointer value itself never exceeds its width)
    j as usize as *mut FfiHandle
}

// jni 0.21: JNIEnv methods take &mut (conservative Java interaction surface signatures)
fn jstring_from(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(j) => j.into_raw(),
        // JString construction failed (OOM etc): return NULL; the Kotlin side treats it as nullable
        Err(_) => std::ptr::null_mut(),
    }
}

fn config_bytes(env: &mut JNIEnv, config: &JString) -> Result<String, jstring> {
    match env.get_string(config) {
        Ok(s) => Ok(s.to_string_lossy().into_owned()),
        Err(_) => Err(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_version(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let v = unsafe { std::ffi::CStr::from_ptr(crate::rillane_ffi_version()) }
        .to_string_lossy()
        .into_owned();
    jstring_from(&mut env, &v)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_lastError(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let err = unsafe { rillane_ffi_last_error() };
    if err.is_null() {
        return std::ptr::null_mut();
    }
    let msg = unsafe { std::ffi::CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(err) };
    jstring_from(&mut env, &msg)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_start(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jlong {
    let yaml = match config_bytes(&mut env, &config) {
        Ok(s) => s,
        Err(null) => return null as jlong,
    };
    let h = unsafe { crate::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    h as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_startWithSecrets(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
    secrets_json: JString,
) -> jlong {
    let yaml = match config_bytes(&mut env, &config) {
        Ok(s) => s,
        Err(null) => return null as jlong,
    };
    let secrets = match config_bytes(&mut env, &secrets_json) {
        Ok(s) => s,
        Err(null) => return null as jlong,
    };
    let h = unsafe {
        crate::rillane_ffi_start_with_secrets(
            yaml.as_ptr().cast(),
            yaml.len(),
            secrets.as_ptr().cast(),
            secrets.len(),
        )
    };
    h as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_networkChanged(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    unsafe { rillane_ffi_network_changed(handle_from(handle)) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_stop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    unsafe { rillane_ffi_stop(handle_from(handle)) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_isRunning(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    unsafe { rillane_ffi_is_running(handle_from(handle)) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_statsJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let s = unsafe { rillane_ffi_stats_json(handle_from(handle)) };
    if s.is_null() {
        return std::ptr::null_mut();
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(s) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(s) };
    jstring_from(&mut env, &raw)
}

/// Query-surface JSON (RIL-150): shared wrapper for the six handle-only queries - NULL -> nullable jstring.
/// Naming convention matches `statsJson`: camelCase aligned with the Kotlin `external fun`.
fn query_json(
    env: &mut JNIEnv,
    handle: jlong,
    f: unsafe extern "C" fn(*const FfiHandle) -> *mut c_char,
) -> jstring {
    let s = unsafe { f(handle_from(handle)) };
    if s.is_null() {
        return std::ptr::null_mut();
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(s) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(s) };
    jstring_from(env, &raw)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_routingJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    query_json(&mut env, handle, rillane_ffi_routing_json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_nodesJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    query_json(&mut env, handle, rillane_ffi_nodes_json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_probeNodesJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    target: JString,
    timeout_ms: jint,
) -> jstring {
    let target = match config_bytes(&mut env, &target) {
        Ok(s) => s,
        Err(null) => return null,
    };
    // jint is signed; a negative timeout would wrap to a huge u32 -> clamp to 0
    // ("url-test default") rather than wait ~49 days
    let raw = unsafe {
        rillane_ffi_probe_nodes_json(
            handle_from(handle),
            target.as_ptr().cast(),
            target.len(),
            timeout_ms.max(0) as u32,
        )
    };
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    let json = unsafe { std::ffi::CStr::from_ptr(raw) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(raw) };
    jstring_from(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_dnsStatsJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    query_json(&mut env, handle, rillane_ffi_dns_stats_json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_dnsResolversJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    query_json(&mut env, handle, rillane_ffi_dns_resolvers_json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_flowsJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jlong,
    limit: jlong,
) -> jstring {
    let s = unsafe { rillane_ffi_flows_json(handle_from(handle), offset as usize, limit as usize) };
    if s.is_null() {
        return std::ptr::null_mut();
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(s) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(s) };
    jstring_from(&mut env, &raw)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_flowJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    flow_id: JString,
) -> jstring {
    // jstring -> UTF-8 C string (CString keeps the NUL terminator - passing a String pointer
    // straight to CStr::from_ptr is an out-of-bounds read; id contains NUL -> NULL + last_error)
    let id_bytes = match env.get_string(&flow_id) {
        Ok(s) => s.to_string_lossy().into_owned(),
        Err(_) => return std::ptr::null_mut(),
    };
    let id_c = match std::ffi::CString::new(id_bytes) {
        Ok(c) => c,
        Err(_) => return std::ptr::null_mut(),
    };
    let s = unsafe { rillane_ffi_flow_json(handle_from(handle), id_c.as_ptr()) };
    if s.is_null() {
        return std::ptr::null_mut();
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(s) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(s) };
    jstring_from(&mut env, &raw)
}

/// Bounded diagnostic IPC (RIL-044 stage 4): path is explicitly passed by the host (no default listening surface),
/// jstring -> CString keeps the NUL terminator (same discipline as flowJson).
#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_diagnosticIpcStart(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path: JString,
) -> jint {
    let bytes = match env.get_string(&path) {
        Ok(s) => s.to_string_lossy().into_owned(),
        Err(_) => return -1,
    };
    let path = match std::ffi::CString::new(bytes) {
        Ok(c) => c,
        Err(_) => {
            crate::set_last_error("ipc.start.bad_path".into());
            return -1;
        }
    };
    unsafe { rillane_ffi_diagnostic_ipc_start(handle_from(handle), path.as_ptr()) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_diagnosticIpcStop(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    unsafe { rillane_ffi_diagnostic_ipc_stop() }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_tunStart(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    fd: jint,
) -> jint {
    unsafe { rillane_ffi_tun_start(handle_from(handle), fd) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_tunStop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    unsafe { rillane_ffi_tun_stop(handle_from(handle)) }
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_subscriptionNodesJson(
    mut env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    let payload = match config_bytes(&mut env, &content) {
        Ok(s) => s,
        Err(null) => return null,
    };
    let raw =
        unsafe { rillane_ffi_subscription_nodes_json(payload.as_ptr().cast(), payload.len()) };
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    let json = unsafe { std::ffi::CStr::from_ptr(raw) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(raw) };
    jstring_from(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_rillane_rillane_RillaneFfi_subscriptionConfigYaml(
    mut env: JNIEnv,
    _class: JClass,
    content: JString,
) -> jstring {
    let payload = match config_bytes(&mut env, &content) {
        Ok(s) => s,
        Err(null) => return null,
    };
    let raw =
        unsafe { rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len()) };
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    let yaml = unsafe { std::ffi::CStr::from_ptr(raw) }
        .to_string_lossy()
        .into_owned();
    unsafe { rillane_ffi_free_string(raw) };
    jstring_from(&mut env, &yaml)
}
