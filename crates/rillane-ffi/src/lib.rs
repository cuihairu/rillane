//! rillane-ffi - mobile C ABI minimal path (P3-4)
//!
//! The C ABI exposed to Android (VpnService) / iOS (NEPacketTunnelProvider):
//! a config YAML string -> starts the full rillane runtime (the same `RuntimeBuilder`
//! path as rillaned), with the TUN fd held by this layer running the **minimal data
//! path** - ICMP echo reply rotation, for one round of traffic acceptance of
//! "VpnService creates tun -> kernel routes -> FFI replies -> ping succeeds".
//!
//! ## Boundaries (stated honestly)
//! - The real TCP/UDP proxy path (IP stream reassembly -> FlowRouter -> egress) lands
//!   with P1-2 TunIngress; this layer's `tun_start` fd holding and polling loop is its
//!   takeover point - at that point TunIngress replaces `echo_reply`, and the C ABI
//!   shape stays unchanged.
//! - Runtime errors inside async tasks do not enter `last_error` (TLS only records
//!   FFI-call synchronous errors, same boundary as the rillaned control-plane rt_task
//!   presentation path).
//!
//! ## Memory and threading conventions
//! - Strings returned to C (`version`/`stats_json`/`last_error`) must always be returned
//!   via `rillane_ffi_free_string`; the `last_error` pointer is valid until overwritten by
//!   the next error on the same thread.
//! - All handle inputs come from `rillane_ffi_start` and dangle after `rillane_ffi_stop`;
//!   never reuse them.
//! - One dedicated tokio runtime per instance (2 workers - a mobile power-saving tradeoff,
//!   see `start`).

use std::ffi::{c_char, CStr, CString};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rillane_config::RillaneConfig;
use rillane_core::query::{FlowQueryFilter, FlowState};
use rillane_core::trace::FlowId;
use rillane_core::trace_json::{collector_stats_json, trace_json};
use rillane_runtime::runtime_builder::RuntimeBuilder;

// The TUN takeover surface (fd holding + poll loop) is unix-semantics (Android/iOS/Linux);
// the non-unix compilation surface keeps an empty shell (tun_start Errs at runtime, same
// policy as the platform surface always Erring on non-Linux)
#[cfg(unix)]
mod tun;
#[cfg(unix)]
pub use tun::echo_reply;

// Bounded diagnostic IPC (RIL-044 stage 4): unix domain socket read-only bridge, explicitly started/stopped by the host
#[cfg(unix)]
mod diagnostic_ipc;

#[cfg(target_os = "android")]
mod jni_bridge;

// ---------------------------------------------------------------------------
// Internal instance
// ---------------------------------------------------------------------------

/// FFI handle (opaque to the C side; the header declares `typedef struct rillane_ffi_handle ...`)
pub struct FfiHandle {
    /// Instance-private tokio runtime: single-instance isolation; shutdown_timeout wind-down on stop
    tokio_rt: tokio::runtime::Runtime,
    /// `Arc` shared: the diagnostic IPC bridge's accept thread reads from a read-only snapshot
    /// (RIL-044 stage 4); the `Runtime` query surface is all `&self`, zero mutable shared surface
    rillane: Arc<rillane_runtime::runtime_builder::Runtime>,
    /// TUN thread stop flag (visible within the 200ms poll timeout, see tun::spawn)
    tun_stop: Arc<AtomicBool>,
    /// Current TUN thread (Some = running); joined on stop/rillane_ffi_tun_stop
    tun_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Held TUN fd (-1 = not attached), observation only; ownership is in the thread's OwnedFd
    tun_fd: Arc<AtomicI32>,
}

impl FfiHandle {
    fn is_running(&self) -> bool {
        self.rillane.is_running()
    }
}

// ---------------------------------------------------------------------------
// last_error (TLS)
// ---------------------------------------------------------------------------

thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<CString>> = const { std::cell::RefCell::new(None) };
}

fn set_last_error(msg: String) {
    let c = CString::new(msg)
        .unwrap_or_else(|_| CString::new("last error contained NUL").expect("static"));
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(c));
}

fn take_last_error_str() -> Option<&'static str> {
    // Take the message away: errors are one-shot, cleared on read to avoid stale errors
    // misreporting across calls
    LAST_ERROR.with(|slot| {
        slot.borrow_mut().take().map(|c| {
            let leaked: &'static CStr = Box::leak(c.into_boxed_c_str());
            leaked
                .to_str()
                .expect("last_error is always built from a String, UTF-8")
        })
    })
}

// ---------------------------------------------------------------------------
// C ABI
// ---------------------------------------------------------------------------

/// Version string (workspace version); pointer is statically valid
///
/// # Safety
/// The returned pointer lives for the process lifetime, no free needed; read-only.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_version() -> *const c_char {
    static VERSION: OnceLock<CString> = OnceLock::new();
    VERSION
        .get_or_init(|| CString::new(env!("CARGO_PKG_VERSION")).expect("version has no NUL"))
        .as_ptr()
}

/// Reads and clears the most recent FFI error on the same thread (cleared on read); NULL when no error
///
/// # Safety
/// The returned pointer is valid until the next error is set on the same thread; free it with
/// `rillane_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_last_error() -> *mut c_char {
    match take_last_error_str() {
        Some(s) => match CString::new(s) {
            Ok(c) => c.into_raw(),
            Err(_) => ptr::null_mut(),
        },
        None => ptr::null_mut(),
    }
}

/// Starts the full rillane runtime from config YAML, returning an opaque handle (NULL + last_error on failure)
///
/// # Safety
/// `config_yaml` must point to at least `config_len` bytes of valid UTF-8 (a trailing NUL is
/// tolerated, the trailing NUL is stripped); the returned handle pairs with exactly one `rillane_ffi_stop`.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_start(
    config_yaml: *const c_char,
    config_len: usize,
) -> *mut FfiHandle {
    let Some(yaml) = (unsafe { read_config_str(config_yaml, config_len) }) else {
        return ptr::null_mut();
    };
    // The pass-through path has no resolution surface: a secret reference in the config means
    // the host called the wrong start entry; treating a reference literal as a password is a
    // silent misconfiguration - fail-closed points at the correct entry.
    if yaml.contains(SECRET_REF_MARKER) {
        set_last_error(
            "config_yaml contains secret references; they must be provided via rillane_ffi_start_with_secrets [secret.ref.missing]"
                .into(),
        );
        return ptr::null_mut();
    }
    start_from_yaml(yaml)
}

/// Reads and validates the config YAML (shared by both start entries): null/empty, trailing NUL
/// tolerance, UTF-8. On failure, last_error has been written and None is returned
/// (same wording as the original `rillane_ffi_start`).
///
/// # Safety
/// `config_yaml` must point to at least `config_len` bytes (a trailing NUL is tolerated).
unsafe fn read_config_str<'a>(config_yaml: *const c_char, config_len: usize) -> Option<&'a str> {
    if config_yaml.is_null() || config_len == 0 {
        set_last_error("config_yaml is null/empty".into());
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(config_yaml.cast::<u8>(), config_len) };
    // Tolerate callers passing a C string with a trailing NUL (common from Kotlin jstring->UTF-8)
    let bytes = match bytes.iter().position(|&b| b == 0) {
        Some(0) => {
            set_last_error("config_yaml starts with NUL".into());
            return None;
        }
        Some(i) => &bytes[..i],
        None => bytes,
    };
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            set_last_error(format!("config_yaml is not UTF-8: {e}"));
            None
        }
    }
}

/// Catches a start panic and folds it into NULL + last_error (shared wind-down for both start entries)
fn start_from_yaml(yaml: &str) -> *mut FfiHandle {
    match catch_unwind(AssertUnwindSafe(|| start_inner(yaml))) {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            set_last_error(format!("start failed: {e:#}"));
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic during start (intercepted)".into());
            ptr::null_mut()
        }
    }
}

/// `${secret:<name>}` reference marker (RIL-044 config/secret reference injection surface)
const SECRET_REF_MARKER: &str = "${secret:";

/// Resolves `${secret:<name>}` secret references in the config YAML (RIL-044).
///
/// Discipline (same wording as the module header and header file):
/// - **Single pass, no re-scan of substituted values** - even if a secret value substituted into
///   the output looks like a reference (contains `${secret:`), it is treated as a literal and never
///   expanded a second time (guards against recursive injection);
/// - **fail-closed** - missing closing brace / empty name / non-string map value ->
///   `secret.ref.malformed`; missing key in the map -> `secret.ref.missing`; never silently
///   substituted with an empty string;
/// - **No silent map drift** - keys in the map never referenced (the template renamed a reference
///   or a key is misspelled) -> named as `secret.map.unused`, so the host never believes the
///   secret is wired when it is not.
fn resolve_secret_refs(
    yaml: &str,
    secrets: &serde_json::Map<String, serde_json::Value>,
) -> anyhow::Result<String> {
    let mut out = String::with_capacity(yaml.len());
    let mut rest = yaml;
    let mut used: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    while let Some(pos) = rest.find(SECRET_REF_MARKER) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + SECRET_REF_MARKER.len()..];
        let Some(close) = tail.find('}') else {
            anyhow::bail!(
                "secret reference missing closing brace [secret.ref.malformed]: {}...",
                &rest[pos..(pos + 40).min(rest.len())]
            );
        };
        let name = &tail[..close];
        if name.is_empty() {
            anyhow::bail!("secret reference name is empty [secret.ref.malformed]");
        }
        match secrets.get(name) {
            Some(serde_json::Value::String(value)) => {
                used.insert(name);
                // Insert verbatim, no re-scan (non-recursive)
                out.push_str(value);
            }
            Some(_) => anyhow::bail!(
                "secret reference value must be a string [secret.ref.malformed]: {name}"
            ),
            None => anyhow::bail!("secret reference not provided [secret.ref.missing]: {name}"),
        }
        rest = &tail[close + 1..];
    }
    out.push_str(rest);
    let unused: Vec<&String> = secrets
        .keys()
        .filter(|k| !used.contains(k.as_str()))
        .collect();
    if !unused.is_empty() {
        anyhow::bail!("secret map has unused keys [secret.map.unused]: {unused:?}");
    }
    Ok(out)
}

/// Starts the full runtime from config YAML + a secret reference table (RIL-044 config/secret reference injection surface).
///
/// `${secret:<name>}` references in the config YAML are resolved from `secrets_json` (a JSON
/// object whose values are all strings): single-pass, non-recursive, fail-closed (stable codes
/// `secret.ref.missing` / `secret.ref.malformed` / `secret.map.invalid` / `secret.map.unused`).
/// A config with no references + the empty table `{}` is equivalent to the `rillane_ffi_start`
/// pass-through path.
///
/// # Safety
/// Both pointer/length pairs follow the `rillane_ffi_start` rules (>= len bytes of UTF-8, trailing
/// NUL tolerated); the returned handle pairs with exactly one `rillane_ffi_stop`.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_start_with_secrets(
    config_yaml: *const c_char,
    config_len: usize,
    secrets_json: *const c_char,
    secrets_len: usize,
) -> *mut FfiHandle {
    let Some(yaml) = (unsafe { read_config_str(config_yaml, config_len) }) else {
        return ptr::null_mut();
    };
    if secrets_json.is_null() || secrets_len == 0 {
        set_last_error("secrets_json is null/empty".into());
        return ptr::null_mut();
    }
    let sbytes = unsafe { std::slice::from_raw_parts(secrets_json.cast::<u8>(), secrets_len) };
    let sbytes = match sbytes.iter().position(|&b| b == 0) {
        Some(0) => {
            set_last_error("secrets_json starts with NUL".into());
            return ptr::null_mut();
        }
        Some(i) => &sbytes[..i],
        None => sbytes,
    };
    let stext = match std::str::from_utf8(sbytes) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!("secrets_json is not UTF-8: {e}"));
            return ptr::null_mut();
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(stext) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(format!(
                "secrets_json is invalid JSON [secret.map.invalid]: {e}"
            ));
            return ptr::null_mut();
        }
    };
    let Some(map) = parsed.as_object() else {
        set_last_error("secrets_json must be a JSON object [secret.map.invalid]".into());
        return ptr::null_mut();
    };
    if map.values().any(|v| !v.is_string()) {
        set_last_error("secrets_json values must all be strings [secret.map.invalid]".into());
        return ptr::null_mut();
    }
    let resolved = match resolve_secret_refs(yaml, map) {
        Ok(r) => r,
        Err(e) => {
            set_last_error(format!("{e:#}"));
            return ptr::null_mut();
        }
    };
    start_from_yaml(&resolved)
}

/// JSON value -> C string (`into_raw`; the caller returns it via `rillane_ffi_free_string`)
fn json_to_raw(value: serde_json::Value) -> *mut c_char {
    match CString::new(value.to_string()) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// DTO construction shared by the C query surface and the bounded diagnostic IPC (one field
/// contract - if the two surfaces drift, the shape the host reads via diagnostics differs from
/// the C ABI; the contract gate pins this down with verbatim JSON equality).
type CoreRuntime = rillane_runtime::runtime_builder::Runtime;

fn stats_value(r: &CoreRuntime, tun_fd: &AtomicI32) -> serde_json::Value {
    let stats = r.get_stats();
    serde_json::json!({
        "uptime_seconds": stats.uptime_seconds,
        "total_connections": stats.total_connections,
        "active_connections": stats.active_connections,
        "total_bytes_transferred": stats.total_bytes_transferred,
        "bytes_uploaded": stats.bytes_uploaded,
        "bytes_downloaded": stats.bytes_downloaded,
        "error_count": stats.error_count,
        "is_running": r.is_running(),
        "tun_fd": tun_fd.load(Ordering::Relaxed),
    })
}

fn routing_value(r: &CoreRuntime) -> serde_json::Value {
    let cfg = r.get_config();
    let groups = serde_json::to_value(&cfg.routing.groups).unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "schema_version": 1u32,
        "mode": cfg.routing.mode,
        "default_node": cfg.routing.default_node,
        "global_node": cfg.routing.global_node,
        "direct_node": cfg.routing.direct_node,
        "groups": groups,
        "rules_count": cfg.routing.rules.len(),
    })
}

fn nodes_value(r: &CoreRuntime) -> serde_json::Value {
    let cfg = r.get_config();
    let quality = serde_json::to_value(r.get_routing_quality()).unwrap_or(serde_json::Value::Null);
    let egress: Vec<serde_json::Value> = cfg
        .egress
        .iter()
        .map(|e| {
            let spec = serde_json::to_value(&e.spec).unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "name": e.name,
                "type": spec.get("type").cloned().unwrap_or(serde_json::Value::Null),
            })
        })
        .collect();
    let subscriptions: Vec<serde_json::Value> = match r.get_subscription_manager() {
        Some(m) => m
            .list_subscriptions()
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "enabled": s.enabled,
                    "type": s.r#type,
                })
            })
            .collect(),
        None => Vec::new(),
    };
    serde_json::json!({
        "schema_version": 1u32,
        "groups": quality,
        "egress": egress,
        "subscriptions": subscriptions,
    })
}

fn dns_stats_value(r: &CoreRuntime) -> serde_json::Value {
    match r.get_dns_service() {
        Some(svc) => {
            let s = svc.stats_snapshot();
            serde_json::json!({
                "schema_version": 1u32,
                "enabled": true,
                "listen": svc.listen().to_string(),
                "total_queries": s.total_queries,
                "cache_hits": s.cache_hits,
                "cache_misses": s.cache_misses,
                "cache_hit_rate": s.cache_hit_rate,
                "upstream_failures": s.upstream_failures,
                "pollution_suspected": s.pollution_suspected,
                "domestic_queries": s.domestic_queries,
                "trusted_queries": s.trusted_queries,
            })
        }
        None => serde_json::json!({
            "schema_version": 1u32,
            "enabled": false,
            "listen": null,
            "total_queries": 0u64,
            "cache_hits": 0u64,
            "cache_misses": 0u64,
            "cache_hit_rate": 0.0,
            "upstream_failures": 0u64,
            "pollution_suspected": 0u64,
            "domestic_queries": 0u64,
            "trusted_queries": 0u64,
        }),
    }
}

fn dns_resolvers_value(r: &CoreRuntime) -> serde_json::Value {
    match r.get_dns_service() {
        Some(svc) => {
            let s = svc.resolver_snapshot();
            serde_json::json!({
                "schema_version": 1u32,
                "enabled": true,
                "listen": svc.listen().to_string(),
                "domestic": s.domestic,
                "trusted": s.trusted,
                "bootstrap": s.bootstrap,
                "bootstrap_mode": s.bootstrap_mode,
                "rules": s.rules,
                "default_group": s.default_group,
                "anti_poison": s.anti_poison,
                "timeout_ms": s.timeout_ms,
                "retries": s.retries,
                "cache_enabled": s.cache_enabled,
                "tls_skip_verify": s.tls_skip_verify,
                "egress_mark": s.egress_mark,
                "udp_egress_marked": s.udp_egress_marked,
                "dot_egress_marked": s.dot_egress_marked,
                "doh_egress_marked": s.doh_egress_marked,
            })
        }
        None => serde_json::json!({
            "schema_version": 1u32,
            "enabled": false,
            "listen": null,
            "domestic": Vec::<String>::new(),
            "trusted": Vec::<String>::new(),
            "bootstrap": Vec::<String>::new(),
            "bootstrap_mode": "",
            "rules": 0usize,
            "default_group": "",
            "anti_poison": "",
            "timeout_ms": 0u64,
            "retries": 0u32,
            "cache_enabled": false,
            "tls_skip_verify": false,
            "egress_mark": 0u32,
            "udp_egress_marked": false,
            "dot_egress_marked": false,
            "doh_egress_marked": false,
        }),
    }
}

fn flows_value(r: &CoreRuntime, offset: usize, limit: usize) -> serde_json::Value {
    if limit == 0 {
        return serde_json::json!({
            "schema_version": 1u32,
            "error": "query.page.invalid",
        });
    }
    let page = match r
        .flow_query()
        .list(&FlowQueryFilter::default(), offset, limit)
    {
        Ok(page) => page,
        Err(err) => {
            return serde_json::json!({
                "schema_version": 1u32,
                "error": err.code(),
            })
        }
    };
    let items: Vec<serde_json::Value> = page
        .items
        .iter()
        .map(|summary| {
            serde_json::json!({
                "flow": summary.flow.as_str(),
                "origin": summary.origin.as_str(),
                "generation": summary.generation,
                "state": match summary.state {
                    FlowState::Active => "active",
                    FlowState::Closed => "closed",
                },
                "events": summary.events,
                "first_wall_ms": summary.first_wall_ms,
                "last_code": summary.last_code,
            })
        })
        .collect();
    serde_json::json!({
        "schema_version": 1u32,
        "total_matching": page.total_matching,
        "offset": page.offset,
        "limit": limit,
        "items": items,
    })
}

/// IPC read-only handle: holds only the runtime `Arc` and the TUN fd observation counter, no mutable
/// surface. `Clone` only bumps the reference count - the accept thread's lifetime decouples from the
/// calling handle's.
#[derive(Clone)]
pub(crate) struct IpcHandle {
    rillane: Arc<CoreRuntime>,
    tun_fd: Arc<AtomicI32>,
}

impl IpcHandle {
    /// Dispatch within the verb allowlist; returns a JSON shape verbatim-identical to the C query surface.
    fn dispatch(&self, verb: &str) -> Result<String, &'static str> {
        let value = match verb {
            "stats" => stats_value(&self.rillane, &self.tun_fd),
            "routing" => routing_value(&self.rillane),
            "nodes" => nodes_value(&self.rillane),
            "dns_stats" => dns_stats_value(&self.rillane),
            "dns_resolvers" => dns_resolvers_value(&self.rillane),
            // Line-frame protocol has no argument surface: fixed first-page pagination (0/100), same DTO as the C surface
            "flows" => flows_value(&self.rillane, 0, 100),
            _ => return Err("ipc.request.unknown_verb"),
        };
        Ok(value.to_string())
    }
}

/// Extracts the IPC read-only projection from the FFI handle (no tokio runtime copy, no ownership transfer)
#[cfg(unix)]
fn clone_handle_for_ipc(handle: &FfiHandle) -> IpcHandle {
    IpcHandle {
        rillane: handle.rillane.clone(),
        tun_fd: handle.tun_fd.clone(),
    }
}

/// Reads a NUL-terminated C string (the IPC path argument); NULL/non-UTF-8 is always None (last_error written)
///
/// # Safety
/// `s` must be a valid NUL-terminated C string or NULL.
#[cfg(unix)]
unsafe fn read_c_string(s: *const c_char) -> Option<String> {
    if s.is_null() {
        set_last_error("ipc.start.path null pointer".into());
        return None;
    }
    match unsafe { CStr::from_ptr(s) }.to_str() {
        Ok(v) => Some(v.to_string()),
        Err(e) => {
            set_last_error(format!("ipc.start.path is not UTF-8: {e}"));
            None
        }
    }
}

fn start_inner(yaml: &str) -> anyhow::Result<*mut FfiHandle> {
    let config: RillaneConfig = serde_yaml::from_str(yaml)?;
    // Mobile workers=2: the ingress/DNS/subscription surface task volume is small, so more cores
    // yield to power saving (desktop rillaned uses the default num_cpus; this is the FFI surface's
    // explicit tradeoff)
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let rillane = Arc::new(RuntimeBuilder::new(config).build()?);
    tokio_rt.block_on(rillane.start())?;
    Ok(Box::into_raw(Box::new(FfiHandle {
        tokio_rt,
        rillane,
        tun_stop: Arc::new(AtomicBool::new(false)),
        tun_thread: Mutex::new(None),
        tun_fd: Arc::new(AtomicI32::new(-1)),
    })))
}

/// Stops and frees the handle (the TUN thread winds down first; the handle dangles afterward);
/// 0 on success / -1 on failure
///
/// # Safety
/// `handle` must be a pointer returned by `rillane_ffi_start` that has not been stopped; NULL is
/// tolerated (-1 + last_error, for idempotent wind-down).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_stop(handle: *mut FfiHandle) -> i32 {
    if handle.is_null() {
        set_last_error("rillane_ffi_stop: null handle".into());
        return -1;
    }
    let boxed = unsafe { Box::from_raw(handle) };
    match catch_unwind(AssertUnwindSafe(|| stop_inner(boxed))) {
        Ok(()) => 0,
        Err(_) => {
            set_last_error("panic during stop (intercepted)".into());
            -1
        }
    }
}

fn stop_inner(h: Box<FfiHandle>) {
    // Wind down the bounded diagnostic IPC bridge first: the accept thread holds an
    // `Arc<Runtime>` co-living with the handle; once the bridge is down, no new query
    // connections appear during stop (RIL-044 stage 4)
    #[cfg(unix)]
    let _ = diagnostic_ipc::ipc_stop();
    tun_stop_inner(&h);
    let _ = h.tokio_rt.block_on(h.rillane.stop());
    // Wind-down shutdown: 2s cap, so an occasional straggler task cannot pin the calling
    // thread (plain async tasks are cancelled at await points, no lingering blocked-thread
    // surface); moving the tokio_rt out of the Box here is legal (FfiHandle has no Drop)
    h.tokio_rt.shutdown_timeout(Duration::from_secs(2));
}

/// Bounded diagnostic IPC start (RIL-044 stage 4): starts a read-only diagnostic bridge on a host-chosen UDS path.
///
/// Design boundary (`docs/architecture/control.md`): mobile does not run MCP / an inbound
/// management port on the phone by default; this surface is the **authorized host IPC** -
/// listening starts only when the host explicitly passes a path, and the process has zero
/// listening surface by default. Line-frame protocol (one request per line), a read-only verb
/// allowlist (stats/routing/nodes/dns_stats/dns_resolvers/flows), bidirectional length caps, one
/// request per connection; stable error codes appear in last_error (`ipc.start.duplicate_path` /
/// `ipc.request.oversize` / `ipc.request.unknown_verb`, etc.). Verbatim-same shape as the C query
/// surface (same DTO construction).
///
/// Returns 0 on success / -1 on failure (NULL handle / invalid path / duplicate path / bind failure).
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> -1 + last_error); `path` must be a valid
/// NUL-terminated C string (host-explicit path, no default path).
#[no_mangle]
#[cfg(unix)]
pub unsafe extern "C" fn rillane_ffi_diagnostic_ipc_start(
    handle: *const FfiHandle,
    path: *const c_char,
) -> i32 {
    if handle.is_null() {
        set_last_error(diagnostic_ipc::ERR_NULL_HANDLE.into());
        return -1;
    }
    let path = match unsafe { read_c_string(path) } {
        Some(p) => p,
        None => return -1, // read_c_string has written last_error
    };
    match diagnostic_ipc::ipc_start(unsafe { &*handle }, &path) {
        Ok(()) => 0,
        Err(code) => {
            set_last_error(code);
            -1
        }
    }
}

/// Stops the diagnostic bridge (idempotent, repeatable; not started = -1 + the
/// `ipc.stop.already_stopped` stable code)
///
/// Returns 0 on success / -1 when not running.
///
/// # Safety
/// No inputs; the handle is separately wound down via `rillane_ffi_stop` (which reaps the bridge first).
#[no_mangle]
#[cfg(unix)]
pub unsafe extern "C" fn rillane_ffi_diagnostic_ipc_stop() -> i32 {
    match diagnostic_ipc::ipc_stop() {
        Ok(()) => 0,
        Err(code) => {
            set_last_error(code);
            -1
        }
    }
}

/// Notifies the core that the host's underlying network changed (the core half of the RIL-044 lifecycle
/// contract's "network changed" surface)
///
/// Semantics today: flush the DNS cache (`DnsService::clear_cache` pass-through) - after a network
/// switch, stale cached answers from the old network are no longer reused and later resolutions
/// re-query on the new network; a missing/disabled DNS block = an honest no-op still returning 0
/// (flushing nothing is success). Repeatable (stateless, idempotent). In-flight forwarded flows are
/// not cut proactively: the session-drain boundary belongs to the RIL-022/023 consumer side (the
/// publisher only keeps accounts), and network changes follow the same boundary - old-network flows
/// fail naturally; the host need not, and must not, rely on this surface to cut flows.
///
/// Returns 0 on success / -1 on an invalid handle (NULL -> -1 + last_error).
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> -1).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_network_changed(handle: *const FfiHandle) -> i32 {
    if handle.is_null() {
        set_last_error("rillane_ffi_network_changed: null handle".into());
        return -1;
    }
    let h = unsafe { &*handle };
    match catch_unwind(AssertUnwindSafe(|| {
        if let Some(svc) = h.rillane.get_dns_service() {
            svc.clear_cache();
        }
    })) {
        Ok(()) => 0,
        Err(_) => {
            set_last_error("panic during network-changed handling (intercepted)".into());
            -1
        }
    }
}

/// Running state (1 running / 0 stopped / -1 invalid handle)
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> -1).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_is_running(handle: *const FfiHandle) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let h = unsafe { &*handle };
    if h.is_running() {
        1
    } else {
        0
    }
}

/// Running-stats JSON (the caller frees it with `rillane_ffi_free_string`; NULL on an invalid handle)
///
/// # Safety
/// `handle` must be a valid handle or NULL.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_stats_json(handle: *const FfiHandle) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_stats_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(stats_value(&h.rillane, &h.tun_fd))
}

// ---------------------------------------------------------------------------
// Query surface (RIL-150): the Android four-tab data sources - the same field
// contract as the rillaned control plane (honest routing/nodes/dns absence,
// flows pagination, flow detail), so mobile clients can directly reuse the
// control-plane DTO field names. All are `handle -> *mut c_char`, `free_string`.
// ---------------------------------------------------------------------------

/// Routing summary JSON (selection mode / default-global-direct egress / groups / rule count - the
/// home mode read-only surface; `mode` via serde snake_case (rule/global/direct))
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_routing_json(handle: *const FfiHandle) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_routing_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(routing_value(&h.rillane))
}

/// Nodes JSON (live group quality reports + egress node names/types + subscription sources - the nodes
/// tab; group quality is already `Serialize`, and egress takes only name/type so no credentials leak)
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_nodes_json(handle: *const FfiHandle) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_nodes_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(nodes_value(&h.rillane))
}

/// On-demand node latency probe (RIL-164): measures one HTTP HEAD round trip
/// through each configured egress to `target` (`host:port`) — the same
/// measurement the scheduled url-test round performs, but on demand and not
/// gated on a `url_test` block, so a client can offer "测速" without config
/// surgery. Results land in the same health/latency tables the scheduled round
/// writes, so a manual round is as visible to routing as a scheduled one.
///
/// `timeout_ms == 0` means "use the url-test default" (5000ms), not "fail
/// instantly"; the probe path defaults to `/generate_204` (same default as
/// `UrlTestConfig`). `target` is trimmed before splitting at the last `:`.
///
/// Expected user input (an unparseable target) is reported **inside the
/// envelope** as `error:"probe.target.invalid"` for every node — never NULL.
/// NULL + last_error is reserved for ABI-level failures (null handle/target,
/// invalid UTF-8). The result must be returned via `rillane_ffi_free_string`.
///
/// # Safety
/// `handle` must be a valid handle or NULL; `target` must point to `len`
/// readable bytes or be NULL.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_probe_nodes_json(
    handle: *const FfiHandle,
    target: *const c_char,
    target_len: usize,
    timeout_ms: u32,
) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_probe_nodes_json: null handle".into());
        return ptr::null_mut();
    }
    if target.is_null() {
        set_last_error("rillane_ffi_probe_nodes_json: null target".into());
        return ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(target.cast::<u8>(), target_len) };
    let target_str = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!("rillane_ffi_probe_nodes_json: invalid utf-8: {e}"));
            return ptr::null_mut();
        }
    };
    let target = target_str.trim();
    let h = unsafe { &*handle };
    let timeout = if timeout_ms == 0 {
        Duration::from_millis(5_000)
    } else {
        Duration::from_millis(timeout_ms as u64)
    };
    let path = "/generate_204";
    let nodes: Vec<String> = h
        .rillane
        .get_config()
        .egress
        .iter()
        .map(|e| e.name.clone())
        .collect();
    // The tokio runtime is multi-thread and already running its tasks on
    // workers; block_on here drives the probe future on the calling thread
    // (the same shape `rillane_ffi_start` uses for `rillane.start()`).
    let outcomes = h
        .tokio_rt
        .block_on(h.rillane.probe_nodes(&nodes, target, path, timeout));
    json_to_raw(probe_nodes_value(
        target,
        path,
        timeout.as_millis() as u64,
        &outcomes,
    ))
}

/// Probe-envelope JSON. Every field comes from the engine's per-node outcome —
/// no inference about the node's internals, and an unavailable probe is a named
/// reason rather than a fabricated zero (RIL-093 honesty on the write side of
/// a measurement: "not measured" must never render as "0ms").
fn probe_nodes_value(
    target: &str,
    path: &str,
    timeout_ms: u64,
    outcomes: &[rillane_runtime::ProbeOutcome],
) -> serde_json::Value {
    let ok_count = outcomes.iter().filter(|o| o.ok).count();
    serde_json::json!({
        "schema_version": 1u32,
        "target": target,
        "path": path,
        "timeout_ms": timeout_ms,
        "node_count": outcomes.len(),
        "ok_count": ok_count,
        "results": outcomes
            .iter()
            .map(|o| {
                serde_json::json!({
                    "name": o.name,
                    "ok": o.ok,
                    "rtt_ms": o.rtt_ms,
                    "error": o.error,
                })
            })
            .collect::<Vec<_>>(),
    })
}

/// DNS stats JSON (same fields as the `/dns/stats` DTO - the settings DNS card; a missing
/// `network.dns` block = enabled:false with honest zero values)
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_dns_stats_json(handle: *const FfiHandle) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_dns_stats_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(dns_stats_value(&h.rillane))
}

/// DNS resolver-shape JSON (same fields as the `/dns/resolvers` DTO - the settings DNS card; a
/// missing block = enabled:false empty shape, same as `/dns/stats`)
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_dns_resolvers_json(handle: *const FfiHandle) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_dns_resolvers_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(dns_resolvers_value(&h.rillane))
}

/// Subscription parse preview (RIL-164 face one): static (no handle) — parses a
/// subscription payload (Clash YAML / bare URI list / Base64-wrapped list) into the
/// egress-node preview the import UI renders. The egress item shape is the same
/// `{name, type}` pair the runtime `nodes_json` emits, so the host renders both with
/// one face.
///
/// Errors are expected user input (garbage paste / strict-mode loss list, RIL-093),
/// so they land **inside the envelope** as `"error"` + `"message"` — never NULL.
/// NULL + last_error is reserved for ABI-level failures (bad pointer/UTF-8).
///
/// # Safety
/// `content` must point to `len` readable bytes or be NULL (NULL/invalid UTF-8 ->
/// NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_subscription_nodes_json(
    content: *const c_char,
    len: usize,
) -> *mut c_char {
    if content.is_null() {
        set_last_error("rillane_ffi_subscription_nodes_json: null content".into());
        return ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(content.cast::<u8>(), len) };
    let payload = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!(
                "rillane_ffi_subscription_nodes_json: invalid utf-8: {e}"
            ));
            return ptr::null_mut();
        }
    };
    json_to_raw(subscription_nodes_value(payload))
}

/// Convert a subscription payload into a persistable runtime config document
/// (YAML) — RIL-164 import persistence.
///
/// Unlike the preview verb this is a **write face**: every rejection (garbage
/// paste, strict loss list, unavailable runtime, or a document that fails to
/// load back) is NULL + last_error, so the caller never persists bytes the
/// runtime cannot start from. The returned YAML is round-trip-validated against
/// the same `RillaneConfig::from_str` face `rillane_ffi_start` uses; that is the
/// invariant behind the Kotlin resolver's "non-blank means usable" check.
///
/// # Safety
/// `content` must point to `len` readable bytes or be NULL (NULL/invalid UTF-8 ->
/// NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_subscription_config_yaml(
    content: *const c_char,
    len: usize,
) -> *mut c_char {
    if content.is_null() {
        set_last_error("rillane_ffi_subscription_config_yaml: null content".into());
        return ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(content.cast::<u8>(), len) };
    let payload = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!(
                "rillane_ffi_subscription_config_yaml: invalid utf-8: {e}"
            ));
            return ptr::null_mut();
        }
    };
    let config = match subscription_convert(payload) {
        Ok(result) => result.config,
        Err(SubscriptionConvertError::Runtime(e)) => {
            set_last_error(format!("subscription config runtime unavailable: {e}"));
            return ptr::null_mut();
        }
        Err(SubscriptionConvertError::Convert(e)) => {
            set_last_error(e);
            return ptr::null_mut();
        }
    };
    let yaml = match serde_yaml::to_string(&config) {
        Ok(y) => y,
        Err(e) => {
            set_last_error(format!("subscription config serialize failed: {e}"));
            return ptr::null_mut();
        }
    };
    // A write face must only ever hand out a document the runtime can load.
    if let Err(e) = RillaneConfig::from_str(&yaml, None) {
        set_last_error(format!("subscription config did not round-trip: {e:#}"));
        return ptr::null_mut();
    }
    match CString::new(yaml) {
        Ok(c) => c.into_raw(),
        Err(e) => {
            set_last_error(format!("subscription config contained NUL: {e}"));
            ptr::null_mut()
        }
    }
}

/// Why a subscription payload could not be converted into a runtime config.
enum SubscriptionConvertError {
    /// The throwaway conversion runtime could not be built.
    Runtime(String),
    /// The payload was rejected (parse failure / unsupported node / strict loss).
    Convert(String),
}

/// Convert a subscription payload into the runtime config it would import.
///
/// RIL-093 strict + RIL-016 NodesOnly: the preview and the persisted document
/// come from this one face, so the nodes the user sees are exactly the nodes
/// written; groups/rules/rule sets are local-policy owned and dropped, and any
/// semantic loss rejects the whole import instead of producing half a config.
fn subscription_convert(
    payload: &str,
) -> Result<rillane_subscription::converter::ConversionResult, SubscriptionConvertError> {
    use rillane_subscription::converter::{ConversionOptions, ImportMode, SubscriptionConverter};
    use rillane_subscription::Subscription;

    let options = ConversionOptions {
        import_mode: ImportMode::NodesOnly,
        strict_import: true,
        ..ConversionOptions::default()
    };
    let converter = SubscriptionConverter::with_options(options);
    let source = Subscription::new("preview".to_string(), String::new());

    // auto_convert is async only for interface symmetry (parse paths do no I/O);
    // a throwaway current-thread runtime keeps the C ABI sync.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| SubscriptionConvertError::Runtime(e.to_string()))?;
    rt.block_on(converter.auto_convert(&source, payload))
        .map_err(|e| SubscriptionConvertError::Convert(e.to_string()))
}

/// Parse a subscription payload into the preview envelope. Parse failures are
/// expected outcomes of user input, so they are reported in-band
/// (`"error":"subscription.parse.failed"`), keeping NULL for ABI-level faults only.
fn subscription_nodes_value(payload: &str) -> serde_json::Value {
    match subscription_convert(payload) {
        Ok(result) => {
            let egress: Vec<serde_json::Value> = result
                .config
                .egress
                .iter()
                .map(|e| {
                    let spec = serde_json::to_value(&e.spec).unwrap_or(serde_json::Value::Null);
                    serde_json::json!({
                        "name": e.name,
                        "type": spec.get("type").cloned().unwrap_or(serde_json::Value::Null),
                    })
                })
                .collect();
            serde_json::json!({
                "schema_version": 1u32,
                "detected": result.stats.input.subscription_type,
                "node_count": egress.len(),
                "egress": egress,
                "error": serde_json::Value::Null,
                "message": serde_json::Value::Null,
            })
        }
        Err(SubscriptionConvertError::Runtime(e)) => serde_json::json!({
            "schema_version": 1u32,
            "detected": serde_json::Value::Null,
            "node_count": 0usize,
            "egress": [],
            "error": "subscription.parse.failed",
            "message": format!("preview runtime unavailable: {e}"),
        }),
        Err(SubscriptionConvertError::Convert(e)) => serde_json::json!({
            "schema_version": 1u32,
            "detected": serde_json::Value::Null,
            "node_count": 0usize,
            "egress": [],
            "error": "subscription.parse.failed",
            "message": e,
        }),
    }
}

/// Active/recent connections paginated JSON (same envelope and item fields as `/trace/flows` - the
/// connections tab). `limit=0` is explicitly refused -> `"error":"query.page.invalid"` inside the
/// envelope (not NULL).
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_flows_json(
    handle: *const FfiHandle,
    offset: usize,
    limit: usize,
) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_flows_json: null handle".into());
        return ptr::null_mut();
    }
    let h = unsafe { &*handle };
    json_to_raw(flows_value(&h.rillane, offset, limit))
}

/// Single-flow detail JSON (same envelope as `/trace/flow` - the connection detail; unknown/invalid
/// ID = found:false + stable code + collector counts, never a "no packets sent" conclusion)
///
/// # Safety
/// `handle`/`flow_id` must be valid (NULL -> NULL + last_error).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_flow_json(
    handle: *const FfiHandle,
    flow_id: *const c_char,
) -> *mut c_char {
    if handle.is_null() {
        set_last_error("rillane_ffi_flow_json: null handle".into());
        return ptr::null_mut();
    }
    if flow_id.is_null() {
        set_last_error("rillane_ffi_flow_json: null flow_id".into());
        return ptr::null_mut();
    }
    let id = match unsafe { CStr::from_ptr(flow_id) }.to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("rillane_ffi_flow_json: flow_id is not UTF-8".into());
            return ptr::null_mut();
        }
    };
    let h = unsafe { &*handle };
    let flow = match FlowId::new(id) {
        Ok(flow) => flow,
        Err(err) => {
            return json_to_raw(serde_json::json!({
                "schema_version": 1u32,
                "found": false,
                "trace": null,
                "absence": {
                    "code": err.code(),
                    "note": err.context,
                },
            }))
        }
    };
    let dto = match h.rillane.flow_query().flow(&flow) {
        rillane_core::query::FlowRecord::Found(trace) => serde_json::json!({
            "schema_version": 1u32,
            "found": true,
            "trace": trace_json(&trace),
            "absence": null,
        }),
        rillane_core::query::FlowRecord::Absent(absent) => serde_json::json!({
            "schema_version": 1u32,
            "found": false,
            "trace": null,
            "absence": {
                "code": absent.code,
                "note": absent.note,
                "collector": collector_stats_json(&absent.collector),
            },
        }),
    };
    json_to_raw(dto)
}

/// Attaches a TUN fd and starts the minimal data path (ICMP echo rotation); 0 on success / -1 on failure
///
/// fd ownership transfers to this layer (the caller must not close it again after detaching); a
/// repeated attach stops the old thread before starting the new one.
///
/// # Safety
/// `handle` must be a valid handle; `fd` must be a legally opened TUN (or test double) fd.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_tun_start(handle: *mut FfiHandle, fd: i32) -> i32 {
    if handle.is_null() || fd < 0 {
        set_last_error("rillane_ffi_tun_start: invalid handle or fd".into());
        return -1;
    }
    let h = unsafe { &*handle };
    match catch_unwind(AssertUnwindSafe(|| tun_start_inner(h, fd))) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(format!("TUN start failed: {e:#}"));
            -1
        }
        Err(_) => {
            set_last_error("panic during TUN start (intercepted)".into());
            -1
        }
    }
}

#[cfg(unix)]
fn tun_start_inner(h: &FfiHandle, fd: i32) -> anyhow::Result<()> {
    tun_stop_inner(h);
    // Injection-surface robustness: the host may pass an already-closed/fake fd (double-detach and
    // other host-side defects). Before OwnedFd takes over, F_GETFD confirms the fd is genuinely
    // open - if a bad fd were taken over directly, the close(EBADF) from File drop after a
    // try_clone failure would trigger a std IO safety abort (a whole-process crash) instead of
    // this layer's named refusal.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("fd {fd} is not open (F_GETFD: {err})");
    }
    // Ownership transfer: OwnedFd takes over the fd (passed in after pfd.detachFd() on the Android
    // side; closed when the thread ends via File drop)
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let file = std::fs::File::from(owned);
    let writer = file.try_clone()?;
    h.tun_fd.store(fd, Ordering::Relaxed);
    let stop = h.tun_stop.clone();
    stop.store(false, Ordering::Relaxed);
    let join = tun::spawn(file, writer, stop.clone(), h.tun_fd.clone())?;
    let mut guard = match h.tun_thread.lock() {
        Ok(g) => g,
        Err(p) => {
            set_last_error("tun_thread lock was poisoned, recovering".into());
            p.into_inner()
        }
    };
    *guard = Some(join);
    Ok(())
}

#[cfg(not(unix))]
fn tun_start_inner(_h: &FfiHandle, _fd: i32) -> anyhow::Result<()> {
    anyhow::bail!("TUN takeover is unix-only (Android/iOS/Linux)")
}

/// Stops the TUN thread (the fd closes as the thread winds down); 0 on success. Also returns 0
/// when nothing is attached (idempotent)
///
/// # Safety
/// `handle` must be a valid handle or NULL (NULL -> -1).
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_tun_stop(handle: *mut FfiHandle) -> i32 {
    if handle.is_null() {
        set_last_error("rillane_ffi_tun_stop: null handle".into());
        return -1;
    }
    let h = unsafe { &*handle };
    tun_stop_inner(h);
    0
}

fn tun_stop_inner(h: &FfiHandle) {
    h.tun_stop.store(true, Ordering::Relaxed);
    let mut guard = match h.tun_thread.lock() {
        Ok(g) => g,
        Err(p) => {
            set_last_error("tun_thread lock was poisoned, recovering".into());
            p.into_inner()
        }
    };
    let join = guard.take();
    if let Some(j) = join {
        // The 200ms poll timeout is the backstop; normally returns in <300ms; a join failure is
        // merely ignored (the thread exits on its own)
        let _ = j.join();
    }
}

/// Frees strings returned by `rillane_ffi_last_error`/`rillane_ffi_stats_json`; NULL tolerated
///
/// # Safety
/// `s` must come from this crate's `into_raw` and must not have been freed already.
#[no_mangle]
pub unsafe extern "C" fn rillane_ffi_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;

    /// Minimal config for the FFI test surface (ports come from the rillane-ffi dedicated range to
    /// avoid clashes; the runtime does not bind the control surface, api_bind is config-carried only)
    fn test_config() -> String {
        r#"
control:
  api_bind: 127.0.0.1:27990
  uds_path: null
  admin_token: test-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:27890
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
"#
        .to_string()
    }

    unsafe fn start_from(yaml: &str) -> *mut FfiHandle {
        unsafe { rillane_ffi_start(yaml.as_ptr().cast::<c_char>(), yaml.len()) }
    }

    /// Reads the C-string JSON and frees it
    unsafe fn read_json(s: *mut c_char) -> serde_json::Value {
        let raw = unsafe { CStr::from_ptr(s) }
            .to_str()
            .expect("returned string should be UTF-8 JSON");
        let v: serde_json::Value =
            serde_json::from_str(raw).expect("returned string should be valid JSON");
        unsafe { rillane_ffi_free_string(s) };
        v
    }

    #[test]
    fn version_matches_cargo_pkg() {
        let v = unsafe { CStr::from_ptr(rillane_ffi_version()) }
            .to_str()
            .expect("version string UTF-8");
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn start_bad_config_sets_last_error_once() {
        let h = unsafe { start_from("control: { not-a-field: true }\n") };
        assert!(h.is_null(), "bad config should return NULL");
        let err = unsafe { rillane_ffi_last_error() };
        assert!(!err.is_null(), "the error should have been recorded");
        let msg = unsafe { CStr::from_ptr(err) }.to_string_lossy().to_string();
        unsafe { rillane_ffi_free_string(err) };
        assert!(!msg.is_empty());
        // Cleared on read: a second read should be NULL
        assert!(unsafe { rillane_ffi_last_error() }.is_null());
    }

    #[test]
    fn start_rejects_null_and_empty() {
        unsafe {
            assert!(rillane_ffi_start(ptr::null(), 8).is_null());
            assert!(!rillane_ffi_last_error().is_null());
            let empty = b"\0";
            assert!(rillane_ffi_start(empty.as_ptr().cast::<c_char>(), 1).is_null());
            rillane_ffi_free_string(rillane_ffi_last_error());
        }
    }

    #[test]
    fn start_stop_roundtrip_with_stats() {
        let yaml = test_config();
        let h = unsafe { start_from(&yaml) };
        assert!(
            !h.is_null(),
            "a valid config should start successfully: {:?}",
            unsafe { rillane_ffi_last_error() }
        );
        unsafe { assert_eq!(rillane_ffi_is_running(h), 1) };

        let stats = unsafe { rillane_ffi_stats_json(h) };
        assert!(!stats.is_null());
        let raw = unsafe { CStr::from_ptr(stats) }
            .to_str()
            .expect("stats UTF-8");
        let v: serde_json::Value = serde_json::from_str(raw).expect("stats should be valid JSON");
        assert_eq!(v["is_running"], serde_json::json!(true));
        assert!(v["uptime_seconds"].is_u64());
        assert_eq!(
            v["tun_fd"],
            serde_json::json!(-1),
            "fd observation is -1 when no TUN is attached"
        );
        unsafe { rillane_ffi_free_string(stats) };

        // The trailing-NUL form (common from Kotlin jstring) should be tolerated too
        let mut yaml_nul = test_config().into_bytes();
        yaml_nul.push(0);
        let h2 = unsafe { rillane_ffi_start(yaml_nul.as_ptr().cast::<c_char>(), yaml_nul.len()) };
        assert!(
            !h2.is_null(),
            "config with a trailing NUL should start successfully"
        );

        unsafe {
            assert_eq!(
                rillane_ffi_tun_start(h, -1),
                -1,
                "an invalid fd should be refused"
            );
            rillane_ffi_free_string(rillane_ffi_last_error());
            assert_eq!(
                rillane_ffi_stop(h),
                0,
                "the first handle should stop cleanly"
            );
            assert_eq!(rillane_ffi_stop(h2), 0);
            assert_eq!(
                rillane_ffi_stop(ptr::null_mut()),
                -1,
                "stopping a null handle should error"
            );
            rillane_ffi_free_string(rillane_ffi_last_error());
        }
    }

    #[test]
    fn stats_and_is_running_on_null_handle() {
        unsafe {
            assert!(rillane_ffi_stats_json(ptr::null()).is_null());
            assert_eq!(rillane_ffi_is_running(ptr::null()), -1);
            rillane_ffi_free_string(rillane_ffi_last_error());
            rillane_ffi_free_string(ptr::null_mut()); // NULL tolerated, no crash
        }
    }

    #[test]
    fn tun_start_rejects_bad_fd_and_stop_is_idempotent() {
        let yaml = test_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        unsafe {
            assert_eq!(rillane_ffi_tun_start(ptr::null_mut(), 3), -1);
            rillane_ffi_free_string(rillane_ffi_last_error());
            // stop is idempotent and returns 0 when nothing is attached
            assert_eq!(rillane_ffi_tun_stop(h), 0);
            // A socketpair fd can attach (the real rotation path is covered by tun.rs unit tests;
            // here we only verify attach/detach and handle observation)
            let (a, b) = UnixStream::pair().expect("socketpair");
            drop(a); // Close the test-side half; the rotation thread reads to EOF and exits naturally
            assert_eq!(rillane_ffi_tun_start(h, b.into_raw_fd()), 0);
            std::thread::sleep(Duration::from_millis(500)); // Wait for the EOF wind-down
            assert_eq!(
                (*h).tun_fd.load(Ordering::Relaxed),
                -1,
                "fd observation returns -1 after EOF"
            );
            assert_eq!(rillane_ffi_tun_stop(h), 0);
            assert_eq!(rillane_ffi_stop(h), 0);
        }
    }

    // ------------------------------------------------------------------
    // Query surface (RIL-150): the six-tab data sources - field contract matches
    // the control-plane DTO
    // ------------------------------------------------------------------

    /// Minimal query-surface config: direct egress + empty groups + empty rules (no network.dns
    /// block - the DNS-absent shape is accepted under this config)
    fn query_config() -> String {
        test_config()
    }

    #[test]
    fn routing_json_reports_mode_groups_and_rule_count() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let v = unsafe { read_json(rillane_ffi_routing_json(h)) };
        assert_eq!(v["schema_version"], 1u32);
        assert_eq!(v["mode"], "rule", "SelectionMode serde snake_case");
        assert_eq!(v["default_node"], "direct-main");
        assert_eq!(v["global_node"], serde_json::Value::Null);
        assert_eq!(v["direct_node"], serde_json::Value::Null);
        assert_eq!(v["groups"], serde_json::json!([]));
        assert_eq!(v["rules_count"], 0u64);
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn nodes_json_reports_egress_names_types_and_empty_subscriptions() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let v = unsafe { read_json(rillane_ffi_nodes_json(h)) };
        assert_eq!(v["schema_version"], 1u32);
        assert_eq!(
            v["groups"],
            serde_json::json!([]),
            "empty group quality reports honestly empty"
        );
        let egress = v["egress"].as_array().expect("egress array");
        assert_eq!(egress.len(), 1);
        assert_eq!(egress[0]["name"], "direct-main");
        assert_eq!(egress[0]["type"], "direct", "EgressConfig tag=type");
        assert_eq!(v["subscriptions"], serde_json::json!([]));
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn probe_nodes_json_rejects_unparseable_target_in_band() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        // Expected user input: an unparseable target is reported inside the
        // envelope for every node, never NULL (the Kotlin side can always parse
        // JSON) -- and no probe traffic is issued
        let target = "not-a-target";
        let v = unsafe {
            read_json(rillane_ffi_probe_nodes_json(
                h,
                target.as_ptr().cast::<c_char>(),
                target.len(),
                1000,
            ))
        };
        assert_eq!(v["schema_version"], 1u32);
        assert_eq!(v["target"], "not-a-target");
        assert_eq!(v["timeout_ms"], 1000u64);
        assert_eq!(v["ok_count"], 0u64);
        let results = v["results"].as_array().expect("results array");
        assert_eq!(results.len(), 1, "the test config has exactly one egress");
        assert_eq!(results[0]["name"], "direct-main");
        assert_eq!(results[0]["ok"], false);
        assert_eq!(results[0]["rtt_ms"], serde_json::Value::Null);
        assert!(
            results[0]["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("probe.target.invalid"),
            "a named invalid target, not a silent failure"
        );
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn probe_nodes_json_rejects_zero_timeout_ms_with_the_url_test_default() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let target = "1.1.1.1:443";
        let v = unsafe {
            read_json(rillane_ffi_probe_nodes_json(
                h,
                target.as_ptr().cast::<c_char>(),
                target.len(),
                0,
            ))
        };
        // 0 means "url-test default", not "fail instantly" -- the envelope must
        // report the default the caller will actually wait for
        assert_eq!(v["timeout_ms"], 5000u64);
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn probe_nodes_json_trims_surrounding_whitespace_in_the_target() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        // A target pasted with stray whitespace must still parse rather than
        // silently report probe.target.invalid. 127.0.0.1:1 is a local
        // connection-refused (no real network path), so the probe round is fast
        // and deterministic either way; the assertion is on the trimmed target.
        let target = "  127.0.0.1:1  ";
        let v = unsafe {
            read_json(rillane_ffi_probe_nodes_json(
                h,
                target.as_ptr().cast::<c_char>(),
                target.len(),
                250,
            ))
        };
        assert_eq!(v["target"], "127.0.0.1:1");
        let results = v["results"].as_array().expect("results array");
        assert_eq!(results.len(), 1);
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn probe_nodes_json_null_handle_is_an_abi_fault() {
        // NULL handle = ABI-level fault: NULL + last_error (not an envelope)
        let target = "1.1.1.1:443";
        let raw = unsafe {
            rillane_ffi_probe_nodes_json(
                ptr::null_mut(),
                target.as_ptr().cast::<c_char>(),
                target.len(),
                1000,
            )
        };
        assert!(raw.is_null());
        let err = unsafe { rillane_ffi_last_error() };
        assert!(!err.is_null());
        unsafe { rillane_ffi_free_string(err) };
    }

    #[test]
    fn probe_nodes_json_null_target_is_an_abi_fault() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let raw = unsafe { rillane_ffi_probe_nodes_json(h, ptr::null(), 0, 1000) };
        assert!(raw.is_null());
        let err = unsafe { rillane_ffi_last_error() };
        assert!(!err.is_null());
        unsafe { rillane_ffi_free_string(err) };
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn dns_json_absent_when_no_dns_block() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let stats = unsafe { read_json(rillane_ffi_dns_stats_json(h)) };
        assert_eq!(
            stats["enabled"], false,
            "missing network.dns block -> honest absence"
        );
        assert_eq!(stats["listen"], serde_json::Value::Null);
        assert_eq!(stats["total_queries"], 0u64);
        let resolvers = unsafe { read_json(rillane_ffi_dns_resolvers_json(h)) };
        assert_eq!(resolvers["enabled"], false);
        assert_eq!(resolvers["domestic"], serde_json::json!([]));
        assert_eq!(resolvers["trusted"], serde_json::json!([]));
        assert_eq!(resolvers["bootstrap"], serde_json::json!([]));
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn flows_json_rejects_zero_limit_with_error_envelope() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        // limit=0 -> a non-NULL error envelope (the Kotlin side can always parse JSON)
        let v = unsafe { read_json(rillane_ffi_flows_json(h, 0, 0)) };
        assert_eq!(v["error"], "query.page.invalid");
        assert_eq!(v["schema_version"], 1u32);
        // Valid pagination -> a complete envelope shape (no business flows in the demo data plane -> empty items)
        let page = unsafe { read_json(rillane_ffi_flows_json(h, 0, 20)) };
        assert_eq!(page["schema_version"], 1u32);
        assert_eq!(page["total_matching"], 0u64);
        assert_eq!(page["offset"], 0u64);
        assert_eq!(page["limit"], 20u64);
        assert_eq!(page["items"], serde_json::json!([]));
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn flow_json_unknown_id_reports_absent_with_collector() {
        let yaml = query_config();
        let h = unsafe { start_from(&yaml) };
        assert!(!h.is_null());
        let id = std::ffi::CString::new("flow-does-not-exist").expect("no NUL");
        let v = unsafe { read_json(rillane_ffi_flow_json(h, id.as_ptr())) };
        assert_eq!(v["found"], false);
        assert!(v["trace"].is_null());
        let absence = &v["absence"];
        assert!(
            absence["code"]
                .as_str()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            "absence must carry a stable code: {absence}"
        );
        assert!(
            absence["collector"]["active_traces"].is_u64(),
            "absence reply carries collector counts (reconcilable)"
        );
        unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
    }

    #[test]
    fn query_fns_reject_null_handle_and_null_flow_id() {
        unsafe {
            assert!(rillane_ffi_routing_json(ptr::null()).is_null());
            assert!(rillane_ffi_nodes_json(ptr::null()).is_null());
            assert!(rillane_ffi_dns_stats_json(ptr::null()).is_null());
            assert!(rillane_ffi_dns_resolvers_json(ptr::null()).is_null());
            assert!(rillane_ffi_flows_json(ptr::null(), 0, 20).is_null());
            assert!(rillane_ffi_flow_json(ptr::null(), c"x".as_ptr()).is_null());
            rillane_ffi_free_string(rillane_ffi_last_error());
            // Valid handle but null flow_id -> NULL + last_error (argument error)
            let yaml = query_config();
            let h = start_from(&yaml);
            assert!(!h.is_null());
            assert!(rillane_ffi_flow_json(h, ptr::null()).is_null());
            rillane_ffi_free_string(rillane_ffi_last_error());
            assert_eq!(rillane_ffi_stop(h), 0);
        }
    }

    #[test]
    fn subscription_preview_parses_bare_uri_list() {
        let payload = "socks5://user:pass@10.0.0.1:1080#edge-a\n\
                       socks5://10.0.0.2:1081#edge-b\n";
        let raw = unsafe {
            rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
        };
        assert!(
            !raw.is_null(),
            "parse outcome is always in-band, never NULL"
        );
        let v = unsafe { read_json(raw) };
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["error"], serde_json::Value::Null);
        assert_eq!(v["node_count"], 2);
        let egress = v["egress"].as_array().expect("egress array");
        let names: Vec<&str> = egress.iter().filter_map(|e| e["name"].as_str()).collect();
        assert_eq!(names, ["edge-a", "edge-b"]);
        assert_eq!(egress[0]["type"], "socks5");
        assert!(
            v["detected"].is_string(),
            "detected subscription type should be reported, got {v}"
        );
    }

    #[test]
    fn subscription_preview_parses_clash_yaml() {
        // detect_type requires both markers to classify as Clash; ClashConfig
        // requires the rules key (same deserializer the real import uses).
        // Raw string, not `\`-newline continuation: that form strips the
        // indentation the YAML block mapping needs.
        let payload = r#"proxies:
  - name: jp-01
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: p@ss
proxy-groups:
  - name: pick
    type: select
    proxies:
      - jp-01
rules: []
"#;
        let raw = unsafe {
            rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
        };
        let v = unsafe { read_json(raw) };
        assert_eq!(
            v["error"],
            serde_json::Value::Null,
            "clash yaml parses: {v}"
        );
        assert_eq!(v["node_count"], 1);
        assert_eq!(v["egress"][0]["name"], "jp-01");
        // The preview reports the normalized Rillane egress type (what the
        // import produces / the runtime nodes face renders), not the Clash
        // spelling
        assert_eq!(v["egress"][0]["type"], "shadowsocks");
    }

    #[test]
    fn subscription_preview_garbage_is_in_band_error() {
        let payload = "this is not a subscription at all\n";
        let raw = unsafe {
            rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
        };
        assert!(
            !raw.is_null(),
            "garbage paste is user input, still an envelope"
        );
        let v = unsafe { read_json(raw) };
        assert_eq!(v["error"], "subscription.parse.failed");
        assert!(
            v["message"].as_str().is_some_and(|m| !m.is_empty()),
            "the failure should carry the converter's reason: {v}"
        );
        assert_eq!(v["node_count"], 0);
        assert_eq!(v["egress"], serde_json::json!([]));
    }

    #[test]
    fn subscription_preview_null_pointer_is_abi_fault() {
        unsafe {
            assert!(rillane_ffi_subscription_nodes_json(ptr::null(), 0).is_null());
            let err = rillane_ffi_last_error();
            assert!(!err.is_null(), "null content -> NULL + last_error");
            rillane_ffi_free_string(err);
        }
    }

    // ---- RIL-164 segment three: import persistence (config YAML) ----

    fn config_yaml_from_uri_list() -> Vec<u8> {
        b"socks5://u:p@example.com:1080#edge-a\nsocks5://edge-b.example.com:1081#edge-b\n".to_vec()
    }

    fn config_yaml_from_clash() -> Vec<u8> {
        // `type: ss` is the Clash spelling; the converter reports the normalized
        // Rillane egress type (`shadowsocks`) in the preview envelope.
        br#"
proxies:
  - name: jp-tokyo-01
    type: ss
    server: 198.51.100.7
    port: 8381
    cipher: aes-256-gcm
    password: secret-pass
    udp: true

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - jp-tokyo-01

rules: []
"#
        .to_vec()
    }

    #[test]
    fn config_yaml_persists_uri_list_and_reloads() {
        let payload = config_yaml_from_uri_list();
        unsafe {
            let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
            assert!(!raw.is_null(), "valid payload -> config YAML, not NULL");
            let yaml = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
            rillane_ffi_free_string(raw);
            // the nodes the user previewed are exactly the nodes written
            assert!(yaml.contains("edge-a") && yaml.contains("edge-b"));
            // round-trip through the same face rillane_ffi_start uses
            let back = RillaneConfig::from_str(&yaml, None).expect("config loads back");
            let names: Vec<String> = back.egress.iter().map(|e| e.name.clone()).collect();
            assert_eq!(names, vec!["edge-a".to_string(), "edge-b".to_string()]);
            assert_eq!(back.routing.default_node, "edge-a");
        }
    }

    #[test]
    fn config_yaml_persists_clash_document() {
        let payload = config_yaml_from_clash();
        unsafe {
            let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
            assert!(!raw.is_null());
            let yaml = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
            rillane_ffi_free_string(raw);
            let back = RillaneConfig::from_str(&yaml, None).expect("clash export loads back");
            assert_eq!(back.egress.len(), 1);
            assert_eq!(back.egress[0].name, "jp-tokyo-01");
            // RIL-016 NodesOnly: the subscription's groups/rules are policy and
            // must not ride along into the local config
            assert!(back.routing.groups.is_empty());
            assert!(back.routing.rules.is_empty());
        }
    }

    #[test]
    fn config_yaml_rejects_garbage_with_last_error() {
        let payload = b"definitely not a subscription".to_vec();
        unsafe {
            let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
            assert!(raw.is_null(), "garbage -> NULL, never a half document");
            let err = rillane_ffi_last_error();
            assert!(!err.is_null(), "rejection is named in last_error");
            let msg = std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned();
            rillane_ffi_free_string(err);
            assert!(!msg.is_empty());
        }
    }

    #[test]
    fn config_yaml_null_pointer_is_abi_fault() {
        unsafe {
            assert!(rillane_ffi_subscription_config_yaml(ptr::null(), 0).is_null());
            let err = rillane_ffi_last_error();
            assert!(!err.is_null(), "null content -> NULL + last_error");
            rillane_ffi_free_string(err);
        }
    }
}
