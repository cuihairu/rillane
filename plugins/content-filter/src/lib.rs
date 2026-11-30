//! P3-2 example plugin: first-chunk keyword content filter (docs/design/plugin-loader.md §1.2/§2.2).
//!
//! Export surface: `memory` / `alloc` / `plugin_name` / `wants_payload`(=1) / `on_flow`.
//! Decision surface: deny when ctx.first_chunk (base64, injected by the host first-chunk probe,
//! ≤4096B) hits the built-in banned-word list — MVP is binary allow/deny with no rewrite
//! (§0 scope ruling); pure computation, zero WASI.

use serde::Deserialize;

/// Built-in banned-word list (example values: common scanners/injection probes; edit and rebuild as needed).
/// Matching semantics: substring hit on first-chunk bytes (lowercased).
const BANNED: &[&str] = &["/wp-admin", "/.env", "phpmyadmin", "select%20", "<script"];

/// Pure decision logic (host-unit-testable): returns the matched banned word.
fn find_banned(first_chunk: &[u8]) -> Option<&'static str> {
    let lowered: Vec<u8> = first_chunk.iter().map(|b| b.to_ascii_lowercase()).collect();
    BANNED
        .iter()
        .find(|kw| {
            let kw = kw.as_bytes();
            lowered.windows(kw.len()).any(|w| w == kw)
        })
        .copied()
}

#[derive(Deserialize)]
struct Ctx {
    #[serde(default)]
    first_chunk: Option<String>,
}

// ---- ABI exports (plugin-loader.md §1.2, same scaffold as rate-limit) ----

static HEAP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(65_536);

#[no_mangle]
pub extern "C" fn alloc(size: u32) -> u32 {
    use std::sync::atomic::Ordering;
    let align = 8u32;
    let size = size.div_ceil(align) * align;
    let old = HEAP.fetch_add(size, Ordering::SeqCst);
    // Growth path is wasm-only (host cargo test only exercises pure logic, never touches alloc)
    #[cfg(target_arch = "wasm32")]
    {
        let needed = (old + size) as usize;
        let cur_pages = core::arch::wasm32::memory_size(0);
        if needed > cur_pages * 65_536 {
            let delta_pages = (needed - cur_pages * 65_536).div_ceil(65_536);
            core::arch::wasm32::memory_grow(0, delta_pages);
        }
    }
    old
}

#[no_mangle]
pub extern "C" fn plugin_name() -> u32 {
    static NAME: &[u8] = b"content-filter\0";
    NAME.as_ptr() as u32
}

#[no_mangle]
pub extern "C" fn wants_payload() -> u32 {
    1 // content filtering must inspect the first chunk (§2.2: host probe + allow replay)
}

#[no_mangle]
pub extern "C" fn on_flow(ctx_ptr: u32, ctx_len: u32, out_ptr: u32, out_cap: u32) -> i32 {
    use base64::Engine as _;
    // SAFETY: host contract (§1.2) — ctx_ptr points at ctx_len bytes just written by the host
    let ctx_bytes = unsafe {
        core::slice::from_raw_parts(ctx_ptr as *const u8, ctx_len as usize)
    };
    let ctx: Ctx = match serde_json::from_slice(ctx_bytes) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let chunk = match ctx.first_chunk.as_deref() {
        Some(b64) => match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(c) => c,
            Err(_) => return -3,
        },
        None => Vec::new(), // peer sent no data (EOF): empty payload passes as allow
    };
    let decision = match find_banned(&chunk) {
        Some(kw) => format!(
            r#"{{"action":"deny","note":"content filter: keyword hit ({kw})"}}"#
        ),
        None => r#"{"action":"allow"}"#.to_string(),
    };
    if decision.len() > out_cap as usize {
        return -2;
    }
    // SAFETY: host contract — out_ptr/out_cap are allocated by the host alloc with sufficient
    // capacity (checked above)
    unsafe {
        core::ptr::copy_nonoverlapping(
            decision.as_ptr(),
            out_ptr as *mut u8,
            decision.len(),
        );
    }
    decision.len() as i32
}

// ---- Host-side pure-logic unit tests (cargo test runs on host, §4.2) ----

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_hits_deny_clean_passes() {
        assert_eq!(find_banned(b"GET /wp-admin/setup.php"), Some("/wp-admin"));
        assert_eq!(find_banned(b"GET /.ENV"), Some("/.env"), "case-insensitive");
        assert_eq!(find_banned(b"q=SELECT%20*%20FROM"), Some("select%20"));
        assert_eq!(find_banned(b"<script>alert(1)</script>"), Some("<script"));
        assert_eq!(find_banned(b"GET /index.html HTTP/1.1"), None, "clean payload passes");
        assert_eq!(find_banned(b""), None, "empty payload passes");
    }
}
