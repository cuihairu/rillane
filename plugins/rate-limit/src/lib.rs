//! P3-2 example plugin: token-bucket rate limiter (docs/design/plugin-loader.md §1.2 ABI).
//!
//! Export surface: `memory` / `alloc` / `plugin_name` / `wants_payload`(=0) / `on_flow`.
//! State surface: bucket state lives in the plugin instance's globals (the host-side Store Mutex
//! serializes calls, guaranteeing cross-flow sharing, §2.1/§9 deviation 4); the clock is injected
//! by the host ctx as `now_ms` (wasm32-unknown-unknown has no clock, §0 carrier ruling).
//! Pure computation, zero WASI, zero host imports.

use std::sync::Mutex;

use serde::Deserialize;

/// Bucket capacity (concurrent burst ceiling) — example value, edit and rebuild as needed
const CAPACITY: i64 = 3;
/// Refill interval (ms) — refills 1 token per interval
const REFILL_INTERVAL_MS: i64 = 1_000;

struct Bucket {
    tokens: i64,
    last_ms: i64,
}

// wasm32 is single-threaded: a std Mutex is a lightweight lock; the host-side Store Mutex
// already serializes every call
static BUCKET: Mutex<Bucket> = Mutex::new(Bucket {
    tokens: CAPACITY,
    last_ms: 0,
});

/// Take one token (host-injected now_ms drives refill). Pure logic, host-unit-testable.
fn take_token(now_ms: i64) -> bool {
    let mut b = BUCKET.lock().unwrap();
    let elapsed = now_ms - b.last_ms;
    if elapsed >= REFILL_INTERVAL_MS {
        let periods = elapsed / REFILL_INTERVAL_MS;
        b.tokens = (b.tokens + periods).min(CAPACITY);
        b.last_ms += periods * REFILL_INTERVAL_MS;
    }
    if b.tokens > 0 {
        b.tokens -= 1;
        true
    } else {
        false
    }
}

#[derive(Deserialize)]
struct Ctx {
    now_ms: i64,
}

// ---- ABI exports (plugin-loader.md §1.2) ----

/// Bump allocator base within linear memory: above the static data area (starts at one page;
/// growth is performed on demand via memory_grow in this function)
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
            // Example plugin: on growth failure (OOM) just give up — the host-side write faults
            // out of bounds and the call is counted as a trap
            let delta_pages = (needed - cur_pages * 65_536).div_ceil(65_536);
            core::arch::wasm32::memory_grow(0, delta_pages);
        }
    }
    old
}

#[no_mangle]
pub extern "C" fn plugin_name() -> u32 {
    static NAME: &[u8] = b"rate-limit\0";
    NAME.as_ptr() as u32
}

#[no_mangle]
pub extern "C" fn wants_payload() -> u32 {
    0 // rate limiting does not inspect the payload: the host skips first-chunk probing
      // (§2.2 zero-interference path)
}

/// Decision entry point: empty bucket -> deny (note visible), otherwise allow.
/// A negative return means an in-plugin error.
#[no_mangle]
pub extern "C" fn on_flow(ctx_ptr: u32, ctx_len: u32, out_ptr: u32, out_cap: u32) -> i32 {
    // SAFETY: host contract (§1.2) — ctx_ptr points at ctx_len bytes just written by the host
    let ctx_bytes = unsafe {
        core::slice::from_raw_parts(ctx_ptr as *const u8, ctx_len as usize)
    };
    let ctx: Ctx = match serde_json::from_slice(ctx_bytes) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let decision = if take_token(ctx.now_ms) {
        r#"{"action":"allow"}"#
    } else {
        r#"{"action":"deny","note":"rate limit: token bucket empty"}"#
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
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn burst_then_throttle_then_refill() {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        // Within capacity: passes
        for i in 0..CAPACITY {
            assert!(take_token(base + i), "token {} should pass", i + 1);
        }
        // Empty bucket: denied
        assert!(!take_token(base + CAPACITY), "empty bucket should deny");
        assert!(!take_token(base + CAPACITY + 100), "still denied before the refill interval elapses");
        // One interval later: 1 token refilled
        assert!(
            take_token(base + CAPACITY + REFILL_INTERVAL_MS),
            "should pass after refill"
        );
        // Long idle refills cap at capacity: exactly CAPACITY passes, pass CAPACITY+1 denied
        let far = base + 10_000_000;
        for i in 0..CAPACITY {
            assert!(take_token(far + i), "token {} should pass after idle refill", i + 1);
        }
        assert!(
            !take_token(far + CAPACITY),
            "pass {} should be denied (refill caps at capacity)",
            CAPACITY + 1
        );
    }
}
