//! Process-wide relay IO performance parameters (P3-5 performance-io.md
//! §2-D1/§3).
//!
//! `EgressConnector::forward(Flow)` has no config channel (rillane-core
//! lib.rs trait signature), so the relay buffer uses one process-wide value:
//! `RuntimeBuilder::build` reads it from the `performance:` block and sets it
//! here once (at startup; changes need a restart — same rule as P1-5 pool
//! parameters burned in at construction). All relay points in
//! rillane-protocols outbound and the mesh face read it.

use std::sync::atomic::{AtomicUsize, Ordering};

/// tokio `copy_bidirectional` internal buffer (same as tokio's default) —
/// when unconfigured, whole-chain behavior is byte-for-byte identical to the
/// current state (performance-io.md D-5).
pub const DEFAULT_RELAY_BUFFER: usize = 8192;

/// Buffer upper bound: 1 MiB (E3 — two copies per stream, memory cost
/// estimated by concurrency).
pub const MAX_RELAY_BUFFER: usize = 1024 * 1024;

static RELAY_BUFFER: AtomicUsize = AtomicUsize::new(DEFAULT_RELAY_BUFFER);

/// Set the process-wide relay buffer (bytes). Illegal values error out (E1
/// second line of defense — schema validation already rejects them first;
/// this covers programmatic construction paths).
pub fn set_relay_buffer(n: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1..=MAX_RELAY_BUFFER).contains(&n),
        "relay_buffer must be 1..={MAX_RELAY_BUFFER} bytes, got {n}"
    );
    RELAY_BUFFER.store(n, Ordering::Relaxed);
    Ok(())
}

/// Current relay buffer (bytes). Read by all `copy_bidirectional_with_sizes`
/// call sites.
pub fn relay_buffer() -> usize {
    RELAY_BUFFER.load(Ordering::Relaxed)
}

/// Reset to the default (test-only — production sets it exactly once).
#[cfg(test)]
pub(crate) fn reset_relay_buffer() {
    RELAY_BUFFER.store(DEFAULT_RELAY_BUFFER, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Single test covers this serially: a global static would race with
    // parallel tests.
    #[test]
    fn relay_buffer_set_get_and_validate() {
        assert_eq!(relay_buffer(), DEFAULT_RELAY_BUFFER);
        assert_eq!(DEFAULT_RELAY_BUFFER, 8192);

        set_relay_buffer(64 * 1024).unwrap();
        assert_eq!(relay_buffer(), 64 * 1024);

        assert!(set_relay_buffer(0).is_err());
        assert!(set_relay_buffer(MAX_RELAY_BUFFER + 1).is_err());
        assert_eq!(relay_buffer(), 64 * 1024); // invalid value must not change state

        reset_relay_buffer();
        assert_eq!(relay_buffer(), DEFAULT_RELAY_BUFFER);
    }
}
