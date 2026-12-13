//! Cooperative cancellation token shared by the outbound open path and the
//! probe job orchestration.
//!
//! Historically `outbound.rs` and `probe.rs` each carried a structurally
//! identical private-typed token (`Arc<AtomicBool>`), differing only in the
//! memory ordering they used (`Release`/`Acquire` vs `SeqCst`). Two types for
//! one concept meant a probe driver could not be handed the token an outbound
//! open had produced, and every reader had to know which module's flavour it
//! was holding. This module is the single definition; both old paths stay
//! available as re-exports so no call site had to change.
//!
//! Ordering is `SeqCst`. It is the stricter of the two former choices: the
//! cancellation flag is written once on a control path and read at
//! checkpoints, so the extra fence is unmeasurable next to the I/O the
//! checkpoint guards, and it removes a class of reasoning where a checker had
//! to prove the `Release`/`Acquire` pairing was sufficient on every path.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Cooperative cancellation token: one holder sets it, every waiter only
/// observes it.
///
/// Cloning shares the flag (it is an `Arc` inside), which is what lets the
/// owning service keep the set right while handing observers to worker tasks.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Create an uncancelled token
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation (idempotent: setting twice is the same as once)
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation has been requested
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}
