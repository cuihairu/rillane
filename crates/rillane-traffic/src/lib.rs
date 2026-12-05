//! Standalone traffic-analysis library (RIL-155): the record, collection,
//! query, and redaction faces extracted from `rillane-core`, keeping
//! the REST/FFI event semantics frozen at their old paths.
//!
//! Dependency discipline (RIL-155 acceptance): the default build is std-only. Its
//! dependency tree contains no proxy runtime, protocol stack, or platform
//! takeover crates, so out-of-workspace consumers can depend on the published
//! package and run offline queries (same record's egress, fallback, failure)
//! without pulling in the proxy engine.
//!
//! Faces (each module keeps its original documentation and unit tests):
//! - [`trace`]: the typed record schema — one [`crate::trace::FlowTrace`] per
//!   TCP session / UDP association with an append-only, closed-once event log;
//! - [`collector`]: in-process collection with admission control and
//!   sampling; disabling tracing is a total no-op for forwarding;
//! - [`query`]: offline/id query over collected traces with distinct absence
//!   codes (never seen / sampled out / tracing disabled);
//! - [`redact`]: untrusted-input sanitization and secret redaction helpers
//!   shared by the record and query faces.
//!
//! Enable the `json` feature for versioned REST and FFI replay and alias export.
//!
//! Path-compatibility note: `rillane-core` re-exports these modules
//! (`rillane_core::trace`, `rillane_core::collector`, `rillane_core::query`,
//! `rillane_core::redact`) and [`crate::trace::EvidenceKind`], so existing
//! REST (`/trace/flow`) and FFI event payloads keep byte-identical semantics.

pub mod collector;
pub mod query;
pub mod redact;
pub mod trace;

#[cfg(feature = "json")]
pub mod trace_json;
