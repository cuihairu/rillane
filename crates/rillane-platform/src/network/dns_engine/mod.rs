//! DNS partitioned resolution engine (dns-partition.md §2/§3)
//!
//! `dns.rs` is the data model layer; this module is the engine surface:
//! - wire format: hand-written minimal RFC 1035 codec (A/AAAA/CNAME, D-1)
//! - partition decision (exact/suffix rules → domestic/trusted groups, D-2)
//! - TTL-clamped cache + negative cache (D-4)
//! - anti-poison two-state (off / cross_check concurrent dual query, D-3)
//! - atomic counter stats snapshot (D-5) + local UDP listener (D-7)
//!
//! Directory module (>2000-line redline batch 2026-12-05); contents moved
//! verbatim, no behavior or API change (pub use re-exports keep paths).

mod cache;
mod local;
mod resolver;
#[cfg(test)]
mod tests;
mod upstream;
mod wire;

pub use local::*;
pub use resolver::*;
pub use upstream::*;
pub use wire::*;
