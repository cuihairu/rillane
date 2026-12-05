//! Minimal mesh data-plane transport (TCP only).
//!
//! This implements a simple "hop-by-hop" forwarding protocol between Rillane nodes.
//! It is intentionally minimal, but supports optional mTLS for encryption/authentication.

mod config;
mod data_plane;
mod envelope;
mod frame;
mod tls;
mod udp_envelope;
mod udp_gate;

#[cfg(test)]
mod tests;

pub use config::*;
pub use data_plane::*;
pub use envelope::*;
pub(crate) use frame::*;
pub use tls::*;
pub use udp_envelope::*;
pub use udp_gate::*;
