//! Linux TUN real implementation (tun-dataplane.md §1)
//!
//! T1 (device lifecycle and read/write, §1.1/§1.2):
//! - `create_interface` = open `/dev/net/tun` (E1/E2 error messages) ->
//!   TUNSETIFF (`IFF_TUN | IFF_NO_PI`, pure IP packets with no 4-byte prefix,
//!   E3/E4 error mapping) -> TUNGETIFF reads back the actual name (None ->
//!   kernel assigns `tun%d`) -> non-blocking + `AsyncFd`;
//! - destroy = drop fd (the kernel reclaims the interface, E16 idempotent);
//! - `up`/`down`/`configure_ip` go through `ip` command subprocesses (§1.3
//!   shell-out, construction/execution separated); `configure_routing`
//!   delegates to `LinuxRouteManager` (T2);
//! - `read_packet`/`write_packet` = AsyncFd readiness loop + MTU buffer +
//!   `PacketInfo` integration (E9 bad packets dropped and counted without
//!   breaking the stream; E8 real errors propagate).
//!
//! T2 (system routing) lives in the `route` submodule: MVP = main-table
//! explicit-route include semantics (§1.3); `AppliedStep` records executed
//! steps for reverse-order undo.
//!
//! Directory module (>2000-line redline batch 2026-12-05); contents moved
//! verbatim, no behavior or API change (pub use re-exports keep paths).

mod route;
#[cfg(test)]
mod tests;
mod tun;

pub(crate) use route::FWMARK_RULE_PRIO;
pub use route::*;
pub use tun::*;
