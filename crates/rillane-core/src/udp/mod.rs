//! # rillane-core :: UDP session layer (P0-1)
//!
//! NAT-style UDP session table: two-level mappings (global session table ->
//! per-session target mappings), sticky keys (process > authenticated user +
//! 5-tuple > 5-tuple), periodic sweep reclamation, and integration with
//! [`crate::FlowSession`] via the [`ledger::SessionLedger`] single-writer
//! entry.
//!
//! Implementation reference: `docs/design/udp-session-table-api.md`
//! (interface draft); design basis: `docs/design/udp-session-table.md`;
//! overall design: `docs/design/udp-dataplane.md` §1.
//!
//! Annotated differences from the draft (implementation rulings, see the api
//! doc "implementation notes"):
//! - `forward_up` is async (`UdpRelay::send_to` is async; draft §8 allows
//!   relaxation);
//! - mappings are uniformly `Arc<MappingShared>` (with a close watch),
//!   replacing the `UdpBinding` enum's internal representation;
//! - added `SessionRef::{bind_mapping, send_up, has_mapping, take_downlink_rx}`
//!   (needed for relay-path wiring).

pub mod associate;
pub mod clock;
pub mod config;
pub mod key;
pub mod ledger;
pub mod metrics;
pub mod relay;
pub mod table;

mod inner;
mod reclaim;
mod trace;

pub use associate::{
    encode_udp_header, parse_udp_header, UdpAssociateService, UdpHeaderError, UdpIngressMetrics,
};
pub use clock::{Clock, MockClock, RealClock};
pub use config::UdpSessionConfig;
pub use inner::{FlowTargetKey, MappingShared, UdpSessionInner};
pub use key::{ProcessIdentity, UdpSessionKey};
pub use ledger::SessionLedger;
pub use metrics::{
    Dir, DropReason, ExpireReason, SessionSnapshot, TableMetrics, TableSnapshot, UdpIngressSnapshot,
};
pub use reclaim::{sweep_once, SweepStats};
pub use relay::{
    DirectUdpConnector, DownlinkPacket, EgressUdpConnector, LocalRelay, MockUdpRelay,
    RejectUdpConnector, RejectUdpRelay, RoutingUdpConnector, UdpRelay,
};
pub use table::{BindOutcome, ResolveError, SessionRef, UdpSessionTable, UpResult};

/// Link-failure event (derived by the runtime from `ChainManager` fault
/// handling; drives decision-cache invalidation).
#[derive(Debug, Clone)]
pub struct ChainFailureEvent {
    pub chain_id: String,
    pub failed_nodes: Vec<String>,
}
