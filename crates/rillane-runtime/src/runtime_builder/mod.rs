//! Runtime assembly face: RuntimeBuilder + RuntimeConfig/MeshConfig,
//! RuntimeEvent/Stats surfaces, the Runtime tree (apply/update/merge
//! delta), the flow-router trio (RuntimeFlowRouter, stats/traced/
//! connector/reject outputs, FlowOutputRouter), and the build helpers
//! (ingress endpoints, UDP connectors, egress outputs, mesh node
//! registration). Split from runtime_builder.rs in the over-2000-line
//! redline batch (2026-12-05); items moved verbatim, no behavior or API
//! change (glob re-exports keep every external path identical).

mod assembly;
mod builder;
mod egress_build;
mod endpoints;
mod events;
mod flow_router;
mod mesh;
mod runtime;
mod stats;
#[cfg(test)]
mod tests;
mod udp_build;

pub use builder::*;
pub(crate) use egress_build::*;
pub(crate) use endpoints::*;
pub use events::*;
pub use flow_router::*;
pub use mesh::*;
pub use runtime::*;
pub use stats::*;
pub(crate) use udp_build::*;
