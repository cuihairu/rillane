//! rillane-routing: the routing engine (member quality scoring, group
//! selection, rule matching, flow decisions). Split from lib.rs in the
//! over-2000-line redline batch (2026-12-05); items moved verbatim, no
//! behavior or API change -- re-exports keep every external path.

mod explain;
mod geo;
pub use explain::{
    explain_offline, DomainSource, EgressCertainty, EvaluatedStep, ExplainInput, ExplainSnapshot,
    ExplainedTarget, FrozenGroup, FrozenMember, FrozenQuality, FrozenSlo, PredictedEgress,
    ProcessEvidence, ProtoLiteral, RouteExplanation, UnknownEvidence,
};
pub use geo::{geoip_country, host_to_ip, GeoDatabases, GeoSiteDb};
mod engine;
mod flow_router;
mod rules;
#[cfg(test)]
mod tests;

pub use engine::{
    split_probe_target, GroupQuality, MemberQuality, NodeProbeFn, ProbeOutcome, RoutingEngine,
};

pub(crate) use engine::strategy_name;
pub(crate) use rules::{matches_condition, matches_rule};
