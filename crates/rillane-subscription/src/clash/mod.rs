//! Clash subscription-profile import surface: proxy/node parsing,
//! rule parsing, provider/config blocks and the ClashConverter. Split
//! from clash.rs in the over-2000-line redline batch (2026-12-05);
//! items moved verbatim, no behavior or API change (glob re-exports
//! keep every external path identical).

//! Clash configuration subscription handling

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use serde::{de, Deserialize, Serialize};
use serde_with::serde_as;
use serde_yaml::Value;
use tracing::{debug, warn};

use rillane_config::{
    CompatibilityDiagnostic, EgressConfig, EgressDescriptor, GroupMember, GrpcReuseConfig,
    MatchCondition, ObjectId, PolicyGroup, RealityConfig, RouteRule, RoutingConfig,
    ShadowTlsEgressConfig, SourceId, SourceLocation, Strategy, UrlTestConfig,
};

mod config;
mod converter;
mod proxies;
mod rules;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_rules;

pub use config::*;
pub use converter::*;
pub use proxies::*;
pub use rules::*;
