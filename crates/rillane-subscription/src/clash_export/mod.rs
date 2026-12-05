//! Clash export face: Rillane egress/routing → Clash proxy profile
//! (ClashExporter + per-node Mapping builders + degrade ledger). Split
//! from clash_export.rs in the over-2000-line redline batch
//! (2026-12-05); items moved verbatim, no behavior or API change
//! (glob re-exports keep every external path identical).

//! Rillane → Clash re-export (fulfills the second boundary clause of subscription.md §7).
//!
//! Direction mirrors [`crate::clash`] (Clash → Rillane import): egress/policy-groups/rules
//! of `rillane.yaml` map to Clash `proxies`/`proxy-groups`/`rules` YAML for Clash-family
//! clients. Mapping policy (non-linearizable spots are faithfully logged into
//! [`ClashExportReport::skipped`], never silently dropped):
//!
//! - **Rules**: rillane `RouteRule.matches` is AND semantics (rillane-routing
//!   `matches.iter().all`), Clash rules are a first-match-stops OR list —
//!   single-condition rules expand per value into Clash rule strings;
//!   multi-condition rules are skipped and logged.
//! - **Group strategies**: `Fixed`→select; `Latency`→url-test; `Fallback`→fallback
//!   (same-semantics round trip since RIL-012, url/interval included); `RoundRobin`/
//!   `Random`/`Bandwidth`/`Weighted`→load-balance(round-robin),
//!   `ConsistentHash`→load-balance(consistent-hashing) (Random/Weighted/
//!   Bandwidth have no exact counterpart, logged as degradation).
//! - **direct egress**: produces no proxy; group/rule targets map to the Clash built-in `DIRECT`.
//! - **Field degradation**: rillane-only fields (vmess/vless `tls_fingerprint`, http `sni`,
//!   group member weights, non-standard hy1 `protocol/up/down` values, etc.) do not block
//!   export when Clash has no counterpart; logged into skipped.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use rillane_config::{
    EgressConfig, GroupMember, GrpcReuseConfig, MatchCondition, RillaneConfig as ProjectConfig,
    Strategy,
};
use serde::Serialize;
use serde_yaml::{Mapping, Value};

use crate::clash::{ClashProxyGroup, ClashProxyGroupType};

mod exporter;
mod mapping;
#[cfg(test)]
mod tests;

pub use exporter::*;
pub(crate) use mapping::*;
