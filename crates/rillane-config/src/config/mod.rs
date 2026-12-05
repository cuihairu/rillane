//! Config crate type surface (the parsed rillane config tree): scenario
//! presets, the root `RillaneConfig` + per-domain blocks (performance/udp,
//! network/transparent, dns/fake-ip, obfs, traffic shaping, egress pools +
//! probes, streaming, ingress/egress topology, routing rules + groups +
//! providers), moved verbatim from lib.rs in the >2000-line redline batch
//! (2026-12-05); glob re-exports keep every external path identical.

use std::{
    collections::BTreeMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// Crate-root scope preserved for the split siblings (they referenced these
// re-exported submodule items bare when everything lived in lib.rs).
use crate::contract;
use crate::{contract::*, git_preset::*, region_preset::*, sniff::*};

mod dns;
mod egress;
#[cfg(test)]
mod geo_db_tests;
mod groups;
mod ingress;
mod obfs;
mod pools;
mod root;
mod routing;
mod scenario;
mod shaping;
mod streaming;

pub use dns::*;
pub use egress::*;
pub use groups::*;
pub use ingress::*;
pub use obfs::*;
pub use pools::*;
pub use root::*;
pub use routing::*;
pub use scenario::*;
pub use shaping::*;
pub use streaming::*;
