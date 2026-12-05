//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// Scenario presets (P2-3 scenario-profiles.md §3): expanded at config time into
/// defaults of existing blocks (§2 D-2), invisible at runtime -- the expansion
/// goes through the same build() chain as hand-written equivalent config
/// (acceptance: "no separate code path").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Proxy,
    Game,
    Web,
}

/// Per-scenario parameter surface (RIL-017): an empty shell for now (the
/// expansion output is just defaults of existing blocks); deny_unknown_fields
/// makes misspelled subfields fail immediately; scenario-specific parameters
/// will be extended here later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ScenarioOpts {}

/// Parallel scenario policy (RIL-017): proxy/game/web **can be declared at the
/// same time** -- the old single-`profile` enum's mutual exclusion is obsolete
/// (new config must not be controlled by a single enum). Legacy
/// `profile: <kind>` is still readable (legacy surface, see RillaneConfig::from_str
/// migration diagnostics); declaring both surfaces is rejected at parse time
/// (migration incomplete, choose one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ScenarioScopes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ScenarioOpts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<ScenarioOpts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<ScenarioOpts>,
}

impl ScenarioScopes {
    pub fn is_empty(&self) -> bool {
        self.proxy.is_none() && self.game.is_none() && self.web.is_none()
    }

    /// Declared scenarios (stable order proxy -> game -> web)
    pub fn declared(&self) -> Vec<ProfileKind> {
        let mut out = Vec::new();
        if self.proxy.is_some() {
            out.push(ProfileKind::Proxy);
        }
        if self.game.is_some() {
            out.push(ProfileKind::Game);
        }
        if self.web.is_some() {
            out.push(ProfileKind::Web);
        }
        out
    }
}
