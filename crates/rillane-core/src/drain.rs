//! Stream draining and safe revocation (RIL-023): on top of the RIL-022
//! session ledger, defines the deterministic "event → existing sessions"
//! boundary —
//!
//! - **Normal updates drain**: generation retirement
//!   ([`DrainReason::GenerationRetired`]) and endpoint deletion
//!   ([`DrainReason::EndpointDeleted`]) both do **not** disconnect
//!   immediately: existing sessions enter the draining state (deterministic
//!   behavior: natural end first, bounded by the deadline), and new streams
//!   are refused entry into retired generations by
//!   [`DrainController::admit`] (completing generation turnover together with
//!   RIL-022's "new streams adopt the new generation");
//! - **Timeout reclaim**: drain residue past the deadline is forcibly
//!   reclaimed by [`DrainController::sweep`] (the caller supplies the clock;
//!   the kernel has none);
//! - **Forced revocation**: [`DrainReason::Revoked`] is the only immediate
//!   disconnect event and must carry a non-empty authority signature
//!   (revocation authority and endpoint deletion are handled separately:
//!   deletion drains, revocation kills named sessions); the signature enters
//!   the reconciliation record;
//! - **The disconnect-requires-reconnect boundary**: only {revocation,
//!   timeout reclaim}, the two forced actions, require reconnection;
//!   normal updates / endpoint deletion never cut existing flows at any
//!   moment.
//!
//! Wiring boundary: the runtime side calls `open_update` in generation
//! publication (RIL-019/RIL-008) callbacks, `delete_endpoint` in directory
//! assembly updates, `revoke_*` in control-plane revocation requests, and
//! `sweep` in periodic tasks. This module only carries the ledger and the
//! state machine and never touches IO.

use std::collections::{HashMap, HashSet};

use crate::executor::{EstablishedSession, LedgerEntry, SessionLedger};

/// Stable reason code: forced revocation missing an authority signature
/// (revocation must be traceable)
pub const CODE_AUTHORITY_MISSING: &str = "drain.authority_missing";

/// Cause of a drain/revocation event (determines the behavioral boundary:
/// whether to disconnect immediately)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainReason {
    /// Normal update: generation retirement — existing sessions drain until
    /// natural end or the deadline
    GenerationRetired {
        /// Retired generation
        generation: String,
    },
    /// Endpoint deletion: the directory removes an endpoint — existing
    /// sessions are not disconnected immediately but drained
    EndpointDeleted {
        /// Node owning the deleted endpoint
        node: String,
    },
    /// Forced revocation: an authorized party names sessions — immediate
    /// disconnect, reconnection required
    Revoked {
        /// Authority signature (required non-empty; enters the
        /// reconciliation record)
        authority: String,
    },
}

impl DrainReason {
    /// Whether to disconnect immediately (only true for forced revocation —
    /// the disconnect-requires-reconnect boundary)
    pub fn force_disconnect(&self) -> bool {
        matches!(self, DrainReason::Revoked { .. })
    }

    /// Machine-readable form (for diagnostic reconciliation)
    pub fn as_str(&self) -> &'static str {
        match self {
            DrainReason::GenerationRetired { .. } => "generation_retired",
            DrainReason::EndpointDeleted { .. } => "endpoint_deleted",
            DrainReason::Revoked { .. } => "revoked",
        }
    }
}

/// Flow state of an existing session (deterministic three states: Streaming
/// → Draining → reclaimed / natural end)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFlowState {
    /// Streaming normally (no drain event reached it)
    Streaming,
    /// Draining: natural end first; reclaimed by sweep after the deadline
    /// (revocation never passes through this state)
    Draining {
        reason: DrainReason,
        deadline_ms: u64,
    },
}

/// Timeout reclaim record (sweep output; one of the forced actions on the
/// disconnect-requires-reconnect boundary)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimRecord {
    /// Reclaimed session
    pub session_id: String,
    /// Drain cause (revocation never enters sweep — revocation is handled
    /// immediately)
    pub reason: DrainReason,
    /// Overdue duration (now - deadline, milliseconds)
    pub overdue_ms: u64,
}

/// Revocation outcome (immediate disconnect, reconnection required; the
/// signature enters reconciliation)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeOutcome {
    /// Revoked session
    pub session_id: String,
    /// Ledger entry from before revocation (endpoint/pin kept as evidence)
    pub entry: LedgerEntry,
    /// Authority signature
    pub authority: String,
    /// Always true: revocation always disconnects
    pub require_reconnect: bool,
}

/// Failure of revocation-style APIs (currently only a missing signature)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainError {
    /// Revocation missing an authority signature (`drain.authority_missing`)
    AuthorityMissing,
}

impl DrainError {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            DrainError::AuthorityMissing => CODE_AUTHORITY_MISSING,
        }
    }
}

impl std::fmt::Display for DrainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DrainError::AuthorityMissing => f.write_str("revocation requires non-empty authority"),
        }
    }
}

impl std::error::Error for DrainError {}

/// Drain controller: holds the RIL-022 session ledger + per-session drain
/// state + the retired-generation set. Three pairs of event entries:
/// `open_update` / `delete_endpoint` (drain, no disconnect), `revoke_session`
/// / `revoke_generation` (forced kill, signature required), and `sweep`
/// (timeout reclaim). A later event overwrites a previous drain state
/// (determined by event order; the deadline takes the new value).
#[derive(Debug, Default)]
pub struct DrainController {
    ledger: SessionLedger,
    states: HashMap<String, SessionFlowState>,
    retired_generations: HashSet<String>,
}

impl DrainController {
    /// Empty controller
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind an established session (ledger passthrough; new sessions default
    /// to Streaming)
    pub fn bind(
        &mut self,
        session_id: impl Into<String>,
        session: EstablishedSession,
        now_ms: u64,
    ) {
        self.ledger.bind(session_id, session, now_ms);
    }

    /// Query a ledger entry (cloned snapshot)
    pub fn entry(&self, session_id: &str) -> Option<LedgerEntry> {
        self.ledger.entry(session_id)
    }

    /// Unbind on natural end (clears the ledger + the drain state — a natural
    /// end produces no reclaim record)
    pub fn unbind(&mut self, session_id: &str) -> Option<LedgerEntry> {
        self.states.remove(session_id);
        self.ledger.unbind(session_id)
    }

    /// Current bound-session count
    pub fn len(&self) -> usize {
        self.ledger.len()
    }

    /// Whether empty
    pub fn is_empty(&self) -> bool {
        self.ledger.is_empty()
    }

    /// Flow state of an existing session (no ledger entry → None)
    pub fn session_state(&self, session_id: &str) -> Option<SessionFlowState> {
        self.ledger.entry(session_id)?;
        Some(
            self.states
                .get(session_id)
                .cloned()
                .unwrap_or(SessionFlowState::Streaming),
        )
    }

    /// Whether this generation still admits new sessions (retired
    /// generations refuse entry — the decision entry for new streams
    /// adopting a new generation)
    pub fn admit(&self, generation: &str) -> bool {
        !self.retired_generations.contains(generation)
    }

    /// Normal update: retire one generation. All existing sessions of that
    /// generation enter the draining state (no disconnect, natural end first
    /// before the deadline), and the generation refuses new sessions. Returns
    /// the sessions that entered draining.
    pub fn open_update(
        &mut self,
        retired_generation: &str,
        deadline_ms: u64,
        _now_ms: u64,
    ) -> Vec<String> {
        self.retired_generations
            .insert(retired_generation.to_string());
        self.mark_draining(
            |entry| entry.pin().generation().as_str() == retired_generation,
            DrainReason::GenerationRetired {
                generation: retired_generation.to_string(),
            },
            deadline_ms,
        )
    }

    /// Endpoint deletion: the directory removes an endpoint of a node. All
    /// existing sessions through that node's egress enter the draining state
    /// (**not** disconnected immediately — deletion and revocation are
    /// handled separately), while the node itself still admits new sessions
    /// (new endpoints are declared by the directory). Returns the sessions
    /// that entered draining.
    pub fn delete_endpoint(&mut self, node: &str, deadline_ms: u64, _now_ms: u64) -> Vec<String> {
        self.mark_draining(
            |entry| entry.pin().egress() == node,
            DrainReason::EndpointDeleted {
                node: node.to_string(),
            },
            deadline_ms,
        )
    }

    /// Force-revoke a single session: immediate disconnect, reconnection
    /// required. `authority` must be non-empty (the revocation authority
    /// signature, entering the reconciliation record).
    pub fn revoke_session(
        &mut self,
        session_id: &str,
        authority: &str,
    ) -> Result<Option<RevokeOutcome>, DrainError> {
        let authority = require_authority(authority)?;
        Ok(self.revoke_inner(session_id, authority))
    }

    /// Force-revoke all sessions of one generation (e.g. credential-leak
    /// response): immediate disconnect, reconnection required, touching only
    /// that generation (sessions of other generations are unaffected).
    pub fn revoke_generation(
        &mut self,
        generation: &str,
        authority: &str,
    ) -> Result<Vec<RevokeOutcome>, DrainError> {
        let authority = require_authority(authority)?;
        let targets: Vec<String> = self
            .ledger_sessions()
            .into_iter()
            .filter(|(_, entry)| entry.pin().generation().as_str() == generation)
            .map(|(id, _)| id)
            .collect();
        Ok(targets
            .into_iter()
            .filter_map(|id| self.revoke_inner(&id, authority.clone()))
            .collect())
    }

    /// Timeout reclaim: drain residue past the deadline is forcibly reclaimed
    /// (the other forced action on the disconnect-requires-reconnect
    /// boundary). Revoked state never exists here (revocation is removed
    /// immediately).
    pub fn sweep(&mut self, now_ms: u64) -> Vec<ReclaimRecord> {
        let expired: Vec<(String, DrainReason, u64)> = self
            .states
            .iter()
            .filter_map(|(id, state)| match state {
                SessionFlowState::Draining {
                    reason,
                    deadline_ms,
                } if *deadline_ms <= now_ms => {
                    Some((id.clone(), reason.clone(), now_ms - *deadline_ms))
                }
                _ => None,
            })
            .collect();
        expired
            .into_iter()
            .map(|(id, reason, overdue_ms)| {
                self.ledger.unbind(&id);
                self.states.remove(&id);
                ReclaimRecord {
                    session_id: id,
                    reason,
                    overdue_ms,
                }
            })
            .collect()
    }

    /// Ledger session list (id → cloned entry)
    fn ledger_sessions(&self) -> Vec<(String, LedgerEntry)> {
        self.ledger
            .session_ids()
            .into_iter()
            .filter_map(|id| self.ledger.entry(&id).map(|entry| (id, entry)))
            .collect()
    }

    /// Place existing sessions matching the predicate into the draining state
    /// (a later event overwrites a previous state — determined by event order)
    fn mark_draining(
        &mut self,
        pred: impl Fn(&LedgerEntry) -> bool,
        reason: DrainReason,
        deadline_ms: u64,
    ) -> Vec<String> {
        let mut drained = Vec::new();
        for (id, entry) in self.ledger_sessions() {
            if pred(&entry) {
                self.states.insert(
                    id.clone(),
                    SessionFlowState::Draining {
                        reason: reason.clone(),
                        deadline_ms,
                    },
                );
                drained.push(id);
            }
        }
        drained
    }

    /// Revocation execution (signature already validated): removes the ledger
    /// entry and drain state, producing a reconciliation record
    fn revoke_inner(&mut self, session_id: &str, authority: String) -> Option<RevokeOutcome> {
        let entry = self.ledger.unbind(session_id)?;
        self.states.remove(session_id);
        Some(RevokeOutcome {
            session_id: session_id.to_string(),
            entry,
            authority,
            require_reconnect: true,
        })
    }
}

/// Authority signature validation (empty signature = no proof of authority,
/// rejected)
fn require_authority(authority: &str) -> Result<String, DrainError> {
    if authority.trim().is_empty() {
        return Err(DrainError::AuthorityMissing);
    }
    Ok(authority.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::EndpointRef;
    use crate::plan::{GenerationRef, RoutePlan, SessionPin};
    use crate::RouteDecision;

    fn generation(id: &str) -> GenerationRef {
        GenerationRef::new(id).expect("non-empty generation")
    }

    fn session(node: &str, gen: &str, host: &str) -> EstablishedSession {
        let plan =
            RoutePlan::from_decision(&RouteDecision::direct(node.to_string()), generation(gen))
                .expect("valid plan");
        EstablishedSession::assemble(
            SessionPin::for_plan(&plan, node),
            EndpointRef::new(host, 443),
            Vec::new(),
        )
    }

    /// Normal update: existing long-lived connections stay connected, keep
    /// their endpoint, and enter the draining state; sweep does not reclaim
    /// before the deadline (long-lived connection updates are deterministic)
    #[test]
    fn normal_update_keeps_long_lived_sessions_until_deadline() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);

        let drained = dc.open_update("gen-1", 1_000, 100);
        assert_eq!(drained, vec!["flow-1".to_string()]);

        // Ledger entry untouched: endpoint/generation unchanged
        let entry = dc.entry("flow-1").expect("not disconnected");
        assert_eq!(entry.endpoint().host, "10.0.0.1");
        assert_eq!(entry.pin().generation().as_str(), "gen-1");
        // State: draining (cause = generation retired)
        assert_eq!(
            dc.session_state("flow-1"),
            Some(SessionFlowState::Draining {
                reason: DrainReason::GenerationRetired {
                    generation: "gen-1".to_string()
                },
                deadline_ms: 1_000,
            })
        );

        // Sweep before the deadline: no reclaim
        assert!(dc.sweep(999).is_empty());
        assert!(
            dc.entry("flow-1").is_some(),
            "existing flows must not be cut before the deadline"
        );
    }

    /// Retired generations refuse new sessions; non-retired ones admit as
    /// usual
    #[test]
    fn retired_generation_rejects_new_admission() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);
        assert!(dc.admit("gen-1"));

        dc.open_update("gen-1", 1_000, 100);
        assert!(
            !dc.admit("gen-1"),
            "retired generation refuses new sessions"
        );
        assert!(dc.admit("gen-2"), "new generation admits as usual");
    }

    /// Timeout reclaim: after the deadline sweep forcibly reclaims and clears
    /// the ledger and drain state
    #[test]
    fn sweep_reclaims_expired_drains() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.open_update("gen-1", 1_000, 100);

        let reclaimed = dc.sweep(1_050);
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].session_id, "flow-1");
        assert_eq!(reclaimed[0].overdue_ms, 50);
        assert!(dc.entry("flow-1").is_none(), "ledger cleared after reclaim");
        assert!(dc.session_state("flow-1").is_none());
        assert!(dc.is_empty());
    }

    /// Natural-end unbind clears the drain state and produces no reclaim
    /// record
    #[test]
    fn natural_end_clears_drain_state() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.open_update("gen-1", 1_000, 100);

        let entry = dc.unbind("flow-1").expect("natural end");
        assert_eq!(entry.pin().generation().as_str(), "gen-1");
        assert!(dc.session_state("flow-1").is_none());
        assert!(
            dc.sweep(2_000).is_empty(),
            "finished sessions never enter reclaim"
        );
    }

    /// Endpoint deletion drains without disconnecting (deletion ≠
    /// revocation): the entry survives until the deadline and the node's
    /// other generations/egresses are unaffected
    #[test]
    fn endpoint_delete_drains_but_never_force_closes() {
        let mut dc = DrainController::new();
        dc.bind("flow-a", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.bind("flow-b", session("node-b", "gen-1", "10.0.0.2"), 100);

        let drained = dc.delete_endpoint("node-a", 1_000, 100);
        assert_eq!(drained, vec!["flow-a".to_string()]);

        // At deletion time: no disconnect
        assert!(
            dc.entry("flow-a").is_some(),
            "endpoint deletion must not disconnect immediately"
        );
        assert!(dc.entry("flow-b").is_some());
        assert_eq!(
            dc.session_state("flow-a"),
            Some(SessionFlowState::Draining {
                reason: DrainReason::EndpointDeleted {
                    node: "node-a".to_string()
                },
                deadline_ms: 1_000,
            })
        );
        assert_eq!(
            dc.session_state("flow-b"),
            Some(SessionFlowState::Streaming)
        );

        // Before the deadline: still alive; after it: sweep reclaims
        assert!(dc.sweep(500).is_empty());
        let reclaimed = dc.sweep(1_200);
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(
            reclaimed[0].reason,
            DrainReason::EndpointDeleted {
                node: "node-a".to_string()
            }
        );
        assert!(dc.entry("flow-b").is_some(), "other egresses unaffected");
    }

    /// Revocation must carry a non-empty authority signature (one half of the
    /// separate handling of revocation authority vs endpoint deletion:
    /// revocation has an authority gate)
    #[test]
    fn revocation_requires_authority() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);

        for bad in ["", "   "] {
            let err = dc
                .revoke_session("flow-1", bad)
                .expect_err("empty signature must be rejected");
            assert_eq!(err.code(), CODE_AUTHORITY_MISSING);
        }
        assert!(
            dc.entry("flow-1").is_some(),
            "the entry is untouched after rejection"
        );
    }

    /// Revocation disconnects immediately and requires reconnection: the
    /// entry is removed at once, the signature enters reconciliation; other
    /// sessions untouched
    #[test]
    fn revocation_disconnects_immediately() {
        let mut dc = DrainController::new();
        dc.bind("flow-1", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.bind("flow-2", session("node-a", "gen-1", "10.0.0.1"), 100);

        let outcome = dc
            .revoke_session("flow-1", "admin-console")
            .expect("signature valid")
            .expect("target exists");
        assert_eq!(outcome.session_id, "flow-1");
        assert_eq!(outcome.authority, "admin-console");
        assert!(
            outcome.require_reconnect,
            "revocation always disconnects and requires reconnection"
        );
        assert!(
            dc.entry("flow-1").is_none(),
            "revocation removes the ledger entry immediately"
        );
        assert!(dc.session_state("flow-1").is_none());
        assert!(
            dc.entry("flow-2").is_some(),
            "named revocation does not spill onto other sessions"
        );

        // Nonexistent session: None (no invented outcomes)
        assert!(dc
            .revoke_session("flow-x", "admin-console")
            .expect("signature valid")
            .is_none());
    }

    /// Generation-scoped revocation kills only that generation; sessions of
    /// other generations are unaffected
    #[test]
    fn revoke_generation_kills_only_that_generation() {
        let mut dc = DrainController::new();
        dc.bind("flow-a", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.bind("flow-b", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.bind("flow-c", session("node-a", "gen-2", "10.0.0.2"), 100);

        let outcomes = dc
            .revoke_generation("gen-1", "security-desk")
            .expect("signature valid");
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|o| o.require_reconnect));
        assert!(dc.entry("flow-a").is_none());
        assert!(dc.entry("flow-b").is_none());
        assert!(dc.entry("flow-c").is_some(), "other generations untouched");
        assert_eq!(dc.len(), 1);

        // Revoking an empty generation: empty result
        assert!(dc
            .revoke_generation("gen-9", "security-desk")
            .expect("signature valid")
            .is_empty());
    }

    /// A later drain event overwrites the previous state (determined by event
    /// order); revoked state never enters sweep (revocation is handled
    /// immediately — sweep only reclaims drain residue)
    #[test]
    fn later_event_overwrites_drain_state_and_sweep_skips_revoked() {
        let mut dc = DrainController::new();
        dc.bind("flow-a", session("node-a", "gen-1", "10.0.0.1"), 100);
        dc.delete_endpoint("node-a", 1_000, 100);
        // A later generation retirement for the same session: state
        // overwritten (deadline takes the new value)
        dc.open_update("gen-1", 2_000, 150);
        assert_eq!(
            dc.session_state("flow-a"),
            Some(SessionFlowState::Draining {
                reason: DrainReason::GenerationRetired {
                    generation: "gen-1".to_string()
                },
                deadline_ms: 2_000,
            })
        );

        // Revocation removes immediately — no drain state left for sweep
        dc.bind("flow-b", session("node-b", "gen-1", "10.0.0.2"), 100);
        dc.revoke_session("flow-b", "admin-console")
            .expect("signature valid");
        assert!(
            dc.sweep(1_999).is_empty(),
            "revoked state never enters sweep; draining is not reclaimed before the deadline either"
        );
        assert!(dc.entry("flow-b").is_none());
        // flow-a is reclaimed on time, and the reclaim list never contains a
        // revoked session
        let reclaimed = dc.sweep(2_500);
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].session_id, "flow-a");
    }
}
