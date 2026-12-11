//! Proposal authorization binding (RIL-075): bind "approval" into a
//! verifiable credential -- binding the proposal content digest, proposal
//! ID, owner, and authorized scope. The apply entry (RIL-076) must present a
//! credential that matches the current proposal's content, owner, and scope
//! on all three sides before executing:
//!
//! - **Parameter changes cannot escalate**: the credential binds the proposal
//!   content digest (SHA-256, covering the proposal ID and all fields) --
//!   any change to the proposal after approval mismatches the digest ->
//!   `approval.stale`;
//! - **Replay cannot escalate**: the credential is single-use -- consumption
//!   is registered as a one-shot redemption, a second use ->
//!   `approval.replayed` (first to redeem wins);
//! - **Borrowing another user's proposal cannot escalate**: the credential
//!   binds the owner (bidirectionally: proposal owner != credential owner,
//!   caller != proposal owner, both rejected) -> `approval.foreign`;
//! - **Read-only by default means no writes**: `ApprovalAuthority` starts
//!   empty with no implicit write authorization -- no credential means no
//!   write permission (the RIL-076 entry rejects a None credential outright
//!   with `approval.required`); the credential itself is randomly generated
//!   from the same source as `new_proposal_id()` and cannot be guessed;
//! - **Exceeding scope needs fresh authorization**: a requested scope beyond
//!   the credential's authorized scope -> `approval.scope.exceeded` --
//!   widening the scope must go through a new explicit approval.
//!
//! **Bounded automation**: an operator can pre-authorize an **owned, bounded,
//! time-limited** grant (`PreauthorizedGrant`: bound owner + scopes +
//! remaining uses + expiry) -- proposals falling within the grant can be
//! auto-approved via `self_approve`, but every auto-approval consumes one use
//! and the artifact is still a single-use credential (the replay defense
//! applies equally to automation output).
//!
//! Resource bounds and time discipline are the same as [`crate::proposal`]:
//! hard capacity caps, caller-supplied clock, pure storage face. Rejection
//! ordering contract: `unknown -> foreign -> replayed/expired -> stale ->
//! scope.exceeded` (foreign precedes replayed -- a non-owner probing another
//! user's credential consumption state only gets foreign).

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::generations::digest_parts;
use crate::proposal::{new_proposal_id, ConfigProposal};

/// Stable reason code: no credential presented (read-only by default -- the
/// write entry's rejection of a None credential).
pub const CODE_APPROVAL_REQUIRED: &str = "approval.required";
/// Stable reason code: credential does not exist.
pub const CODE_APPROVAL_UNKNOWN: &str = "approval.unknown";
/// Stable reason code: credential has expired.
pub const CODE_APPROVAL_EXPIRED: &str = "approval.expired";
/// Stable reason code: credential mismatches the proposal content (proposal
/// changed after approval -- including proposal ID swaps).
pub const CODE_APPROVAL_STALE: &str = "approval.stale";
/// Stable reason code: owner mismatch (borrowing another's proposal /
/// credential).
pub const CODE_APPROVAL_FOREIGN: &str = "approval.foreign";
/// Stable reason code: credential already consumed (replay rejection).
pub const CODE_APPROVAL_REPLAYED: &str = "approval.replayed";
/// Stable reason code: requested scope exceeds the credential's authorized
/// scope (exceeding scope needs fresh authorization).
pub const CODE_APPROVAL_SCOPE_EXCEEDED: &str = "approval.scope.exceeded";
/// Stable reason code: approved scope is not a subset of the proposal scope
/// (issuance-time check).
pub const CODE_APPROVAL_SCOPE_INVALID: &str = "approval.scope.invalid";
/// Stable reason code: credential store is full with no expired items to
/// reclaim.
pub const CODE_APPROVAL_CAPACITY: &str = "approval.capacity";
/// Stable reason code: pre-authorized grant uses exhausted (the bound of
/// bounded automation).
pub const CODE_APPROVAL_POLICY_EXHAUSTED: &str = "approval.policy.exhausted";

/// Credential store hard capacity cap.
pub const APPROVAL_STORE_CAP: usize = 64;
/// Pre-authorized grant count cap.
pub const PREAUTH_GRANT_CAP: usize = 16;

/// Shared validation caps for authorization labels/scope entries (same values
/// as the proposal store).
const MAX_LABEL_CHARS: usize = 128;
const MAX_SCOPE_ITEMS: usize = 16;
const MAX_SCOPE_ITEM_CHARS: usize = 64;

/// Authorization credential (RIL-075): binds one proposal's content digest +
/// owner + authorized scope + validity. Fields are read-only -- once issued,
/// a credential cannot be rewritten (changing parameters requires a new
/// proposal + a new approval).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProposalApproval {
    /// Unguessable credential ID (same random source as proposal IDs)
    pub approval_id: String,
    /// Bound proposal ID
    pub proposal_id: String,
    /// Bound proposal content digest (covers the proposal ID -- an ID swap
    /// mismatches)
    pub proposal_digest: String,
    /// Bound proposal owner (bidirectional binding -- borrowing another's
    /// proposal or another's credential is rejected)
    pub owner: String,
    /// Authorized scope (a subset of the proposal scope; apply-request scope
    /// must not exceed it)
    pub scope: Vec<String>,
    /// Issuance time (caller's clock, milliseconds)
    pub granted_ms: u64,
    /// Expiry time
    pub expires_ms: u64,
}

/// Compute the proposal content digest (canonical algorithm): the serialized
/// form covering all fields (including the proposal ID) + a version tag --
/// any field change changes the digest.
pub fn proposal_digest(proposal: &ConfigProposal) -> String {
    let canonical = serde_json::to_string(proposal).expect("proposal serialization cannot fail");
    digest_parts(&["proposal-v1", &canonical])
}

/// Authorization error (wording may evolve, `code()` stays constant).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    /// No credential presented (read-only by default)
    #[error("{CODE_APPROVAL_REQUIRED}: write operations require an authorization credential -- read-only by default, no credential means no write permission")]
    Required,
    /// Credential does not exist
    #[error("{CODE_APPROVAL_UNKNOWN}: authorization credential does not exist")]
    Unknown,
    /// Credential has expired
    #[error("{CODE_APPROVAL_EXPIRED}: authorization credential has expired")]
    Expired,
    /// Credential mismatches the proposal content
    #[error(
        "{CODE_APPROVAL_STALE}: proposal content does not match the digest bound to the credential (proposal changed after approval -- re-propose and approve again)"
    )]
    Stale,
    /// Owner mismatch
    #[error("{CODE_APPROVAL_FOREIGN}: credential owner does not match the proposal/caller")]
    Foreign,
    /// Credential already consumed
    #[error("{CODE_APPROVAL_REPLAYED}: authorization credential already consumed (single use)")]
    Replayed,
    /// Requested scope out of bounds
    #[error("{CODE_APPROVAL_SCOPE_EXCEEDED}: requested scope exceeds the credential's authorized scope -- widening the scope requires fresh authorization")]
    ScopeExceeded,
    /// Approved scope is not a subset of the proposal scope
    #[error("{CODE_APPROVAL_SCOPE_INVALID}: approved scope must be a non-empty subset of the proposal scope")]
    ScopeInvalid,
    /// Store is full
    #[error("{CODE_APPROVAL_CAPACITY}: credential store is full with no expired items to reclaim")]
    Capacity,
    /// Pre-authorized uses exhausted
    #[error("{CODE_APPROVAL_POLICY_EXHAUSTED}: pre-authorized grant has no remaining uses")]
    PolicyExhausted,
}

impl ApprovalError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            ApprovalError::Required => CODE_APPROVAL_REQUIRED,
            ApprovalError::Unknown => CODE_APPROVAL_UNKNOWN,
            ApprovalError::Expired => CODE_APPROVAL_EXPIRED,
            ApprovalError::Stale => CODE_APPROVAL_STALE,
            ApprovalError::Foreign => CODE_APPROVAL_FOREIGN,
            ApprovalError::Replayed => CODE_APPROVAL_REPLAYED,
            ApprovalError::ScopeExceeded => CODE_APPROVAL_SCOPE_EXCEEDED,
            ApprovalError::ScopeInvalid => CODE_APPROVAL_SCOPE_INVALID,
            ApprovalError::Capacity => CODE_APPROVAL_CAPACITY,
            ApprovalError::PolicyExhausted => CODE_APPROVAL_POLICY_EXHAUSTED,
        }
    }
}

/// Three-way credential verification (proposal content x owner x scope):
/// does not consume the credential -- consumption is the one-shot redemption
/// in [`ApprovalAuthority::consume`]. Order: foreign -> expired -> stale ->
/// scope.exceeded.
impl ProposalApproval {
    pub fn verify(
        &self,
        proposal: &ConfigProposal,
        caller_owner: &str,
        now_ms: u64,
        requested_scope: &[String],
    ) -> Result<(), ApprovalError> {
        if proposal.owner != caller_owner || proposal.owner != self.owner {
            return Err(ApprovalError::Foreign);
        }
        if now_ms >= self.expires_ms {
            return Err(ApprovalError::Expired);
        }
        if proposal_digest(proposal) != self.proposal_digest {
            return Err(ApprovalError::Stale);
        }
        if !requested_scope.iter().all(|s| self.scope.contains(s)) {
            return Err(ApprovalError::ScopeExceeded);
        }
        Ok(())
    }
}

/// Pre-authorized grant (bounded automation): binds owner + scopes +
/// remaining uses + expiry. Proposals within the grant are auto-approved,
/// consuming one use each time; the artifact is still a single-use credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreauthorizedGrant {
    /// Proposal owner the grant applies to (grants do not cross owners)
    pub owner: String,
    /// Pre-authorized scopes (proposal scope must be a subset)
    pub scopes: Vec<String>,
    /// Remaining uses (the bound of bounded automation)
    pub remaining_uses: u32,
    /// Expiry time (caller's clock, milliseconds)
    pub expires_ms: u64,
}

/// Authorization authority (RIL-075): credential ledger + pre-authorized
/// grants. Starts empty = read-only by default -- no credential, no write
/// permission; every write path must redeem a valid credential via `consume`.
#[derive(Debug, Default)]
pub struct ApprovalAuthority {
    approvals: HashMap<String, ProposalApproval>,
    consumed: HashSet<String>,
    grants: Vec<PreauthorizedGrant>,
}

impl ApprovalAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current registered credential count (including consumed/unswept
    /// expired items).
    pub fn len(&self) -> usize {
        self.approvals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.approvals.is_empty()
    }

    /// Explicit approval (the operator decides): default authorized scope =
    /// the whole proposal scope; an explicit scope must be a non-empty subset
    /// of the proposal scope.
    pub fn approve(
        &mut self,
        proposal: &ConfigProposal,
        scope: Option<Vec<String>>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ProposalApproval, ApprovalError> {
        let scope = match scope {
            Some(s) => {
                validate_grant_scope(&s)?;
                if !s.iter().all(|item| proposal.scope.contains(item)) {
                    return Err(ApprovalError::ScopeInvalid);
                }
                s
            }
            None => proposal.scope.clone(),
        };
        self.register(proposal, scope, now_ms, ttl_ms)
    }

    /// Pre-authorized auto-approval (bounded automation): if the proposal's
    /// owner and scope fall within a grant that is unexpired and has uses > 0
    /// -> issue a credential and consume one use. No matching grant = default
    /// rejection (`approval.scope.exceeded` -- the grants are the
    /// pre-authorization boundary).
    pub fn self_approve(
        &mut self,
        proposal: &ConfigProposal,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ProposalApproval, ApprovalError> {
        let Some(index) = self.grants.iter().position(|g| {
            g.owner == proposal.owner && proposal.scope.iter().all(|s| g.scopes.contains(s))
        }) else {
            return Err(ApprovalError::ScopeExceeded);
        };
        let grant = &self.grants[index];
        if now_ms >= grant.expires_ms {
            return Err(ApprovalError::Expired);
        }
        if grant.remaining_uses == 0 {
            return Err(ApprovalError::PolicyExhausted);
        }
        self.grants[index].remaining_uses -= 1;
        let scope = proposal.scope.clone();
        match self.register(proposal, scope, now_ms, ttl_ms) {
            Ok(approval) => Ok(approval),
            Err(err) => {
                // Registration failed: roll back the use consumption (a
                // capacity rejection leaves the grant undamaged)
                self.grants[index].remaining_uses += 1;
                Err(err)
            }
        }
    }

    /// Register a pre-authorized grant (owned, bounded, time-limited). The
    /// expiry time must be in the future.
    pub fn grant_preauthorized(
        &mut self,
        grant: PreauthorizedGrant,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        validate_label(&grant.owner)?;
        validate_grant_scope(&grant.scopes)?;
        if grant.remaining_uses == 0 {
            return Err(ApprovalError::PolicyExhausted);
        }
        if now_ms >= grant.expires_ms {
            return Err(ApprovalError::Expired);
        }
        if self.grants.len() >= PREAUTH_GRANT_CAP {
            return Err(ApprovalError::Capacity);
        }
        self.grants.push(grant);
        Ok(())
    }

    /// Write-path gate (consumed by RIL-076): present a credential ->
    /// three-way verification + one-shot redemption. Ordering contract:
    /// unknown -> foreign -> replayed -> expired -> stale -> scope.exceeded.
    /// Failed checks do not consume (the credential remains usable for a
    /// corrected later attempt -- redemption happens only after every check
    /// passes).
    #[allow(clippy::too_many_arguments)]
    pub fn consume(
        &mut self,
        approval_id: &str,
        proposal: &ConfigProposal,
        caller_owner: &str,
        now_ms: u64,
        requested_scope: &[String],
    ) -> Result<(), ApprovalError> {
        let Some(approval) = self.approvals.get(approval_id) else {
            return Err(ApprovalError::Unknown);
        };
        approval.verify(proposal, caller_owner, now_ms, requested_scope)?;
        if self.consumed.contains(approval_id) {
            return Err(ApprovalError::Replayed);
        }
        self.consumed.insert(approval_id.to_string());
        Ok(())
    }

    /// Sweep expired credentials (pre-authorized grants are not swept -- the
    /// grants are managed explicitly by the operator). Consumed credentials
    /// are reclaimed together (after one-shot redemption there is no value in
    /// re-verification -- the replay defense relies on redemption records only
    /// while the credential remains on the books; once reclaimed the credential
    /// is gone entirely, and presenting it again yields unknown).
    pub fn sweep(&mut self, now_ms: u64) -> usize {
        let before = self.approvals.len();
        let reclaim: Vec<String> = self
            .approvals
            .iter()
            .filter(|(id, a)| now_ms >= a.expires_ms || self.consumed.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &reclaim {
            self.approvals.remove(id);
            self.consumed.remove(id);
        }
        before - self.approvals.len()
    }

    fn register(
        &mut self,
        proposal: &ConfigProposal,
        scope: Vec<String>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ProposalApproval, ApprovalError> {
        if ttl_ms == 0 {
            return Err(ApprovalError::Expired);
        }
        if self.approvals.len() >= APPROVAL_STORE_CAP {
            self.sweep(now_ms);
            if self.approvals.len() >= APPROVAL_STORE_CAP {
                return Err(ApprovalError::Capacity);
            }
        }
        let approval = ProposalApproval {
            approval_id: new_proposal_id(),
            proposal_id: proposal.id.clone(),
            proposal_digest: proposal_digest(proposal),
            owner: proposal.owner.clone(),
            scope,
            granted_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl_ms),
        };
        self.approvals
            .insert(approval.approval_id.clone(), approval.clone());
        Ok(approval)
    }
}

fn validate_label(field: &str) -> Result<(), ApprovalError> {
    if field.is_empty() || field.chars().count() > MAX_LABEL_CHARS {
        return Err(ApprovalError::ScopeInvalid);
    }
    if field.chars().any(char::is_control) {
        return Err(ApprovalError::ScopeInvalid);
    }
    Ok(())
}

fn validate_grant_scope(scope: &[String]) -> Result<(), ApprovalError> {
    if scope.is_empty() || scope.len() > MAX_SCOPE_ITEMS {
        return Err(ApprovalError::ScopeInvalid);
    }
    for item in scope {
        if item.is_empty()
            || item.chars().count() > MAX_SCOPE_ITEM_CHARS
            || item.chars().any(char::is_control)
        {
            return Err(ApprovalError::ScopeInvalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod approval_tests {
    use super::*;
    use crate::generations::digest_parts;
    use crate::patch::JsonMergePatch;
    use crate::proposal::ProposalInput;

    fn proposal() -> ConfigProposal {
        let input = ProposalInput {
            base_generation: digest_parts(&["gen-1"]),
            base_hash: digest_parts(&["config-v1"]),
            owner: "cli:local".to_string(),
            scope: vec!["routing".to_string(), "dns".to_string()],
            patch: JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}})),
            ttl_ms: 60_000,
        };
        let mut store = crate::proposal::ProposalStore::new();
        store
            .create(new_proposal_id(), input, 0)
            .expect("proposal registered")
    }

    /// Changing a parameter changes the digest: any content field change ->
    /// digest changes (the digest covers all fields including the proposal
    /// ID).
    #[test]
    fn digest_changes_when_content_changes() {
        let p = proposal();
        let d1 = proposal_digest(&p);
        let mut p2 = p.clone();
        p2.patch = JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "web"}}));
        assert_ne!(
            proposal_digest(&p2),
            d1,
            "parameter change changes the digest"
        );
        let mut p3 = p.clone();
        p3.id = new_proposal_id();
        assert_ne!(
            proposal_digest(&p3),
            d1,
            "proposal ID swap changes the digest"
        );
    }

    /// Happy path: explicit approval -> three-way verification passes ->
    /// one-shot redemption succeeds.
    #[test]
    fn approve_and_consume_roundtrip() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        let approval = auth
            .approve(&p, None, 1_000, 60_000)
            .expect("explicit approval should issue");
        assert_eq!(approval.owner, "cli:local");
        assert_eq!(
            approval.scope, p.scope,
            "default scope = full proposal scope"
        );
        assert!(auth.len() == 1);
        auth.consume(&approval.approval_id, &p, "cli:local", 2_000, &p.scope)
            .expect("matching three ways should redeem");
    }

    /// Acceptance "parameter changes cannot escalate": proposal content change
    /// after approval -> `approval.stale`.
    #[test]
    fn content_change_invalidates_approval() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        let approval = auth.approve(&p, None, 0, 60_000).expect("approve");
        let mut p2 = p.clone();
        p2.patch = JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "evil"}}));
        let err = auth
            .consume(&approval.approval_id, &p2, "cli:local", 1, &p2.scope)
            .expect_err("parameter change must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_STALE);
        // Failed check does not consume -- the original credential still works
        // for the original proposal (retry after correcting)
        auth.consume(&approval.approval_id, &p, "cli:local", 1, &p.scope)
            .expect("failed check does not consume the credential");
    }

    /// Acceptance "replay cannot escalate": the credential is single-use; a
    /// second use yields `approval.replayed`.
    #[test]
    fn replay_rejected() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        let approval = auth.approve(&p, None, 0, 60_000).expect("approve");
        auth.consume(&approval.approval_id, &p, "cli:local", 1, &p.scope)
            .expect("first redemption");
        let err = auth
            .consume(&approval.approval_id, &p, "cli:local", 1, &p.scope)
            .expect_err("replay must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_REPLAYED);
    }

    /// Acceptance "borrowing another user's proposal cannot escalate": both
    /// directions are rejected (proposal owner != credential owner, caller !=
    /// proposal owner); foreign precedes replayed (a non-owner probing another
    /// user's credential redemption state only gets foreign).
    #[test]
    fn foreign_proposal_rejected() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal(); // owner = cli:local
        let approval = auth.approve(&p, None, 0, 60_000).expect("approve");
        auth.consume(&approval.approval_id, &p, "cli:local", 1, &p.scope)
            .expect("first redemption");

        // Another user's proposal (same shape, different owner) borrowing
        // their credential
        let mut other = p.clone();
        other.owner = "ui:remote".to_string();
        let err = auth
            .consume(&approval.approval_id, &other, "ui:remote", 1, &other.scope)
            .expect_err("borrowing another's credential must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_FOREIGN);
        // Caller differs from proposal owner
        let err = auth
            .consume(&approval.approval_id, &p, "attacker", 1, &p.scope)
            .expect_err("impersonating the proposal must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_FOREIGN);
    }

    #[test]
    fn unknown_and_expired_rejected() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        // Unknown credential
        let err = auth
            .consume("nonexistent", &p, "cli:local", 0, &p.scope)
            .expect_err("unknown credential must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_UNKNOWN);
        // Expired credential (not consumed, still registered -> explicit
        // expired)
        let approval = auth.approve(&p, None, 0, 1_000).expect("approve");
        let err = auth
            .consume(&approval.approval_id, &p, "cli:local", 1_000, &p.scope)
            .expect_err("expiry must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_EXPIRED);
    }

    /// Acceptance "exceeding scope needs fresh authorization": requested scope
    /// beyond the credential's scope -> `approval.scope.exceeded`; out-of-bounds
    /// scope at issuance -> `approval.scope.invalid`.
    #[test]
    fn scope_exceeded_requires_new_approval() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal(); // scope = [routing, dns]
                            // Issuance: approved scope is not a subset of the
                            // proposal scope -> ScopeInvalid
        let err = auth
            .approve(&p, Some(vec!["egress".to_string()]), 0, 60_000)
            .expect_err("out-of-bounds approval must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_INVALID);
        // Narrow-scope approval is valid
        let approval = auth
            .approve(&p, Some(vec!["routing".to_string()]), 0, 60_000)
            .expect("narrow-scope approval");
        let err = auth
            .consume(
                &approval.approval_id,
                &p,
                "cli:local",
                1,
                &["routing".to_string(), "dns".to_string()],
            )
            .expect_err("out-of-scope request must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_EXCEEDED);
        // A narrow-scope request passes and is redeemed
        auth.consume(
            &approval.approval_id,
            &p,
            "cli:local",
            1,
            &["routing".to_string()],
        )
        .expect("in-scope request should redeem");
    }

    /// Acceptance "read-only by default means no writes" + bounded automation:
    /// the initial authority has no implicit write authorization -- self_approve
    /// with no grant is rejected by default; a grant auto-approves but consumes
    /// a use each time, exhaustion yields `approval.policy.exhausted`, and an
    /// expired grant explicitly yields `approval.expired`.
    #[test]
    fn preauthorized_automation_is_bounded() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        // Default: no grant = rejection by default (read-only cannot write)
        let err = auth
            .self_approve(&p, 0, 60_000)
            .expect_err("without pre-authorization must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_EXCEEDED);
        // A grant for a different owner does not apply
        auth.grant_preauthorized(
            PreauthorizedGrant {
                owner: "ui:remote".to_string(),
                scopes: vec!["routing".to_string(), "dns".to_string()],
                remaining_uses: 5,
                expires_ms: 60_000,
            },
            0,
        )
        .expect("pre-authorized grant registered");
        let err = auth
            .self_approve(&p, 0, 60_000)
            .expect_err("another's grant does not apply");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_EXCEEDED);
        // Grant for this owner: scopes cover the proposal, uses bounded (2),
        // the 3rd attempt is exhausted
        auth.grant_preauthorized(
            PreauthorizedGrant {
                owner: "cli:local".to_string(),
                scopes: vec!["routing".to_string(), "dns".to_string()],
                remaining_uses: 2,
                expires_ms: 60_000,
            },
            0,
        )
        .expect("pre-authorized grant registered");
        let a1 = auth.self_approve(&p, 1, 60_000).expect("auto-approval 1");
        assert_eq!(a1.scope, p.scope, "auto-approved scope = proposal scope");
        let a2 = auth.self_approve(&p, 1, 60_000).expect("auto-approval 2");
        let err = auth
            .self_approve(&p, 1, 60_000)
            .expect_err("exhausted uses must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_POLICY_EXHAUSTED);
        // The auto-approval artifact is still a single-use credential (the
        // replay defense applies equally to automation output)
        auth.consume(&a1.approval_id, &p, "cli:local", 2, &p.scope)
            .expect("redemption 1");
        let err = auth
            .consume(&a1.approval_id, &p, "cli:local", 2, &p.scope)
            .expect_err("automation output replay must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_REPLAYED);
        let _ = a2;
        // An expired grant explicitly yields expired (independent authority --
        // multiple matching grants resolve to the first registered, isolating
        // the earlier exhausted grant)
        let mut fresh = ApprovalAuthority::new();
        fresh
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: "cli:local".to_string(),
                    scopes: vec!["routing".to_string(), "dns".to_string()],
                    remaining_uses: 5,
                    expires_ms: 1_000,
                },
                0,
            )
            .expect("pre-authorized grant registered");
        let err = fresh
            .self_approve(&p, 1_000, 60_000)
            .expect_err("expired grant must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_EXPIRED);
    }

    /// Hard capacity cap + sweeping: full store rejects explicitly (living
    /// credentials are not evicted); sweeping expired items frees space;
    /// consumed credentials are reclaimed together.
    #[test]
    fn capacity_bounded_with_expired_reclaim() {
        let mut auth = ApprovalAuthority::new();
        let p = proposal();
        for _ in 0..APPROVAL_STORE_CAP {
            auth.approve(&p, None, 0, 1_000)
                .expect("issuance should succeed");
        }
        let err = auth
            .approve(&p, None, 0, 1_000)
            .expect_err("full store must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_CAPACITY);
        // After expiry, issuance auto-reclaims and frees space
        auth.approve(&p, None, 2_000, 60_000)
            .expect("should free space after expiry reclamation");
        assert_eq!(auth.len(), 1, "64 reclaimed + 1 added");
        // sweep reclaims expired items
        let mut auth2 = ApprovalAuthority::new();
        let early = auth2.approve(&p, None, 0, 1_000).expect("issue");
        auth2
            .consume(&early.approval_id, &p, "cli:local", 1, &p.scope)
            .expect("redeem");
        let later = auth2.approve(&p, None, 1, 60_000).expect("issue a 2nd one");
        assert_eq!(
            auth2.sweep(2_000),
            1,
            "consumed credential reclaimed; living credential kept"
        );
        assert_eq!(auth2.len(), 1);
        // Expired items are reclaimed when due
        assert_eq!(auth2.sweep(61_000), 1, "expired credential reclaimed");
        assert!(auth2.is_empty());
        let _ = later;
    }

    /// Issuance-time input validation: invalid grant fields (empty scope /
    /// zero uses / expiry in the past / empty owner / owner with control
    /// characters) are rejected; rejected inputs leave no trace.
    #[test]
    fn grant_input_validation() {
        let mut auth = ApprovalAuthority::new();

        let err = auth
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: "cli:local".to_string(),
                    scopes: Vec::new(),
                    remaining_uses: 1,
                    expires_ms: 60_000,
                },
                0,
            )
            .expect_err("empty scope must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_INVALID);

        let err = auth
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: "cli:local".to_string(),
                    scopes: vec!["routing".to_string()],
                    remaining_uses: 0,
                    expires_ms: 60_000,
                },
                0,
            )
            .expect_err("zero-use grant must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_POLICY_EXHAUSTED);

        let err = auth
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: "cli:local".to_string(),
                    scopes: vec!["routing".to_string()],
                    remaining_uses: 1,
                    expires_ms: 0,
                },
                0,
            )
            .expect_err("expiry in the past must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_EXPIRED);

        let err = auth
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: String::new(),
                    scopes: vec!["routing".to_string()],
                    remaining_uses: 1,
                    expires_ms: 60_000,
                },
                0,
            )
            .expect_err("empty owner must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_INVALID);

        let err = auth
            .grant_preauthorized(
                PreauthorizedGrant {
                    owner: "cli\u{7}local".to_string(),
                    scopes: vec!["routing".to_string()],
                    remaining_uses: 1,
                    expires_ms: 60_000,
                },
                0,
            )
            .expect_err("owner with control characters must be rejected");
        assert_eq!(err.code(), CODE_APPROVAL_SCOPE_INVALID);

        assert!(auth.is_empty(), "rejected input leaves no trace");
        assert!(auth.grants.is_empty());
    }
}
