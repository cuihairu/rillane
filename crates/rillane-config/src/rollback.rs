//! Verifiable rollback (RIL-077): restore candidates by receipt,
//! re-verify permissions / capabilities / compensation state.
//!
//! Rollback is **an ordinary apply-level write operation** -- it goes
//! through the same single entry as [`crate::apply::ApplyLedger`]
//! (idempotency key, terminal receipt, pre-flight version check, one-shot
//! consumption all reused). This module only performs the three rollback-
//! specific checks and two truth reports:
//!
//! 1. **Restore candidate by receipt** (`rollback.candidate.mismatch`): the
//!    caller restores the candidate content from the RIL-019 journal
//!    staging/retention directory; this face verifies that the candidate
//!    identity matches the target receipt's registered pre-flight
//!    generation/digest verbatim -- "restore per receipt" is not a slogan,
//!    it is a field-by-field comparison.
//! 2. **Re-verify permissions** (one-shot consumption semantics naturally
//!    re-verify): the original apply's credential has been consumed and
//!    cannot be reused -- rollback requires a **new proposal** (based on
//!    the live surface) + a **new credential**, going through the full
//!    `ApplyLedger::execute` validation chain (guard / pre-flight check /
//!    consumption as in apply).
//! 3. **Blind-overwrite guard** (acceptance "external config changes are
//!    not blindly overwritten", `rollback.live.moved`): reject when the
//!    live generation != the target receipt's artifact generation -- any
//!    out-of-band change since the apply (manual edit / subscription
//!    refresh / a later apply), and rolling back to an earlier state would
//!    erase it, so it must be explicitly rebased (new proposal based on
//!    the new live state) before re-deciding. Content-level drift is caught
//!    by the rollback proposal's own `base_hash` pre-flight check (same as
//!    apply's second check).
//!
//! **Crash / partial-failure reporting is explicit**: rollback execution
//! follows the same contract as apply -- executor Err / OS not fully landed
//! / capability not attested are all recorded as **failure terminal
//! receipts** (the old live surface stays valid, and the reconciliation
//! line [`crate::apply::ApplyLedger::reconcile`] is not polluted by dirty
//! artifacts); process-crash recovery belongs to the RIL-019 journal (publish
//! is the commit point -- uncommitted means void) -- this face only
//! promises: a rollback without an Applied receipt in the ledger has never
//! happened.
//!
//! **Connection truth** (acceptance "you may not claim a rollback restores
//! the old connection"): pinned at the type face -- [`RollbackReport::connections`]
//! only expresses "existing sessions stay pinned to the pre-rollback
//! generation", the expression "restored connection" does not exist;
//! migration is governed by the drain deadline (RIL-023
//! `DrainController::open_update`), and a forced disconnect still has only
//! two actions: revoke / timeout reclaim.
//!
//! **Boundary**: restoring candidate content (disk read), **executing** the
//! candidate-config capability validation (`CapabilitySet::validate_config`),
//! **executing** the drain plan, and OS-side compensation all belong to the
//! caller's executor and the control plane (RIL-079/081 wiring) -- this face
//! contracts attestation and reporting, and touches no IO or session ledger.

use crate::apply::{ApplyError, ApplyLedger, ApplyReceipt, ApplyStatus, ExecutionOutcome};
use crate::approval::ApprovalAuthority;
use crate::proposal::{ConfigProposal, ProposalStore};

/// Stable reason code: invalid input label (empty / overlong / control
/// characters).
pub const CODE_ROLLBACK_INPUT_INVALID: &str = "rollback.input.invalid";
/// Stable reason code: target receipt key has no ledger record.
pub const CODE_ROLLBACK_TARGET_UNKNOWN: &str = "rollback.target.unknown";
/// Stable reason code: target receipt is not Applied (a failed apply has
/// nothing to roll back).
pub const CODE_ROLLBACK_TARGET_NOT_APPLIED: &str = "rollback.target.not_applied";
/// Stable reason code: target receipt belongs to another user.
pub const CODE_ROLLBACK_TARGET_FOREIGN: &str = "rollback.target.foreign";
/// Stable reason code: candidate disagrees with the receipt's registered
/// pre-flight generation/digest -- "restore per receipt" not fulfilled.
pub const CODE_ROLLBACK_CANDIDATE_MISMATCH: &str = "rollback.candidate.mismatch";
/// Stable reason code: live generation has advanced (the target apply is no
/// longer live tip) -- rollback would blindly overwrite out-of-band changes
/// and is rejected.
pub const CODE_ROLLBACK_LIVE_MOVED: &str = "rollback.live.moved";

/// Fixed connection-truth statement (machine-comparable -- the report does
/// not claim to restore any connection).
pub const CONNECTION_TRUTH_STATEMENT: &str =
    "Rollback restores only the configuration surface; existing sessions stay pinned to the original generation path, with no disconnect and no migration -- migration is governed by the drain deadline (RIL-023), and this report does not claim to restore any connection";

/// Rollback request (candidate identity reported by the caller after
/// restoring it from the RIL-019 staging/retention directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackRequest {
    /// Rollback's own idempotency key (independent of the original apply's
    /// key -- rollback retries use the exact same key)
    pub idempotency_key: String,
    /// Idempotency key of the apply being rolled back (receipt addressing)
    pub target_key: String,
    /// Rollback proposal id (a new proposal based on the live surface -- the
    /// old credential is consumed, re-verification goes through a new chain)
    pub proposal_id: String,
    /// Rollback credential; None = read-only by default (`approval.required`)
    pub approval_id: Option<String>,
    /// Caller owner
    pub caller_owner: String,
    /// Caller's live generation (blind-overwrite guard baseline)
    pub live_generation: String,
    /// Caller's live content digest (baseline for the rollback proposal's
    /// base_hash pre-flight check)
    pub live_hash: String,
    /// Candidate generation restored per receipt (must match the target
    /// receipt base_generation verbatim)
    pub candidate_generation: String,
    /// Candidate content digest (must match the target receipt base_hash
    /// verbatim)
    pub candidate_hash: String,
    /// Drain deadline (epoch milliseconds; None = not set by the operator --
    /// a plan is still produced, with the deadline left empty)
    pub drain_deadline_ms: Option<u64>,
}

/// Successful rollback executor artifact: one more item than apply --
/// **capability attestation**. The executor must attest that the candidate
/// config passed capability validation (`CapabilitySet::validate_config`);
/// without attestation it is always recorded as failure (no Applied receipt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackExecution {
    /// Artifact generation identity (= candidate generation -- self-attested
    /// by the executor)
    pub generation_id: String,
    /// Whether OS-side compensation fully landed
    pub os_applied: bool,
    /// Capability attestation: candidate config passed capability validation
    pub capabilities_validated: bool,
}

/// Drain compensation plan (report face -- execution belongs to RIL-023
/// DrainController, wiring to the control plane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainPlan {
    /// Generation retired by the rollback (= target receipt artifact
    /// generation -- existing sessions are pinned to it)
    pub retired_generation: String,
    /// Generation readmitted by the rollback (= candidate generation -- new
    /// flows are admitted from here)
    pub readmitted_generation: String,
    /// Drain deadline (epoch milliseconds; None = not set by the operator)
    pub deadline_ms: Option<u64>,
    /// Plan disposition (fixed text)
    pub note: &'static str,
}

const DRAIN_PLAN_NOTE: &str =
    "This plan is handed to DrainController::open_update for execution -- this face does not touch the session ledger (RIL-023 wiring belongs to the control plane)";

/// Connection truth (pinned at the type face, with no claim of restoration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTruth {
    /// Generation existing sessions remain pinned to (= the pre-rollback
    /// live generation)
    pub pinned_generation: String,
    /// Truth statement (fixed text [`CONNECTION_TRUTH_STATEMENT`])
    pub statement: &'static str,
}

/// Rollback report: terminal receipt + drain compensation plan + connection
/// truth (all three are honest and do not impersonate anything).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    /// Rollback's own terminal receipt (on the books in the ledger -- fully
    /// visible on the reconciliation trail; same-key same-identity retries
    /// collect the same receipt)
    pub receipt: ApplyReceipt,
    /// Drain compensation plan (present when Applied; a failed receipt has no
    /// compensation plan)
    pub drain: Option<DrainPlan>,
    /// Connection truth (present only when Applied -- a failed rollback has
    /// no "connection truth" to tell, and the live surface is unchanged)
    pub connections: Option<ConnectionTruth>,
}

/// Rollback error (wording may evolve, `code()` stays constant; apply-chain
/// errors pass through with the original code).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RollbackError {
    /// Invalid input label
    #[error("{CODE_ROLLBACK_INPUT_INVALID}: invalid input field: {field}")]
    InputInvalid {
        /// Human-readable field name (stable literal)
        field: &'static str,
    },
    /// Target receipt does not exist
    #[error("{CODE_ROLLBACK_TARGET_UNKNOWN}: target receipt key has no ledger record -- rollback addresses by receipt, no guessing")]
    TargetUnknown,
    /// Target receipt is not Applied
    #[error("{CODE_ROLLBACK_TARGET_NOT_APPLIED}: target receipt is not Applied (a failed apply has nothing to roll back)")]
    TargetNotApplied,
    /// Target receipt belongs to another user
    #[error("{CODE_ROLLBACK_TARGET_FOREIGN}: target receipt owner differs from the caller")]
    TargetForeign,
    /// Candidate disagrees with the receipt's pre-flight identity
    #[error("{CODE_ROLLBACK_CANDIDATE_MISMATCH}: candidate generation/digest differs from the pre-flight identity registered on the target receipt -- restore per receipt not fulfilled")]
    CandidateMismatch,
    /// Live has moved (blind-overwrite guard)
    #[error("{CODE_ROLLBACK_LIVE_MOVED}: live generation has moved -- the target apply is no longer live tip; rollback would blindly overwrite out-of-band changes, so an explicit rebase is required")]
    LiveMoved,
    /// Apply-chain error (input / required / idempotency / capacity /
    /// proposal.* / approval.* / base.conflict / execute.failed pass through
    /// with the original code)
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

impl RollbackError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            RollbackError::InputInvalid { .. } => CODE_ROLLBACK_INPUT_INVALID,
            RollbackError::TargetUnknown => CODE_ROLLBACK_TARGET_UNKNOWN,
            RollbackError::TargetNotApplied => CODE_ROLLBACK_TARGET_NOT_APPLIED,
            RollbackError::TargetForeign => CODE_ROLLBACK_TARGET_FOREIGN,
            RollbackError::CandidateMismatch => CODE_ROLLBACK_CANDIDATE_MISMATCH,
            RollbackError::LiveMoved => CODE_ROLLBACK_LIVE_MOVED,
            RollbackError::Apply(err) => err.code(),
        }
    }
}

/// Single-entry verifiable rollback (ordering contract): input surface ->
/// target receipt verdict (unknown -> not_applied -> foreign) ->
/// blind-overwrite guard -> candidate identity check ->
/// delegate to [`crate::apply::ApplyLedger::execute`] (guard / pre-flight
/// check / consumption / execution / terminal receipt all reused) -> report
/// assembly. Both executor outcomes are terminal; retries with the exact
/// same key and identity collect the same receipt (the `Replayed` branch
/// likewise assembles a complete report).
pub fn rollback_apply<F>(
    ledger: &mut ApplyLedger,
    proposals: &mut ProposalStore,
    approvals: &mut ApprovalAuthority,
    request: RollbackRequest,
    now_ms: u64,
    executor: F,
) -> Result<RollbackReport, RollbackError>
where
    F: FnOnce(&ConfigProposal) -> Result<RollbackExecution, String>,
{
    // -- 1 Input surface --
    validate_label(&request.idempotency_key).map_err(|_| RollbackError::InputInvalid {
        field: "idempotency_key",
    })?;
    validate_label(&request.target_key).map_err(|_| RollbackError::InputInvalid {
        field: "target_key",
    })?;
    validate_label(&request.proposal_id).map_err(|_| RollbackError::InputInvalid {
        field: "proposal_id",
    })?;
    validate_label(&request.caller_owner).map_err(|_| RollbackError::InputInvalid {
        field: "caller_owner",
    })?;
    validate_label(&request.live_generation).map_err(|_| RollbackError::InputInvalid {
        field: "live_generation",
    })?;
    validate_label(&request.live_hash)
        .map_err(|_| RollbackError::InputInvalid { field: "live_hash" })?;
    validate_label(&request.candidate_generation).map_err(|_| RollbackError::InputInvalid {
        field: "candidate_generation",
    })?;
    validate_label(&request.candidate_hash).map_err(|_| RollbackError::InputInvalid {
        field: "candidate_hash",
    })?;

    // -- 2 Target receipt verdict (unknown -> not_applied -> foreign) --
    let target = ledger
        .receipt(&request.target_key)
        .ok_or(RollbackError::TargetUnknown)?;
    if target.status != ApplyStatus::Applied {
        return Err(RollbackError::TargetNotApplied);
    }
    if target.owner != request.caller_owner {
        return Err(RollbackError::TargetForeign);
    }
    let target_generation = target.generation.clone().unwrap_or_default();

    // -- 3 Blind-overwrite guard (acceptance "external config changes are
    //    not blindly overwritten") --
    if request.live_generation != target_generation {
        return Err(RollbackError::LiveMoved);
    }

    // -- 4 Candidate identity check (acceptance "restore per receipt") --
    if request.candidate_generation != target.base_generation
        || request.candidate_hash != target.base_hash
    {
        return Err(RollbackError::CandidateMismatch);
    }

    // -- 5 Delegate to the apply single entry (guard / pre-flight check /
    //    consumption / execution / terminal receipt all reused; missing
    //    capability attestation is recorded as failure, with no Applied
    //    receipt) --
    let apply_request = crate::apply::ApplyRequest {
        idempotency_key: request.idempotency_key.clone(),
        proposal_id: request.proposal_id.clone(),
        approval_id: request.approval_id.clone(),
        caller_owner: request.caller_owner.clone(),
        live_generation: request.live_generation.clone(),
        live_hash: request.live_hash.clone(),
    };
    let result = ledger
        .execute(
            proposals,
            approvals,
            apply_request,
            now_ms,
            |proposal| match executor(proposal) {
                Ok(execution) => {
                    if !execution.capabilities_validated {
                        Err(
                            "executor did not attest candidate config capability re-validation (capabilities_validated=false)"
                                .to_string(),
                        )
                    } else {
                        Ok(ExecutionOutcome {
                            generation_id: execution.generation_id,
                            os_applied: execution.os_applied,
                        })
                    }
                }
                Err(reason) => Err(reason),
            },
        )
        .map_err(RollbackError::Apply)?;

    // -- 6 Report assembly (the Replayed branch is equally complete --
    //    retries collect the same truth) --
    let receipt = match &result {
        crate::apply::ApplyResult::Executed(receipt) => receipt.clone(),
        crate::apply::ApplyResult::Replayed(receipt) => receipt.clone(),
    };
    if receipt.status == ApplyStatus::Applied {
        Ok(RollbackReport {
            receipt,
            drain: Some(DrainPlan {
                retired_generation: target_generation.clone(),
                readmitted_generation: request.candidate_generation,
                deadline_ms: request.drain_deadline_ms,
                note: DRAIN_PLAN_NOTE,
            }),
            connections: Some(ConnectionTruth {
                pinned_generation: target_generation,
                statement: CONNECTION_TRUTH_STATEMENT,
            }),
        })
    } else {
        Ok(RollbackReport {
            receipt,
            drain: None,
            connections: None,
        })
    }
}

/// Label discipline (same as the apply / proposal / approval faces).
fn validate_label(field: &str) -> Result<(), &'static str> {
    if field.is_empty() || field.chars().count() > crate::apply::APPLY_LABEL_MAX_CHARS {
        return Err(CODE_ROLLBACK_INPUT_INVALID);
    }
    if field.chars().any(char::is_control) {
        return Err(CODE_ROLLBACK_INPUT_INVALID);
    }
    Ok(())
}

#[cfg(test)]
mod rollback_tests {
    use super::*;
    use crate::apply::{ApplyRequest, ApplyResult, APPLY_LABEL_MAX_CHARS};
    use crate::approval::ProposalApproval;
    use crate::patch::JsonMergePatch;
    use crate::proposal::{new_proposal_id, ProposalInput};

    const OWNER: &str = "cli:local";
    const GEN_A: &str = "gen-a";
    const GEN_B: &str = "gen-b";
    const HASH_A: &str = "hash-a";
    const HASH_B: &str = "hash-b";

    fn input_on(gen: &str, hash: &str) -> ProposalInput {
        ProposalInput {
            base_generation: gen.to_string(),
            base_hash: hash.to_string(),
            owner: OWNER.to_string(),
            scope: vec!["routing".to_string()],
            patch: JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}})),
            ttl_ms: 600_000,
        }
    }

    /// Register a proposal on live gen-A and apply to gen-B, returning the
    /// original receipt key.
    fn seed_apply(
        ledger: &mut ApplyLedger,
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
        key: &str,
    ) -> String {
        let p = proposals
            .create(new_proposal_id(), input_on(GEN_A, HASH_A), 0)
            .expect("register proposal");
        let a: ProposalApproval = approvals.approve(&p, None, 0, 600_000).expect("approve");
        let req = ApplyRequest {
            idempotency_key: key.to_string(),
            proposal_id: p.id,
            approval_id: Some(a.approval_id),
            caller_owner: OWNER.to_string(),
            live_generation: GEN_A.to_string(),
            live_hash: HASH_A.to_string(),
        };
        match ledger
            .execute(proposals, approvals, req, 1, |_| {
                Ok(ExecutionOutcome {
                    generation_id: GEN_B.to_string(),
                    os_applied: true,
                })
            })
            .expect("original apply succeeds")
        {
            ApplyResult::Executed(_) => key.to_string(),
            _ => panic!("expected Executed"),
        }
    }

    /// Base rollback request: candidate = gen-A (the original apply receipt's
    /// pre-flight identity).
    fn rollback_request(
        key: &str,
        target_key: &str,
        proposal_id: &str,
        approval_id: &str,
    ) -> RollbackRequest {
        RollbackRequest {
            idempotency_key: key.to_string(),
            target_key: target_key.to_string(),
            proposal_id: proposal_id.to_string(),
            approval_id: Some(approval_id.to_string()),
            caller_owner: OWNER.to_string(),
            live_generation: GEN_B.to_string(),
            live_hash: HASH_B.to_string(),
            candidate_generation: GEN_A.to_string(),
            candidate_hash: HASH_A.to_string(),
            drain_deadline_ms: Some(5_000),
        }
    }

    /// Register a rollback proposal (based on live gen-B) and approve it,
    /// returning (proposal id, credential id).
    fn seed_rollback_grant(
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
    ) -> (String, String) {
        let p = proposals
            .create(new_proposal_id(), input_on(GEN_B, HASH_B), 1)
            .expect("register rollback proposal");
        let a = approvals
            .approve(&p, None, 1, 600_000)
            .expect("approve rollback");
        (p.id, a.approval_id)
    }

    fn ok_executor() -> impl FnOnce(&ConfigProposal) -> Result<RollbackExecution, String> {
        |_| {
            Ok(RollbackExecution {
                generation_id: GEN_A.to_string(),
                os_applied: true,
                capabilities_validated: true,
            })
        }
    }

    /// Full chain: apply -> rollback -> check the receipt trail and the
    /// report's three truths item by item.
    #[test]
    fn full_roundtrip_restores_from_receipt() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        let report = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb", &target_key, &pid, &aid),
            2,
            ok_executor(),
        )
        .expect("rollback succeeds");

        // Receipt: terminal Applied, artifact generation = candidate (the
        // restoration surface is honest)
        assert_eq!(report.receipt.status, ApplyStatus::Applied);
        assert_eq!(report.receipt.generation_or_empty(), GEN_A);
        assert!(report.receipt.os_applied);

        // Drain compensation plan: retire gen-B (pre-rollback live),
        // readmit gen-A (candidate)
        let drain = report
            .drain
            .as_ref()
            .expect("Applied must carry a drain plan");
        assert_eq!(drain.retired_generation, GEN_B);
        assert_eq!(drain.readmitted_generation, GEN_A);
        assert_eq!(drain.deadline_ms, Some(5_000));
        assert_eq!(drain.note, "This plan is handed to DrainController::open_update for execution -- this face does not touch the session ledger (RIL-023 wiring belongs to the control plane)");

        // Connection truth: pinned to gen-B (pre-rollback live), statement is
        // fixed text
        let truth = report
            .connections
            .as_ref()
            .expect("Applied must carry connection truth");
        assert_eq!(truth.pinned_generation, GEN_B);
        assert_eq!(truth.statement, CONNECTION_TRUTH_STATEMENT);

        // Reconciliation trail: the rollback enters the same ledger -- live
        // gen-A closes it
        let reconcile = ledger.reconcile(GEN_A);
        assert!(reconcile.agrees);
        assert_eq!(
            reconcile.applied_count, 2,
            "original apply + rollback both on the books"
        );
    }

    /// Acceptance "external config changes are not blindly overwritten":
    /// rollback is explicitly rejected after live moved, the executor is not
    /// reached and the receipt ledger is unchanged -- after a rebase (new
    /// proposal on the new live state), a fresh decision can be made.
    #[test]
    fn external_change_blocks_blind_overwrite() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        // Out-of-band change: live gen-B -> gen-C (manual edit / subscription
        // refresh / later apply)
        let mut req = rollback_request("k-rb", &target_key, &pid, &aid);
        req.live_generation = "gen-c".to_string();
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_LIVE_MOVED);
        assert_eq!(ledger.len(), 1, "rejection registers no rollback receipt");

        // Rebase: a new proposal on the new live gen-C goes through regular
        // apply (not this rollback face) -- the old wish to roll back to
        // gen-A is explicitly interrupted and the out-of-band change is not
        // erased
        assert_eq!(
            ledger.receipt(&target_key).map(|r| r.generation_or_empty()),
            Some(GEN_B)
        );
    }

    /// Acceptance "restore candidate by receipt": candidate generation/digest
    /// is compared verbatim with the receipt's pre-flight identity; any
    /// mismatch yields `rollback.candidate.mismatch`.
    #[test]
    fn candidate_must_match_receipt_base() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        // Candidate generation mismatch (impersonated restoration)
        let mut req = rollback_request("k-rb", &target_key, &pid, &aid);
        req.candidate_generation = "gen-x".to_string();
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_CANDIDATE_MISMATCH);

        // Candidate digest mismatch
        let mut req = rollback_request("k-rb", &target_key, &pid, &aid);
        req.candidate_hash = "hash-x".to_string();
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_CANDIDATE_MISMATCH);
        assert_eq!(ledger.len(), 1);
    }

    /// Target receipt verdict: unknown -> not_applied -> foreign; rejected
    /// paths never reach the executor.
    #[test]
    fn target_resolution_guards() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        // Unknown target
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb", "k-missing", &pid, &aid),
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_TARGET_UNKNOWN);

        // A failed apply has nothing to roll back
        let fp = proposals
            .create(new_proposal_id(), input_on(GEN_A, HASH_A), 1)
            .expect("register failed proposal");
        let fa = approvals.approve(&fp, None, 1, 600_000).expect("approve");
        ledger
            .execute(
                &mut proposals,
                &mut approvals,
                ApplyRequest {
                    idempotency_key: "k-fail".to_string(),
                    proposal_id: fp.id,
                    approval_id: Some(fa.approval_id),
                    caller_owner: OWNER.to_string(),
                    live_generation: GEN_A.to_string(),
                    live_hash: HASH_A.to_string(),
                },
                1,
                |_| Err("failure".to_string()),
            )
            .expect("failure is also registered as a receipt");
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb", "k-fail", &pid, &aid),
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_TARGET_NOT_APPLIED);

        // Another user's target
        let mut req = rollback_request("k-rb", &target_key, &pid, &aid);
        req.caller_owner = "cli:other".to_string();
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_TARGET_FOREIGN);
    }

    /// Permission re-verification: the original apply credential is bound to
    /// the original proposal (stale digest mismatch for the rollback
    /// proposal); no credential yields approval.required -- rollback needs a
    /// new proposal + a new credential.
    #[test]
    fn reverify_requires_fresh_authorization() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");

        // Retrieve the original apply credential id -- present it for the
        // rollback proposal: the digest mismatches first (stale, the
        // credential is bound to the original proposal) -- the old credential
        // being unusable on the rollback chain is the flip side of successful
        // re-verification
        let original = ledger
            .receipt(&target_key)
            .expect("original receipt present")
            .clone();
        let (pid, _aid) = seed_rollback_grant(&mut proposals, &mut approvals);
        let mut req = rollback_request("k-rb", &target_key, &pid, &original.approval_id);
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req.clone(),
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(
            err.code(),
            "approval.stale",
            "original credential bound to the original proposal, digest mismatch for the rollback proposal"
        );

        // None credential
        req.approval_id = None;
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.required");
        assert_eq!(ledger.len(), 1, "rejection registers no rollback receipt");
    }

    /// Acceptance "crash / partial-failure reporting is explicit": executor
    /// failure / OS not fully landed / capability not attested are all failure
    /// terminal states -- the old live surface stays valid, and the report has
    /// no compensation plan and no connection truth (there is no restoration
    /// to claim); retries collect the same failure receipt without replaying.
    #[test]
    fn partial_failures_report_clearly_and_replay() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");

        // Executor failure
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);
        let mut calls = 0usize;
        let report = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb-fail", &target_key, &pid, &aid),
            2,
            |p| {
                calls += 1;
                let _ = p;
                Err("OS route compensation rejected".to_string())
            },
        )
        .expect("failure also returns a report");
        assert_eq!(report.receipt.status, ApplyStatus::Failed);
        assert_eq!(report.receipt.status.code(), "apply.execute.failed");
        assert_eq!(
            report.receipt.failure_reason.as_deref(),
            Some("OS route compensation rejected")
        );
        assert!(report.drain.is_none(), "no compensation plan on failure");
        assert!(
            report.connections.is_none(),
            "no connection truth on failure -- live unchanged"
        );
        assert!(ledger.reconcile(GEN_B).agrees, "live is still gen-B");
        assert_eq!(calls, 1);

        // Retry: same key and identity collect the same failure receipt, no
        // replay (even though the credential was consumed, the receipt is
        // still collected)
        let replay = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb-fail", &target_key, &pid, &aid),
            3,
            ok_executor(),
        )
        .expect("retry collects the failure report");
        assert_eq!(replay.receipt.status, ApplyStatus::Failed);
        assert_eq!(
            replay.receipt.executed_ms, 2,
            "receipt keeps original terminal time"
        );
        assert!(replay.drain.is_none() && replay.connections.is_none());
        assert_eq!(
            calls, 1,
            "failed rollback retry does not replay the executor"
        );
    }

    /// Capability-attestation contract: executor artifacts without capability
    /// re-validation attestation are recorded as failure (no Applied receipt
    /// — no impersonation of validation).
    #[test]
    fn capability_unattested_refuses_applied() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        let report = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb-nocap", &target_key, &pid, &aid),
            2,
            |_| {
                Ok(RollbackExecution {
                    generation_id: GEN_A.to_string(),
                    os_applied: true,
                    capabilities_validated: false,
                })
            },
        )
        .expect("report returned");
        assert_eq!(report.receipt.status, ApplyStatus::Failed);
        assert!(
            report
                .receipt
                .failure_reason
                .as_deref()
                .unwrap_or_default()
                .contains("capability re-validation"),
            "failure reason names capability attestation"
        );
        assert!(
            report.receipt.generation.is_none(),
            "unvalidated artifact must not be recorded"
        );
        assert!(report.connections.is_none());
    }

    /// Idempotent rollback retries and rollback of a rollback: same key and
    /// identity collect the same report; the rollback's own receipt can in
    /// turn be the target of another rollback (complete reconciliation chain).
    #[test]
    fn rollback_replay_and_rollback_of_rollback() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let target_key = seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        let first = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            rollback_request("k-rb", &target_key, &pid, &aid),
            2,
            ok_executor(),
        )
        .expect("first rollback");

        // Retry: same key and identity -- even with the proposal expired or
        // cancelled, the same report is collected
        proposals
            .cancel(&pid, OWNER, 3)
            .expect("cancel rollback proposal");
        let mut retry_req = rollback_request("k-rb", &target_key, &pid, &aid);
        retry_req.live_hash = HASH_B.to_string();
        let replay = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            retry_req,
            4,
            ok_executor(),
        )
        .expect("retry collects the report");
        assert_eq!(replay, first, "retry report identical field by field");
        assert_eq!(ledger.len(), 2);

        // Rollback of the rollback: targeting the rollback receipt (live gen-A
        // -> back to gen-B)
        let (pid2, aid2) = seed_rollback_grant_on(&mut proposals, &mut approvals, GEN_A, HASH_A);
        let mut back_req = rollback_request("k-rb2", "k-rb", &pid2, &aid2);
        back_req.live_generation = GEN_A.to_string();
        back_req.live_hash = HASH_A.to_string();
        back_req.candidate_generation = GEN_B.to_string();
        back_req.candidate_hash = HASH_B.to_string();
        let back = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            back_req,
            5,
            |_| {
                Ok(RollbackExecution {
                    generation_id: GEN_B.to_string(),
                    os_applied: true,
                    capabilities_validated: true,
                })
            },
        )
        .expect("rollback of the rollback");
        assert_eq!(back.receipt.generation_or_empty(), GEN_B);
        let truth = back.connections.as_ref().expect("connection truth");
        assert_eq!(
            truth.pinned_generation, GEN_A,
            "existing sessions pinned to pre-rollback live"
        );
        assert!(ledger.reconcile(GEN_B).agrees);
    }

    /// Input surface and ordering: invalid input takes precedence (before
    /// target resolution); target/candidate fields are subject to the same
    /// label discipline.
    #[test]
    fn input_validation_precedes_target_resolution() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        seed_apply(&mut ledger, &mut proposals, &mut approvals, "k-orig");
        let (pid, aid) = seed_rollback_grant(&mut proposals, &mut approvals);

        // Empty key (even if the target is unknown too -- input comes first)
        let mut req = rollback_request("", "k-missing", &pid, &aid);
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req.clone(),
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_INPUT_INVALID);

        // Candidate generation with control characters / overlong
        req.idempotency_key = "k-rb".to_string();
        req.candidate_generation = "bad\u{7}gen".to_string();
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req.clone(),
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_INPUT_INVALID);
        req.candidate_generation = "g".repeat(APPLY_LABEL_MAX_CHARS + 1);
        let err = rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            req,
            2,
            ok_executor(),
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_ROLLBACK_INPUT_INVALID);
        assert_eq!(ledger.len(), 1, "rejection registers nothing");
    }

    /// Register and approve a rollback proposal on a given live surface (used
    /// by rollback-of-rollback).
    fn seed_rollback_grant_on(
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
        gen: &str,
        hash: &str,
    ) -> (String, String) {
        let p = proposals
            .create(new_proposal_id(), input_on(gen, hash), 2)
            .expect("register proposal");
        let a = approvals.approve(&p, None, 2, 600_000).expect("approve");
        (p.id, a.approval_id)
    }
}
