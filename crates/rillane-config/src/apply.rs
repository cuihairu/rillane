//! Apply ledger (RIL-076): the concurrency and idempotency pure face of
//! apply -- pre-flight version checks, idempotency key, `ApplyReceipt`.
//!
//! Structured mapping of the three acceptances:
//!
//! 1. **Old proposal returns conflict after manual change** -- pre-flight
//!    version check: apply compares the caller-reported `live_generation` +
//!    `live_hash` against the proposal's registered `base_generation` /
//!    `base_hash`. Any out-of-band write moves the live surface: generation
//!    has advanced answers `apply.base.conflict` (subscription refresh /
//!    another apply superseded); same-generation content drift (in-place
//!    manual edit) answers `apply.hash.conflict`. After a conflict, the old
//!    proposal is not automatically rebased -- you must re-propose (new
//!    proposal based on the new live surface) and seek approval again.
//! 2. **Client timeout retries execute only once** -- idempotency key
//!    ledger: the **result (including failure)** of the first execution is
//!    recorded as `ApplyReceipt`; retries with the same key and identity
//!    (owner + proposal_id + approval_id all identical) no longer reach the
//!    executor and return the registered receipt verbatim
//!    ([`ApplyResult::Replayed`]). Same key with a different identity means
//!    the key was hijacked -- explicit `apply.key.mismatch`; to execute
//!    again you must use a new key (new keys go through the full validation
//!    chain). Receipt lookup precedes all state surfaces: proposal
//!    cancellation / expiration / pruning afterwards does not affect the
//!    retry receiving its receipt.
//! 3. **Disk / OS / generation state is reconcilable** -- receipt trail
//!    reconciliation [`ApplyLedger::reconcile`]: compare the latest Applied
//!    artifact generation in the receipt trail against the caller's live
//!    generation; agreement yields `agrees`; divergence reports both sides.
//!    Disk directory / journal reconciliation belongs to RIL-019
//!    `PublishCoordinator::reconcile()`, and the control plane wires the
//!    two sides together under RIL-079/081 -- this module contracts "execution
//!    artifact = live" as the reconciliation line.
//!
//! **Single-entry [`ApplyLedger::execute`] ordering contract**:
//! `apply.input.invalid` -> `approval.required` (None credential -- the
//! stable code constant is frozen in the approval module) -> idempotency
//! key verdict (Replayed / `apply.key.mismatch`) -> `apply.capacity`
//! (reject when full without consuming a credential) -> proposal guard
//! (`proposal.unknown/foreign/expired` pass-through) -> pre-flight version
//! check (`apply.base.conflict` / `apply.hash.conflict`) -> credential
//! consumption (`approval.*` pass-through; consumption happens before
//! execution -- so that the same credential cannot be presented twice
//! between the check and the execution; failed checks are not consumed) ->
//! executor (both success and failure are recorded as terminal receipts;
//! executor malfunction with an illegal artifact label is also recorded
//! as failure).
//!
//! **Boundary**: the executor is injected by the caller (this layer has
//! zero IO and zero threads -- OS surface / disk surface / runtime surface
//! landing belongs to the executor side); execution failure is terminal --
//! the idempotency key records a failure receipt, retries must not replay
//! a half-executed OS operation, and after a fix you must use a new key
//! and obtain new approval (the credential for the failure path is
//! consumed). Error body and failure reason must not carry sensitive
//! values -- caller discipline (the preview surface has already redacted
//! per this discipline; this module only records and does not process).

use std::collections::HashMap;

use crate::approval::{ApprovalAuthority, ApprovalError, CODE_APPROVAL_REQUIRED};
use crate::proposal::{ConfigProposal, ProposalStore};

/// Stable reason code: invalid idempotency key / label input (empty,
/// overlong, control characters).
pub const CODE_APPLY_INPUT_INVALID: &str = "apply.input.invalid";
/// Stable reason code: idempotency key used by a **different identity** --
/// key hijacking is explicitly rejected.
pub const CODE_APPLY_KEY_MISMATCH: &str = "apply.key.mismatch";
/// Stable reason code: receipt ledger is full ([`APPLY_RECEIPT_CAP`]) and not
/// swept -- existing receipts are never evicted (eviction would breach the
/// replay defense).
pub const CODE_APPLY_CAPACITY: &str = "apply.capacity";
/// Stable reason code: generation pre-flight mismatch -- live generation has
/// advanced (manual change / subscription refresh / another apply), while the
/// old proposal was based on the old generation: conflict.
pub const CODE_APPLY_BASE_CONFLICT: &str = "apply.base.conflict";
/// Stable reason code: content pre-flight mismatch -- same-generation content
/// drift (in-place manual edit).
pub const CODE_APPLY_HASH_CONFLICT: &str = "apply.hash.conflict";
/// Stable reason code: executor failure (OS / disk / runtime landing failure
/// or illegal artifact label) -- the old live surface stays valid, and the
/// failure is recorded as a terminal receipt.
pub const CODE_APPLY_EXECUTE_FAILED: &str = "apply.execute.failed";

/// Receipt ledger hard cap: reject new applies explicitly when full; retries
/// (same key) are unaffected.
pub const APPLY_RECEIPT_CAP: usize = 64;
/// Idempotency key / label field character cap (same discipline as the
/// proposal / approval faces).
pub const APPLY_LABEL_MAX_CHARS: usize = 128;

/// Successful executor artifact (minimal receipt material for the OS /
/// generation reconciliation surfaces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Artifact generation identity (self-reported by the executor -- the
    /// ledger uses it to reconcile the receipt trail against live)
    pub generation_id: String,
    /// Whether all OS-side side effects landed (routes / devices / DNS
    /// listeners etc. -- the side_effects advertised by the preview surface
    /// are realized here; false = partially landed, recorded as failure)
    pub os_applied: bool,
}

/// Apply terminal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyStatus {
    /// Applied (executor succeeded and artifact label is valid)
    Applied,
    /// Failed (executor Err / invalid artifact label) -- terminal, retries
    /// must not replay
    Failed,
}

impl ApplyStatus {
    /// Stable status code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            ApplyStatus::Applied => "apply.applied",
            ApplyStatus::Failed => CODE_APPLY_EXECUTE_FAILED,
        }
    }
}

/// Terminal receipt for one apply (uniquely bound to an idempotency key;
/// both success and failure are recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReceipt {
    /// Monotonic sequence within the ledger (for reconciliation ordering --
    /// HashMap is unordered, the trail uses seq to define "most recent")
    pub seq: u64,
    /// Idempotency key (supplied by the client; retries must use the exact key)
    pub idempotency_key: String,
    /// Initiator (verified the same way as the proposal owner)
    pub owner: String,
    /// Target proposal
    pub proposal_id: String,
    /// Consumed authorization credential (one of the three identity elements)
    pub approval_id: String,
    /// Pre-flight generation registered by the proposal (conflict
    /// reconciliation surface)
    pub base_generation: String,
    /// Pre-flight content digest registered by the proposal
    pub base_hash: String,
    /// Terminal state
    pub status: ApplyStatus,
    /// Artifact generation (present when Applied)
    pub generation: Option<String>,
    /// Whether all OS-side effects landed (executor-reported when Applied;
    /// false when Failed)
    pub os_applied: bool,
    /// Failure reason (present when Failed; no sensitive values -- caller
    /// discipline)
    pub failure_reason: Option<String>,
    /// Time the terminal state was registered (epoch milliseconds, caller's
    /// clock)
    pub executed_ms: u64,
}

impl ApplyReceipt {
    /// Artifact generation or empty string (convenience read for
    /// reconciliation -- Failed has no artifact)
    pub fn generation_or_empty(&self) -> &str {
        self.generation.as_deref().unwrap_or_default()
    }
}

/// Result of one execute round: distinguishes "the executor was reached this
/// time" from "an idempotent retry collected the receipt" -- receipt content
/// is identical in both; `Replayed` guarantees the executor was not reached
/// again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyResult {
    /// This execution (both outcomes -- see receipt status)
    Executed(ApplyReceipt),
    /// Idempotent retry: same key and identity hit a registered receipt, and
    /// the executor was not reached
    Replayed(ApplyReceipt),
}

/// Apply request (caller reports the live surface -- the ledger holds no IO
/// and cannot self-attest to live state; the report is an accepted
/// responsibility; [`ApplyLedger::reconcile`] checks report consistency).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    /// Idempotency key (retries must use the exact key; same key with a
    /// different identity = hijacking)
    pub idempotency_key: String,
    /// Target proposal id
    pub proposal_id: String,
    /// Authorization credential id; None = read-only by default, write paths
    /// reject outright (`approval.required`)
    pub approval_id: Option<String>,
    /// Caller owner (verified the same way as the proposal owner)
    pub caller_owner: String,
    /// Caller's live generation identity (pre-flight version check baseline)
    pub live_generation: String,
    /// Caller's live content digest (manual-change detection baseline)
    pub live_hash: String,
}

/// Apply ledger error (wording may evolve, `code()` stays constant).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// Invalid idempotency key / label
    #[error("{CODE_APPLY_INPUT_INVALID}: invalid input field: {field}")]
    InputInvalid {
        /// Human-readable field name (stable literal)
        field: &'static str,
    },
    /// No credential presented (read-only by default -- the code constant is
    /// frozen in the approval module)
    #[error("{CODE_APPROVAL_REQUIRED}: write operations require an authorization credential -- read-only by default, no credential means no write permission")]
    Required,
    /// Idempotency key used by a different identity
    #[error("{CODE_APPLY_KEY_MISMATCH}: idempotency key is already bound to another identity (any of owner/proposal/approval differs)")]
    KeyMismatch,
    /// Receipt ledger is full
    #[error("{CODE_APPLY_CAPACITY}: apply receipt ledger is full and unswept -- retries are unaffected; prune before a new apply")]
    Capacity,
    /// Proposal guard rejection (proposal.* pass-through)
    #[error("proposal guard rejected: {0}")]
    Proposal(&'static str),
    /// Generation pre-flight mismatch
    #[error("{CODE_APPLY_BASE_CONFLICT}: live generation has moved -- the old proposal is based on the old generation; re-propose (a manual change triggers this conflict)")]
    BaseConflict,
    /// Content pre-flight mismatch
    #[error(
        "{CODE_APPLY_HASH_CONFLICT}: content has drifted within the same generation (in-place manual edit) -- the old proposal is void; re-propose"
    )]
    HashConflict,
    /// Credential check / consumption failure (approval.* pass-through)
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    /// Executor failure
    #[error("{CODE_APPLY_EXECUTE_FAILED}: executor failed (the old live surface remains valid): {reason}")]
    ExecutionFailed {
        /// Human-readable reason (no sensitive values -- caller discipline)
        reason: String,
    },
}

impl ApplyError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            ApplyError::InputInvalid { .. } => CODE_APPLY_INPUT_INVALID,
            ApplyError::Required => CODE_APPROVAL_REQUIRED,
            ApplyError::KeyMismatch => CODE_APPLY_KEY_MISMATCH,
            ApplyError::Capacity => CODE_APPLY_CAPACITY,
            ApplyError::Proposal(code) => code,
            ApplyError::BaseConflict => CODE_APPLY_BASE_CONFLICT,
            ApplyError::HashConflict => CODE_APPLY_HASH_CONFLICT,
            ApplyError::Approval(err) => err.code(),
            ApplyError::ExecutionFailed { .. } => CODE_APPLY_EXECUTE_FAILED,
        }
    }
}

/// Reconciliation report (pure face of the "disk / OS / generation state is
/// reconcilable" acceptance): latest Applied artifact generation in the
/// receipt trail vs. the caller's live generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReconcile {
    /// Caller-reported live generation
    pub live_generation: String,
    /// Latest Applied artifact generation in the trail (None = no apply
    /// history)
    pub last_applied_generation: Option<String>,
    /// Whether the two surfaces close (None apply history does not count as
    /// agreement -- first-boot assembly is self-attested by the RIL-019
    /// publish coordinator and outside this face's reconciliation scope)
    pub agrees: bool,
    /// Number of Applied receipts on the trail
    pub applied_count: usize,
    /// Number of Failed receipts on the trail
    pub failed_count: usize,
}

/// Apply ledger (RIL-076 pure face): single-point orchestration of proposal
/// store + authorization authority + receipt ledger. Holding both avoids
/// borrow entanglement in the single `execute` entry; the control plane
/// mutably borrows each volume as needed (`proposals_mut` / `approvals_mut`)
/// for pre-steps like proposal registration and approval.
#[derive(Default)]
pub struct ApplyLedger {
    /// Receipt ledger: idempotency key -> terminal receipt (including
    /// failures -- failures also occupy the key, preventing replay of
    /// half-done OS operations)
    receipts: HashMap<String, ApplyReceipt>,
    /// Monotonic sequence (reconciliation ordering)
    next_seq: u64,
}

impl ApplyLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current receipt count (including failed receipts -- the retry defense
    /// depends on them being on the books).
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    /// Look up a receipt by idempotency key (control-plane query port).
    pub fn receipt(&self, idempotency_key: &str) -> Option<&ApplyReceipt> {
        self.receipts.get(idempotency_key)
    }

    /// All receipts (audit read-only port -- seq-descending snapshot: the
    /// receipt trail is "most recent first"; HashMap is unordered, this
    /// method defines the stable order for the audit surface).
    pub fn receipts(&self) -> Vec<&ApplyReceipt> {
        let mut all: Vec<&ApplyReceipt> = self.receipts.values().collect();
        all.sort_by_key(|r| std::cmp::Reverse(r.seq));
        all
    }

    /// Sweep receipts older than the window (explicit reclamation -- never
    /// evict automatically: the "execute once" guarantee holds only while
    /// the receipt is on the books). Returns the number reclaimed.
    pub fn prune_older_than(&mut self, now_ms: u64, older_than_ms: u64) -> usize {
        let before = self.receipts.len();
        self.receipts
            .retain(|_, r| now_ms < r.executed_ms.saturating_add(older_than_ms));
        before - self.receipts.len()
    }

    /// Single-entry apply (ordering contract in the module docs). The
    /// executor is injected by the caller: it receives the proposal itself
    /// (the patch has passed the guard and pre-flight checks), and returns
    /// the artifact generation + OS landing surface; Err means terminal
    /// failure.
    pub fn execute<F>(
        &mut self,
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
        request: ApplyRequest,
        now_ms: u64,
        executor: F,
    ) -> Result<ApplyResult, ApplyError>
    where
        F: FnOnce(&ConfigProposal) -> Result<ExecutionOutcome, String>,
    {
        // -- 1 Input surface (label discipline as in the proposal / approval
        //    modules) --
        validate_label(&request.idempotency_key).map_err(|_| ApplyError::InputInvalid {
            field: "idempotency_key",
        })?;
        validate_label(&request.caller_owner).map_err(|_| ApplyError::InputInvalid {
            field: "caller_owner",
        })?;
        validate_label(&request.live_generation).map_err(|_| ApplyError::InputInvalid {
            field: "live_generation",
        })?;
        validate_label(&request.live_hash)
            .map_err(|_| ApplyError::InputInvalid { field: "live_hash" })?;
        let approval_id = request.approval_id.as_deref().ok_or(ApplyError::Required)?;
        validate_label(approval_id).map_err(|_| ApplyError::InputInvalid {
            field: "approval_id",
        })?;

        // -- 2 Idempotency key verdict (precedes all state surfaces: proposal
        //    cancellation / expiration / pruning afterwards does not affect
        //    the retry receiving its receipt -- the retry window does not
        //    depend on the proposal staying on the books) --
        if let Some(seen) = self.receipts.get(&request.idempotency_key) {
            if seen.owner == request.caller_owner
                && seen.proposal_id == request.proposal_id
                && seen.approval_id == approval_id
            {
                return Ok(ApplyResult::Replayed(seen.clone()));
            }
            return Err(ApplyError::KeyMismatch);
        }

        // -- 3 Capacity (precedes consumption and execution -- when full, no
        //    credential is burned; retries are unaffected) --
        if self.receipts.len() >= APPLY_RECEIPT_CAP {
            return Err(ApplyError::Capacity);
        }

        // -- 4 Proposal guard (unknown -> foreign -> expired pass-through) --
        let proposal = proposals
            .peek(&request.proposal_id, &request.caller_owner, now_ms)
            .map_err(ApplyError::Proposal)?;

        // -- 5 Pre-flight version check (manual-change conflict surface;
        //    generation takes precedence over content -- generation advance
        //    is the coarse fact, content drift is the fine-grained one within
        //    a generation) --
        if request.live_generation != proposal.base_generation {
            return Err(ApplyError::BaseConflict);
        }
        if request.live_hash != proposal.base_hash {
            return Err(ApplyError::HashConflict);
        }

        // -- 6 Credential consumption (one-shot -- request scope is the whole
        //    proposal scope; failed checks are not consumed; consumption
        //    happens before execution to prevent the same credential being
        //    presented twice between the check and the execution) --
        approvals
            .consume(
                approval_id,
                proposal,
                &request.caller_owner,
                now_ms,
                &proposal.scope,
            )
            .map_err(ApplyError::Approval)?;

        // -- 7 Executor (both outcomes are recorded as terminal state -- a
        //    failure receipt also occupies the key, preventing replay of a
        //    half-done OS operation) --
        let seq = self.next_seq;
        self.next_seq += 1;
        let receipt = match executor(proposal) {
            Ok(outcome) => {
                if validate_label(&outcome.generation_id).is_err() {
                    ApplyReceipt {
                        seq,
                        status: ApplyStatus::Failed,
                        failure_reason: Some(
                            "executor artifact generation label is illegal (empty / overlong / control characters)".to_string(),
                        ),
                        ..base_receipt(seq, &request, approval_id, proposal, now_ms)
                    }
                } else if !outcome.os_applied {
                    ApplyReceipt {
                        seq,
                        status: ApplyStatus::Failed,
                        failure_reason: Some(
                            "executor did not land all OS-side effects".to_string(),
                        ),
                        ..base_receipt(seq, &request, approval_id, proposal, now_ms)
                    }
                } else {
                    ApplyReceipt {
                        seq,
                        status: ApplyStatus::Applied,
                        generation: Some(outcome.generation_id),
                        os_applied: true,
                        failure_reason: None,
                        ..base_receipt(seq, &request, approval_id, proposal, now_ms)
                    }
                }
            }
            Err(reason) => ApplyReceipt {
                seq,
                status: ApplyStatus::Failed,
                failure_reason: Some(reason),
                os_applied: false,
                generation: None,
                ..base_receipt(seq, &request, approval_id, proposal, now_ms)
            },
        };
        self.receipts
            .insert(request.idempotency_key.clone(), receipt.clone());
        Ok(ApplyResult::Executed(receipt))
    }

    /// Reconcile (acceptance "disk / OS / generation state is reconcilable"):
    /// compare the latest Applied artifact generation in the receipt trail
    /// against the caller's live state.
    pub fn reconcile(&self, live_generation: &str) -> ApplyReconcile {
        let mut last: Option<&ApplyReceipt> = None;
        let mut applied_count = 0;
        let mut failed_count = 0;
        for receipt in self.receipts.values() {
            match receipt.status {
                ApplyStatus::Applied => {
                    applied_count += 1;
                    if last.is_none_or(|seen| receipt.seq > seen.seq) {
                        last = Some(receipt);
                    }
                }
                ApplyStatus::Failed => failed_count += 1,
            }
        }
        let last_applied = last.map(|r| r.generation.clone().unwrap_or_default());
        ApplyReconcile {
            live_generation: live_generation.to_string(),
            agrees: last_applied.as_deref() == Some(live_generation),
            last_applied_generation: last_applied,
            applied_count,
            failed_count,
        }
    }
}

/// Shared base for receipt common fields (used by both outcome branches).
fn base_receipt(
    seq: u64,
    request: &ApplyRequest,
    approval_id: &str,
    proposal: &ConfigProposal,
    now_ms: u64,
) -> ApplyReceipt {
    ApplyReceipt {
        seq,
        idempotency_key: request.idempotency_key.clone(),
        owner: request.caller_owner.clone(),
        proposal_id: request.proposal_id.clone(),
        approval_id: approval_id.to_string(),
        base_generation: proposal.base_generation.clone(),
        base_hash: proposal.base_hash.clone(),
        status: ApplyStatus::Applied,
        generation: None,
        os_applied: false,
        failure_reason: None,
        executed_ms: now_ms,
    }
}

/// Label discipline (same as the proposal / approval faces): non-empty, within
/// the limit, no control characters.
fn validate_label(field: &str) -> Result<(), &'static str> {
    if field.is_empty() || field.chars().count() > APPLY_LABEL_MAX_CHARS {
        return Err(CODE_APPLY_INPUT_INVALID);
    }
    if field.chars().any(char::is_control) {
        return Err(CODE_APPLY_INPUT_INVALID);
    }
    Ok(())
}

#[cfg(test)]
mod apply_tests {
    use super::*;
    use crate::approval::ProposalApproval;
    use crate::patch::JsonMergePatch;
    use crate::proposal::{
        new_proposal_id, ProposalInput, CODE_PROPOSAL_FOREIGN, CODE_PROPOSAL_UNKNOWN,
    };

    const OWNER: &str = "cli:local";
    const GEN_1: &str = "gen-a";
    const GEN_2: &str = "gen-b";
    const HASH_1: &str = "hash-a";
    const HASH_2: &str = "hash-b";

    fn proposal_input() -> ProposalInput {
        ProposalInput {
            base_generation: GEN_1.to_string(),
            base_hash: HASH_1.to_string(),
            owner: OWNER.to_string(),
            scope: vec!["routing".to_string()],
            patch: JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}})),
            ttl_ms: 60_000,
        }
    }

    /// Register a proposal and explicitly approve it, returning (proposal id,
    /// credential id).
    fn seeded(
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
    ) -> (String, String) {
        let p = proposals
            .create(new_proposal_id(), proposal_input(), 0)
            .expect("register proposal");
        let a: ProposalApproval = approvals.approve(&p, None, 0, 60_000).expect("approve");
        (p.id, a.approval_id)
    }

    fn request(key: &str, proposal_id: &str, approval_id: &str) -> ApplyRequest {
        ApplyRequest {
            idempotency_key: key.to_string(),
            proposal_id: proposal_id.to_string(),
            approval_id: Some(approval_id.to_string()),
            caller_owner: OWNER.to_string(),
            live_generation: GEN_1.to_string(),
            live_hash: HASH_1.to_string(),
        }
    }

    fn ok_executor(
        generation: &str,
    ) -> impl FnOnce(&ConfigProposal) -> Result<ExecutionOutcome, String> + '_ {
        move |_| {
            Ok(ExecutionOutcome {
                generation_id: generation.to_string(),
                os_applied: true,
            })
        }
    }

    /// Input surface and read-only default: no credential yields
    /// `approval.required`; invalid input takes precedence.
    #[test]
    fn requires_approval_and_valid_input() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, _) = seeded(&mut proposals, &mut approvals);

        // None credential: write path rejects outright (code frozen in the
        // approval module)
        let mut req = request("k1", &pid, "unused");
        req.approval_id = None;
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                req.clone(),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPROVAL_REQUIRED);

        // Empty key / overlong key / key with control characters
        for bad in ["", &"x".repeat(APPLY_LABEL_MAX_CHARS + 1), "bad\u{7}key"] {
            req.idempotency_key = bad.to_string();
            let err = ledger
                .execute(
                    &mut proposals,
                    &mut approvals,
                    req.clone(),
                    1,
                    ok_executor(GEN_2),
                )
                .unwrap_err();
            assert_eq!(
                err.code(),
                CODE_APPLY_INPUT_INVALID,
                "key {bad:?} must be rejected"
            );
        }
        assert!(ledger.is_empty(), "invalid input leaves no receipt");
    }

    /// Acceptance "old proposal returns conflict after manual change":
    /// generation advance / same-generation content drift have separate
    /// stable codes; conflicts burn no credential and do not reach the
    /// executor.
    #[test]
    fn manual_move_conflicts_old_proposal() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        // Manual change: generation advanced (subscription refresh / another
        // apply / out-of-band publish)
        let mut req = request("k-move", &pid, &aid);
        req.live_generation = GEN_2.to_string();
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                req.clone(),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_BASE_CONFLICT);

        // Manual change: in-place edit within the same generation (content
        // drift)
        req.live_generation = GEN_1.to_string();
        req.live_hash = HASH_2.to_string();
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                req.clone(),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_HASH_CONFLICT);

        // Conflict burns no credential: after correcting back to the live
        // baseline, the original credential can still be consumed
        assert!(approvals
            .consume(
                &aid,
                proposals.peek(&pid, OWNER, 1).unwrap(),
                OWNER,
                1,
                &["routing".to_string()]
            )
            .is_ok());
        assert!(ledger.is_empty());
    }

    /// Acceptance "client timeout retry executes only once": retries with the
    /// same key receive the same receipt and the executor is reached exactly
    /// once; even if the proposal is cancelled afterwards, retries still
    /// collect the receipt (retry does not depend on the proposal staying
    /// registered).
    #[test]
    fn timeout_retry_executes_once() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        let mut calls = 0usize;
        let first = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-retry", &pid, &aid),
                1,
                |p| {
                    calls += 1;
                    assert_eq!(
                        p.scope,
                        &["routing".to_string()],
                        "executor receives guarded proposal"
                    );
                    Ok(ExecutionOutcome {
                        generation_id: GEN_2.to_string(),
                        os_applied: true,
                    })
                },
            )
            .expect("first execution");
        let ApplyResult::Executed(receipt) = &first else {
            panic!("expected Executed on first call");
        };
        assert_eq!(receipt.status, ApplyStatus::Applied);
        assert_eq!(receipt.generation_or_empty(), GEN_2);
        assert!(receipt.os_applied);
        assert_eq!(calls, 1, "executor reached exactly once");

        // Timeout retry: same key and identity -> Replayed, executor not
        // reached again
        let replay = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-retry", &pid, &aid),
                2,
                ok_executor(GEN_2),
            )
            .expect("retry should collect the receipt");
        let ApplyResult::Replayed(replayed) = &replay else {
            panic!("expected Replayed on retry");
        };
        assert_eq!(replayed, receipt, "receipts identical field by field");
        assert_eq!(
            replayed.executed_ms, 1,
            "receipt keeps original terminal time"
        );
        assert_eq!(calls, 1, "retry does not reach the executor");

        // Proposal cancelled afterwards: retry still collects the receipt
        // (verdict precedes state surfaces)
        proposals.cancel(&pid, OWNER, 3).expect("cancel");
        let replay = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-retry", &pid, &aid),
                4,
                ok_executor(GEN_2),
            )
            .expect("retry after cancellation still collects the receipt");
        assert!(matches!(replay, ApplyResult::Replayed(_)));
        assert_eq!(calls, 1);
    }

    /// Key hijacking defense: same key with a different proposal / credential /
    /// owner always yields `apply.key.mismatch`.
    #[test]
    fn key_mismatch_rejects_identity_swap() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);
        let (pid2, aid2) = seeded(&mut proposals, &mut approvals);

        let first = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-swap", &pid, &aid),
                1,
                ok_executor(GEN_2),
            )
            .expect("first execution");
        assert!(matches!(first, ApplyResult::Executed(_)));

        // Swap proposal / credential / owner -- each path explicitly rejected
        let mut req = request("k-swap", &pid2, &aid);
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                req.clone(),
                2,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_KEY_MISMATCH);
        req.proposal_id = pid.clone();
        req.approval_id = Some(aid2.clone());
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                req.clone(),
                2,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_KEY_MISMATCH);
        req.approval_id = Some(aid.clone());
        req.caller_owner = "cli:other".to_string();
        let err = ledger
            .execute(&mut proposals, &mut approvals, req, 2, ok_executor(GEN_2))
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_KEY_MISMATCH);
    }

    /// Guard and credential pass-through: unknown / foreign proposals and
    /// stale / replayed credentials each answer with the original code;
    /// failed checks consume nothing and do not reach the executor.
    #[test]
    fn guard_and_approval_failures_preserve_state() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        // Unknown proposal
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-u", "missing", &aid),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_PROPOSAL_UNKNOWN);

        // Another user's proposal
        let (foreign_pid, foreign_aid) = seeded_as(&mut proposals, &mut approvals, "cli:other");
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-f", &foreign_pid, &aid),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_PROPOSAL_FOREIGN);

        // Presenting another user's credential (credential owner != proposal
        // owner -> foreign takes precedence over stale)
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-s", &pid, &foreign_aid),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), "approval.foreign");

        // Same-owner content mismatch (stale -- P2 credential presented for
        // the P1 proposal; neither digest covers the other)
        let (_pid2, aid2) = seeded(&mut proposals, &mut approvals);
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-s", &pid, &aid2),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), "approval.stale");

        // Failed check does not consume: P1's original credential still works
        // for P1 and can apply successfully
        let first = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-ok", &pid, &aid),
                1,
                ok_executor(GEN_2),
            )
            .expect("original credential still works");
        assert!(matches!(
            first,
            ApplyResult::Executed(ApplyReceipt {
                status: ApplyStatus::Applied,
                ..
            })
        ));

        // Consumption is one-shot: presenting a consumed credential with a
        // new key -> approval.replayed pass-through
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-new", &pid, &aid),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), "approval.replayed");
        assert!(
            ledger.receipt("k-u").is_none(),
            "rejected paths leave no receipt"
        );
    }

    /// Acceptance "timeout retry" failure branch: executor failure is recorded
    /// as a terminal failure receipt; a same-key retry collects the failure
    /// receipt without replaying half-done operations; only a new key plus a
    /// new credential allows another attempt.
    #[test]
    fn execution_failure_is_terminal_and_replayable() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        let mut calls = 0usize;
        let first = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-fail", &pid, &aid),
                1,
                |p| {
                    calls += 1;
                    let _ = p;
                    Err("routing table write rejected".to_string())
                },
            )
            .expect("failure also returns a receipt");
        let ApplyResult::Executed(receipt) = &first else {
            panic!("failure is still this execution");
        };
        assert_eq!(receipt.status, ApplyStatus::Failed);
        assert_eq!(receipt.status.code(), CODE_APPLY_EXECUTE_FAILED);
        assert_eq!(
            receipt.failure_reason.as_deref(),
            Some("routing table write rejected")
        );
        assert!(!receipt.os_applied);
        assert!(receipt.generation.is_none());
        assert_eq!(calls, 1);

        // Retry: collect the failure receipt, executor not reached again (a
        // half-done OS operation must not be replayed)
        let replay = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-fail", &pid, &aid),
                2,
                ok_executor(GEN_2),
            )
            .expect("retry collects the failure receipt");
        let ApplyResult::Replayed(replayed) = &replay else {
            panic!("expected Replayed on retry");
        };
        assert_eq!(replayed.status, ApplyStatus::Failed);
        assert_eq!(calls, 1, "failed retry does not replay the execution");

        // Recovery path: new proposal + new credential + new key -> another
        // attempt is possible (the credential was consumed by the first
        // attempt)
        let (pid2, aid2) = seeded(&mut proposals, &mut approvals);
        let retry = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-fail-2", &pid2, &aid2),
                3,
                ok_executor(GEN_2),
            )
            .expect("recovery path should be executable");
        assert!(matches!(
            retry,
            ApplyResult::Executed(ApplyReceipt {
                status: ApplyStatus::Applied,
                ..
            })
        ));
    }

    /// Executor artifact faults: illegal generation label / OS effects not
    /// fully landed -> recorded as failure, no Applied receipt produced (the
    /// reconciliation surface is not polluted by dirty artifacts).
    #[test]
    fn malformed_executor_outcomes_register_as_failed() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        // Illegal artifact generation label
        let outcome = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-bad-label", &pid, &aid),
                1,
                |_| {
                    Ok(ExecutionOutcome {
                        generation_id: "bad\u{7}gen".to_string(),
                        os_applied: true,
                    })
                },
            )
            .expect("receipt returned");
        let ApplyResult::Executed(receipt) = &outcome else {
            panic!("expected Executed");
        };
        assert_eq!(receipt.status, ApplyStatus::Failed);
        assert!(receipt.generation.is_none());
    }

    /// Capacity: a full ledger rejects new applies (burning no credential) and
    /// same-key retries are unaffected; after prune frees space, a new apply
    /// goes through again.
    #[test]
    fn capacity_rejects_new_but_replay_still_works() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();

        // Reuse one proposal (apply does not deregister proposals) -- use a
        // fresh credential per apply to fill CAP receipts
        let p = proposals
            .create(new_proposal_id(), proposal_input(), 0)
            .expect("register proposal");
        let mut aids: Vec<String> = Vec::new();
        for i in 0..APPLY_RECEIPT_CAP {
            let a = approvals.approve(&p, None, 0, 60_000).expect("approve");
            let req = request(&format!("k{i}"), &p.id, &a.approval_id);
            aids.push(a.approval_id);
            let outcome = ledger.execute(
                &mut proposals,
                &mut approvals,
                req,
                1 + i as u64,
                ok_executor(&format!("gen-{i}")),
            );
            assert!(
                matches!(outcome, Ok(ApplyResult::Executed(_))),
                "apply #{i}"
            );
        }
        assert_eq!(ledger.len(), APPLY_RECEIPT_CAP);

        // Sweep consumed credentials to free authorization slots (the
        // receipt ledger is still full -- apply capacity is checked
        // independently)
        assert_eq!(approvals.sweep(1), APPLY_RECEIPT_CAP);
        let a = approvals
            .approve(&p, None, 1, 60_000)
            .expect("new approval");

        // Full: a new apply is explicitly rejected and burns no credential
        let err = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-over", &p.id, &a.approval_id),
                1,
                ok_executor(GEN_2),
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_APPLY_CAPACITY);

        // Retry with an on-the-books key is unaffected by capacity (verdict
        // precedes capacity -- only an exact identity match collects the
        // receipt)
        let replay = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k0", &p.id, &aids[0]),
                1,
                ok_executor(GEN_2),
            )
            .expect("on-the-books key retry unaffected by capacity");
        assert!(matches!(replay, ApplyResult::Replayed(_)));

        // prune frees space: receipts outside the window are reclaimed, the
        // original credential was not burned -- a new apply goes through
        let pruned = ledger.prune_older_than(500, 100);
        assert_eq!(
            pruned, APPLY_RECEIPT_CAP,
            "the 100ms window precedes all 1+ms timestamps plus the window"
        );
        assert!(ledger.is_empty());
        let outcome = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-over", &p.id, &a.approval_id),
                600,
                ok_executor(GEN_2),
            )
            .expect("recovers after prune frees space");
        assert!(matches!(outcome, ApplyResult::Executed(_)));
    }

    /// Acceptance "disk / OS / generation state is reconcilable": the receipt
    /// trail either closes with live or reports both sides of a divergence;
    /// no apply history does not count as agreement.
    #[test]
    fn reconcile_compares_receipt_trail_with_live() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let (pid, aid) = seeded(&mut proposals, &mut approvals);

        // No apply history: does not count as agreement
        let report = ledger.reconcile(GEN_1);
        assert!(report.last_applied_generation.is_none());
        assert!(!report.agrees);
        assert_eq!(report.applied_count, 0);

        // Closed after apply
        ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-r1", &pid, &aid),
                1,
                ok_executor(GEN_2),
            )
            .expect("apply");
        let report = ledger.reconcile(GEN_2);
        assert_eq!(report.last_applied_generation.as_deref(), Some(GEN_2));
        assert!(report.agrees);
        assert_eq!(report.applied_count, 1);

        // Manual out-of-band change: live moved ahead while the receipt trail
        // stopped at the old generation -- both sides reported explicitly
        let report = ledger.reconcile(GEN_1);
        assert!(!report.agrees);
        assert_eq!(report.live_generation, GEN_1);
        assert_eq!(report.last_applied_generation.as_deref(), Some(GEN_2));

        // Failures count into failed_count and do not enter the receipt trail
        let (pid2, aid2) = seeded(&mut proposals, &mut approvals);
        let _ = ledger.execute(
            &mut proposals,
            &mut approvals,
            request("k-r2", &pid2, &aid2),
            2,
            |_| Err("failure".to_string()),
        );
        let report = ledger.reconcile(GEN_2);
        assert_eq!(report.failed_count, 1);
        assert_eq!(report.applied_count, 1);
        assert!(
            report.agrees,
            "failed receipts do not move the receipt trail"
        );
    }

    /// Cross-owner registration helper (foreign case): a proposal plus
    /// credential with a different owner.
    fn seeded_as(
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
        owner: &str,
    ) -> (String, String) {
        let mut input = proposal_input();
        input.owner = owner.to_string();
        let p = proposals
            .create(new_proposal_id(), input, 0)
            .expect("register");
        let a = approvals.approve(&p, None, 0, 60_000).expect("approve");
        (p.id, a.approval_id)
    }

    /// Audit read-only port: receipts() returns all receipts in seq-descending
    /// order (successes and failures mixed, stable "most recent first" order).
    #[test]
    fn receipts_lists_full_chain_newest_first() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();

        let (pid1, aid1) = seeded(&mut proposals, &mut approvals);
        let applied = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-ok", &pid1, &aid1),
                1,
                ok_executor(GEN_2),
            )
            .expect("apply");
        let (pid2, aid2) = seeded(&mut proposals, &mut approvals);
        let failed = ledger
            .execute(
                &mut proposals,
                &mut approvals,
                request("k-bad", &pid2, &aid2),
                2,
                |_| Err("failure".to_string()),
            )
            .expect("failure is also a terminal registration");

        let all = ledger.receipts();
        assert_eq!(all.len(), 2, "all receipts including failures");
        assert_eq!(all[0].seq, all[1].seq + 1, "seq descending");
        assert_eq!(all[0].idempotency_key, "k-bad", "most recent first");
        assert_eq!(all[0].status, ApplyStatus::Failed);
        assert_eq!(all[1].idempotency_key, "k-ok");
        assert_eq!(all[1].status, ApplyStatus::Applied);
        // Terminal artifacts share the ledger with the audit port (status
        // checked); the single-key query port shares its source with the audit
        // port
        let _ = (applied, failed);
        assert_eq!(ledger.receipt("k-ok").map(|r| r.seq), Some(all[1].seq));
    }
}
