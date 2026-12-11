//! Config transaction service (RIL-079): assembles the pure surfaces of RIL-073/074/075/076/077
//! into the daemon-side single authority — propose, approve, apply, rollback, receipt audit.
//!
//! **Why assembled in the daemon**: CLI / MCP both hit the same set of endpoints (the structural
//! guarantee behind the acceptance items "completing the same loop without an AI" and "authorization
//! and version checks cannot be bypassed by the CLI") — base generation / content digest / live
//! face / candidate identity are all filled in by this service (client relays are not trusted);
//! credential consumption and version pre-checks all happen inside the pure surface, the client
//! has no local bypass.
//!
//! **Identity and content**: live_generation / live_hash are both SHA-256 digests of the config's
//! canonical serialization (derived with distinct version tags, see [`config_identity`]); proposal
//! creation bases on the server-side live face; the forward executor = merge patch (RFC 7396) ->
//! deserialize -> capability-set validation -> renew the live face (the old face goes into the
//! content history); the rollback executor = restore the candidate from the server-side content
//! history (candidate identity = the target receipt's base_*, verbatim verification is done by
//! the RIL-077 pure surface — this service only supplies the content, it takes no part in the
//! verdict). History is bounded ([`CONFIG_TX_HISTORY_CAP`]); an out-of-window candidate fails
//! explicitly (it does not impersonate a restore).
//!
//! **Rollback marker scope**: the rollback proposal scope is fixed to `rollback` (created by this
//! service's `create_rollback_proposal`) — forward apply rejects rollback-marked proposals, and
//! rollback requires a rollback-marked proposal; the two paths cannot be crossed.
//!
//! **Authorization boundary**: this service holds no shortcut for issuing credentials — approval
//! goes through [`ApprovalAuthority::approve`] (the operator's explicit decision), the daemon
//! does not self-approve; `self_approve` / pre-authorized tiers are not part of this service's
//! assembly surface (when limited automation is needed, the host assembles it separately).
//!
//! **Wiring boundary**: this service maintains the config transaction ledger and the config
//! content face (daemon authority). Landing runtime hot-reload / TUN / routing OS surfaces and
//! the side_effects ownership registry belongs to later wiring items; `ExecutionOutcome::os_applied
//! = true` means, under this service's semantics, "this service's landing surface (config content
//! ledger + generation ledger) has fully landed". The watchdog (RIL-078) is assembled on the host
//! side, not inside this service.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::Serialize;

use rillane_config::{
    digest_parts, merge_patch, new_proposal_id, preview_config_patch, rollback_apply, ApplyError,
    ApplyLedger, ApplyReceipt, ApplyReconcile, ApplyRequest, ApplyResult, ApplyStatus,
    ApprovalAuthority, ApprovalError, CapabilitySet, ConfigDocument, ConfigPreview, ConfigProposal,
    ExecutionOutcome, JsonMergePatch, ProposalApproval, ProposalInput, ProposalStore,
    ProposalStoreError, RillaneConfig, RollbackError, RollbackExecution, RollbackReport,
    RollbackRequest,
};

/// Marker scope of rollback proposals (always used when the daemon creates a rollback proposal;
/// forbidden on forward proposals).
pub const ROLLBACK_SCOPE_MARKER: &str = "rollback";
/// Content history retention bound (out-of-window candidates fail explicitly — no impersonated
/// restore).
pub const CONFIG_TX_HISTORY_CAP: usize = 8;

/// Service error: HTTP status + stable code + human-readable message (stable code = the pure
/// surface's code() verbatim).
#[derive(Debug, Clone)]
pub struct TxError {
    /// HTTP status
    pub status: u16,
    /// Stable reason code
    pub code: String,
    /// Human-readable message
    pub message: String,
}

impl TxError {
    fn bad_request(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: code.to_string(),
            message: message.into(),
        }
    }

    fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: code.to_string(),
            message: message.into(),
        }
    }

    fn unprocessable(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 422,
            code: code.to_string(),
            message: message.into(),
        }
    }

    fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 404,
            code: code.to_string(),
            message: message.into(),
        }
    }

    fn forbidden(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: 403,
            code: code.to_string(),
            message: message.into(),
        }
    }

    /// Proposal store error -> HTTP (unknown=404, foreign=403, rest 400/409).
    fn from_proposal(err: &ProposalStoreError) -> Self {
        let code = err.code();
        match code {
            "proposal.input.invalid" | "proposal.scope.invalid" | "proposal.ttl.invalid" => {
                Self::bad_request(code, err.to_string())
            }
            "proposal.unknown" => Self::not_found(code, err.to_string()),
            "proposal.foreign" => Self::forbidden(code, err.to_string()),
            "proposal.capacity" | "proposal.id.clash" => Self::conflict(code, err.to_string()),
            _ => Self::bad_request(code, err.to_string()),
        }
    }

    /// Approval error -> HTTP (required family=403, unknown=404, capacity=409).
    fn from_approval(err: &ApprovalError) -> Self {
        let code = err.code();
        match code {
            "approval.required" => Self::forbidden(code, err.to_string()),
            "approval.unknown" => Self::not_found(code, err.to_string()),
            "approval.capacity" | "approval.policy.exhausted" => {
                Self::conflict(code, err.to_string())
            }
            _ => Self::forbidden(code, err.to_string()),
        }
    }

    /// Apply error -> HTTP (version/content conflict=409, execution failure=422, guard pass-through
    /// dispatched by the proposal./approval. prefixes).
    fn from_apply(err: &ApplyError) -> Self {
        let code = err.code();
        match code {
            "apply.input.invalid" | "apply.key.mismatch" => {
                Self::bad_request(code, err.to_string())
            }
            "apply.capacity" => Self::conflict(code, err.to_string()),
            "apply.base.conflict" | "apply.hash.conflict" => Self::conflict(code, err.to_string()),
            "apply.execute.failed" => Self::unprocessable(code, err.to_string()),
            c if c.starts_with("proposal.") => Self::from_guard_code(c),
            c if c.starts_with("approval.") => Self::from_approval_code(c),
            _ => Self::bad_request(code, err.to_string()),
        }
    }

    /// Rollback error -> HTTP (blind overwrite=409, target verdicts by code, candidate mismatch=409).
    fn from_rollback(err: &RollbackError) -> Self {
        let code = err.code();
        match code {
            "rollback.input.invalid" => Self::bad_request(code, err.to_string()),
            "rollback.target.unknown" => Self::not_found(code, err.to_string()),
            "rollback.target.not_applied" => Self::conflict(code, err.to_string()),
            "rollback.target.foreign" => Self::forbidden(code, err.to_string()),
            "rollback.candidate.mismatch" | "rollback.live.moved" => {
                Self::conflict(code, err.to_string())
            }
            c if c.starts_with("proposal.") => Self::from_guard_code(c),
            c if c.starts_with("approval.") => Self::from_approval_code(c),
            _ => Self::bad_request(code, err.to_string()),
        }
    }

    /// Guard pass-through codes (proposal.*) -> HTTP.
    fn from_guard_code(code: &str) -> Self {
        match code {
            "proposal.unknown" => {
                Self::not_found(code, "proposal is not on the books or has expired")
            }
            "proposal.foreign" => Self::forbidden(code, "proposal owner does not match the caller"),
            "proposal.expired" => Self::conflict(code, "proposal has expired"),
            "proposal.base_changed" => Self::conflict(code, "proposal base content has changed"),
            _ => Self::bad_request(code, "rejected by the proposal guard"),
        }
    }

    /// Approval pass-through codes (approval.*) -> HTTP.
    fn from_approval_code(code: &str) -> Self {
        match code {
            "approval.required" => {
                Self::forbidden(code, "write operations require an approval credential")
            }
            "approval.unknown" => Self::not_found(code, "approval credential does not exist"),
            _ => Self::forbidden(code, "credential verification failed"),
        }
    }
}

/// Config identity derivation: generation / hash are both SHA-256 digests of the config's
/// canonical serialization (with distinct version tags) — same content implies same identity,
/// same identity implies same content (identity is a pure function of content).
fn config_identity(config: &RillaneConfig) -> (String, String) {
    let canonical = serde_json::to_string(config).expect("serializing a valid config cannot fail");
    (
        digest_parts(&["config-generation-v1", &canonical]),
        digest_parts(&["config-content-v1", &canonical]),
    )
}

/// Service internal state (Mutex-guarded — endpoint verdicts are serialized).
struct ConfigTxInner {
    proposals: ProposalStore,
    approvals: ApprovalAuthority,
    ledger: ApplyLedger,
    /// Content history: (generation, hash, config) — the content source for rollback restore,
    /// bounded (oldest discarded past the bound).
    history: VecDeque<(String, String, RillaneConfig)>,
    /// Live config face (content + identity) — daemon authority, not relayed by clients.
    live: LiveState,
}

/// Live config face.
struct LiveState {
    generation: String,
    hash: String,
    config: RillaneConfig,
}

/// Config transaction service (daemon-side single authority).
pub struct ConfigTxService {
    inner: Mutex<ConfigTxInner>,
    capabilities: CapabilitySet,
}

/// Live face snapshot (GET /config/state response body).
#[derive(Debug, Clone, Serialize)]
pub struct ConfigStateDto {
    pub live_generation: String,
    pub live_hash: String,
    pub proposals: usize,
    pub approvals: usize,
    pub receipts: usize,
    pub history: usize,
}

/// Receipt audit entry (serialized projection of ApplyReceipt — the pure-surface receipt does
/// not carry Serialize, the daemon side projects it into the audit face).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceiptDto {
    pub seq: u64,
    pub idempotency_key: String,
    pub owner: String,
    pub proposal_id: String,
    pub approval_id: String,
    pub base_generation: String,
    pub base_hash: String,
    pub status: String,
    pub generation: Option<String>,
    pub os_applied: bool,
    pub failure_reason: Option<String>,
    pub executed_ms: u64,
}

impl From<&ApplyReceipt> for ReceiptDto {
    fn from(r: &ApplyReceipt) -> Self {
        Self {
            seq: r.seq,
            idempotency_key: r.idempotency_key.clone(),
            owner: r.owner.clone(),
            proposal_id: r.proposal_id.clone(),
            approval_id: r.approval_id.clone(),
            base_generation: r.base_generation.clone(),
            base_hash: r.base_hash.clone(),
            status: r.status.code().to_string(),
            generation: r.generation.clone(),
            os_applied: r.os_applied,
            failure_reason: r.failure_reason.clone(),
            executed_ms: r.executed_ms,
        }
    }
}

/// Reconcile projection (serialized projection of ApplyReconcile).
#[derive(Debug, Clone, Serialize)]
pub struct ReconcileDto {
    pub live_generation: String,
    pub last_applied_generation: Option<String>,
    pub agrees: bool,
    pub applied_count: usize,
    pub failed_count: usize,
}

impl From<&ApplyReconcile> for ReconcileDto {
    fn from(r: &ApplyReconcile) -> Self {
        Self {
            live_generation: r.live_generation.clone(),
            last_applied_generation: r.last_applied_generation.clone(),
            agrees: r.agrees,
            applied_count: r.applied_count,
            failed_count: r.failed_count,
        }
    }
}

/// Proposal registration answer (POST /config/proposals response body): proposal identity fields
/// flattened (the CLI's existing consumption surface stays unchanged) + proposal-stage pre-check
/// projection `preview` (the diff/diagnostics/limits surface shared by the RIL-080 MCP tools and
/// the CLI). **Carries no patch echo** — the patch is input the caller supplied itself and does
/// not need to be read back; this keeps the answer surface small (a large patch does not bloat
/// the answer, secret key-values do not gain an extra copy through the echo). The pre-check and
/// the registration share one lock at one instant — `preview.diff` is the registration basis,
/// not an approximation computed afterwards.
#[derive(Debug, Clone, Serialize)]
pub struct CreatedProposalDto {
    pub id: String,
    pub base_generation: String,
    pub base_hash: String,
    pub owner: String,
    pub scope: Vec<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub preview: ConfigPreview,
}

impl CreatedProposalDto {
    fn from_proposal(proposal: &ConfigProposal, preview: ConfigPreview) -> Self {
        Self {
            id: proposal.id.clone(),
            base_generation: proposal.base_generation.clone(),
            base_hash: proposal.base_hash.clone(),
            owner: proposal.owner.clone(),
            scope: proposal.scope.clone(),
            created_ms: proposal.created_ms,
            expires_ms: proposal.expires_ms,
            preview,
        }
    }
}

/// Audit summary (GET /config/receipts response body): the receipt chain (seq descending) +
/// the receipt chain vs the live face reconcile.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigAuditDto {
    pub live_generation: String,
    pub live_hash: String,
    pub reconcile: ReconcileDto,
    pub receipts: Vec<ReceiptDto>,
}

/// Forward apply request (daemon face — the live identity is filled in by the server, not relayed
/// by the client).
#[derive(Debug, Clone)]
pub struct TxApplyRequest {
    /// Idempotency key (retries must reuse the exact same key)
    pub idempotency_key: String,
    /// Target proposal id
    pub proposal_id: String,
    /// Approval credential id; None = read-only by default (`approval.required`)
    pub approval_id: Option<String>,
    /// Caller owner (checked against the proposal owner)
    pub caller_owner: String,
}

/// One round of the AI routing template (RIL-153): rule-face change counts + the registered
/// proposal projection. `proposal = None` = zero rule-face diff (no-op — no proposal registered,
/// no generation moved).
#[derive(Debug, Clone, Serialize)]
pub struct AiPresetOutcome {
    /// Template rule names (fixed at 4 on the merge surface; empty on the removal surface)
    pub rules: Vec<String>,
    /// Number of present `ai-` prefixed rules removed this round
    pub removed: usize,
    /// Number of template rules inserted this round
    pub added: usize,
    /// Registered proposal (with preview; None on a zero-diff no-op)
    pub proposal: Option<CreatedProposalDto>,
}

/// Rollback request (daemon face — the candidate identity is taken by the server from the target
/// receipt).
#[derive(Debug, Clone)]
pub struct TxRollbackRequest {
    /// The rollback's own idempotency key (retries must reuse the exact same key)
    pub idempotency_key: String,
    /// Idempotency key of the apply being rolled back (receipt addressing)
    pub target_key: String,
    /// Rollback proposal id (a rollback-marked proposal — issued by `create_rollback_proposal`)
    pub proposal_id: String,
    /// Rollback credential; None = read-only by default
    pub approval_id: Option<String>,
    /// Caller owner
    pub caller_owner: String,
    /// Drain deadline (epoch ms; None = the operator has not decided — the plan is still produced)
    pub drain_deadline_ms: Option<u64>,
}

/// One round of apply (serialized projection of ApplyResult).
#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcomeDto {
    /// `executed` = the executor was reached this time; `replayed` = idempotent retry picking up
    /// the receipt
    pub phase: &'static str,
    pub receipt: ReceiptDto,
}

impl From<&ApplyResult> for ApplyOutcomeDto {
    fn from(r: &ApplyResult) -> Self {
        match r {
            ApplyResult::Executed(receipt) => Self {
                phase: "executed",
                receipt: ReceiptDto::from(receipt),
            },
            ApplyResult::Replayed(receipt) => Self {
                phase: "replayed",
                receipt: ReceiptDto::from(receipt),
            },
        }
    }
}

/// Drain compensation plan projection.
#[derive(Debug, Clone, Serialize)]
pub struct DrainPlanDto {
    pub retired_generation: String,
    pub readmitted_generation: String,
    pub deadline_ms: Option<u64>,
    pub note: String,
}

/// Connection truth projection.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTruthDto {
    pub pinned_generation: String,
    pub statement: String,
}

/// Rollback report projection (serialized projection of RollbackReport).
#[derive(Debug, Clone, Serialize)]
pub struct RollbackReportDto {
    pub receipt: ReceiptDto,
    pub drain: Option<DrainPlanDto>,
    pub connections: Option<ConnectionTruthDto>,
}

impl From<&RollbackReport> for RollbackReportDto {
    fn from(r: &RollbackReport) -> Self {
        Self {
            receipt: ReceiptDto::from(&r.receipt),
            drain: r.drain.as_ref().map(|d| DrainPlanDto {
                retired_generation: d.retired_generation.clone(),
                readmitted_generation: d.readmitted_generation.clone(),
                deadline_ms: d.deadline_ms,
                note: d.note.to_string(),
            }),
            connections: r.connections.as_ref().map(|c| ConnectionTruthDto {
                pinned_generation: c.pinned_generation.clone(),
                statement: c.statement.to_string(),
            }),
        }
    }
}

/// Enqueue into history (bounded — oldest discarded past the bound; this bound is exactly the
/// availability window of "candidate in history" on the rollback surface).
fn push_history(
    history: &mut VecDeque<(String, String, RillaneConfig)>,
    entry: (String, String, RillaneConfig),
) {
    while history.len() >= CONFIG_TX_HISTORY_CAP {
        history.pop_front();
    }
    history.push_back(entry);
}

/// Current time (epoch ms, host clock — the daemon-side implementation of the pure surface's
/// "caller supplies the clock" discipline; control-plane endpoints uniformly take this clock).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl ConfigTxService {
    /// Assemble from the initial config (called on the boot face): the live face is the initial
    /// config's identity.
    pub fn new(config: RillaneConfig, capabilities: CapabilitySet) -> Self {
        let (generation, hash) = config_identity(&config);
        Self {
            inner: Mutex::new(ConfigTxInner {
                proposals: ProposalStore::new(),
                approvals: ApprovalAuthority::new(),
                ledger: ApplyLedger::new(),
                history: VecDeque::new(),
                live: LiveState {
                    generation,
                    hash,
                    config,
                },
            }),
            capabilities,
        }
    }

    /// Live face snapshot (GET /config/state).
    pub fn state(&self) -> ConfigStateDto {
        let inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        ConfigStateDto {
            live_generation: inner.live.generation.clone(),
            live_hash: inner.live.hash.clone(),
            proposals: inner.proposals.len(),
            approvals: inner.approvals.len(),
            receipts: inner.ledger.len(),
            history: inner.history.len(),
        }
    }

    /// Register a forward proposal: the daemon fills in the base (the live face) + a
    /// proposal-stage preview pre-check (no state lands, no credential burned — a bad patch
    /// fails explicitly at proposal time). Scopes containing the `rollback` marker are rejected
    /// (the marker scope is reserved for `create_rollback_proposal`). Returns the proposal
    /// identity (no patch echo — the caller is self-sufficient, keeping the answer surface
    /// small) + the proposal-stage preview projection (the diff/diagnostics/limits surface
    /// shared by the RIL-080 MCP tools and the CLI — pre-check and registration share one lock
    /// at one instant; the diff is the registration basis, not a afterwards patchwork).
    pub fn create_proposal(
        &self,
        owner: &str,
        scope: &[String],
        patch: &JsonMergePatch,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<CreatedProposalDto, TxError> {
        if scope.iter().any(|s| s == ROLLBACK_SCOPE_MARKER) {
            return Err(TxError::bad_request(
                "proposal.scope.invalid",
                "the rollback marker scope is created by /config/rollback-proposal and must not be used on forward proposals",
            ));
        }
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals, live, ..
        } = &mut *inner;
        let preview = self.preview_checked(&live.config, patch, scope)?;
        let proposal = proposals
            .create(
                new_proposal_id(),
                ProposalInput {
                    base_generation: live.generation.clone(),
                    base_hash: live.hash.clone(),
                    owner: owner.to_string(),
                    scope: scope.to_vec(),
                    patch: patch.clone(),
                    ttl_ms,
                },
                now_ms,
            )
            .map_err(|e| TxError::from_proposal(&e))?;
        Ok(CreatedProposalDto::from_proposal(&proposal, preview))
    }

    /// AI routing template proposal (RIL-153 `ai on`): target validation -> rule-face patch
    /// computation -> proposal registration, all under one lock (the live-face snapshot and the
    /// patch share one window, no concurrent-drift window). The target must be a declared group
    /// or a declared egress (reference-graph pass, rejected by name via `ai.target.unknown`);
    /// the patch is the full `routing.rules` array inside an RFC 7396 merge patch (arrays are
    /// replacements under merge semantics — the template's insertion position is computed by the
    /// daemon against the live rule face: before the generalized region rules). A zero rule-face
    /// diff = explicit no-op (no proposal registered, no generation moved). The returned proposal
    /// still goes through the existing /config/approve + /config/apply chain (no transaction
    /// bypass).
    pub fn create_ai_preset_proposal(
        &self,
        owner: &str,
        target: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<AiPresetOutcome, TxError> {
        if target.trim().is_empty() {
            return Err(TxError::bad_request(
                "ai.target.empty",
                "AI routing target (target) must not be empty",
            ));
        }
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals, live, ..
        } = &mut *inner;
        let declared = live.config.routing.groups.iter().any(|g| g.name == target)
            || live.config.egress.iter().any(|e| e.name == target);
        if !declared {
            return Err(TxError::bad_request(
                "ai.target.unknown",
                format!("AI routing target `{target}` is not declared (must be a declared group or a declared egress)"),
            ));
        }
        let mut scratch = live.config.routing.clone();
        let (removed, added) = scratch.apply_ai_preset(target);
        Self::ai_preset_commit_locked(
            proposals,
            live,
            &scratch,
            &self.capabilities,
            removed,
            added,
            owner,
            ttl_ms,
            now_ms,
        )
    }

    /// AI routing template removal proposal (RIL-153 `ai off`): removes by the `ai-` prefix (the
    /// template namespace, user rules untouched), the patch computed under the same lock and
    /// window. No template rules present = explicit no-op (no proposal registered, no generation
    /// moved).
    pub fn create_ai_preset_removal(
        &self,
        owner: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<AiPresetOutcome, TxError> {
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals, live, ..
        } = &mut *inner;
        let mut scratch = live.config.routing.clone();
        let removed = scratch.remove_ai_preset();
        Self::ai_preset_commit_locked(
            proposals,
            live,
            &scratch,
            &self.capabilities,
            removed,
            0,
            owner,
            ttl_ms,
            now_ms,
        )
    }

    /// Lock-held tail of AI proposal registration (shared by on/off): zero rule-face diff ->
    /// explicit no-op; a diff present -> preview_checked + proposal registration (scope fixed to
    /// routing).
    #[allow(clippy::too_many_arguments)]
    fn ai_preset_commit_locked(
        proposals: &mut ProposalStore,
        live: &mut LiveState,
        scratch: &rillane_config::RoutingConfig,
        capabilities: &CapabilitySet,
        removed: usize,
        added: usize,
        owner: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<AiPresetOutcome, TxError> {
        let names = |rules: &[rillane_config::RouteRule]| {
            rules
                .iter()
                .filter(|r| rillane_config::ai_preset::is_ai_preset_rule(&r.name))
                .map(|r| r.name.clone())
                .collect::<Vec<_>>()
        };
        if scratch.rules == live.config.routing.rules {
            return Ok(AiPresetOutcome {
                rules: names(&scratch.rules),
                removed,
                added,
                proposal: None,
            });
        }
        let patch =
            JsonMergePatch::new(serde_json::json!({ "routing": { "rules": &scratch.rules } }));
        let scope = vec!["routing".to_string()];
        let preview = preview_config_patch(&live.config, &patch, capabilities, Some(&scope));
        if !preview.applicable {
            let codes = preview
                .diagnostics
                .iter()
                .map(|d| d.code)
                .collect::<Vec<_>>()
                .join(",");
            return Err(TxError::bad_request(
                "preview.config.invalid",
                format!("patch not applicable ({codes})"),
            ));
        }
        let proposal = proposals
            .create(
                new_proposal_id(),
                ProposalInput {
                    base_generation: live.generation.clone(),
                    base_hash: live.hash.clone(),
                    owner: owner.to_string(),
                    scope: scope.clone(),
                    patch: patch.clone(),
                    ttl_ms,
                },
                now_ms,
            )
            .map_err(|e| TxError::from_proposal(&e))?;
        Ok(AiPresetOutcome {
            rules: names(&scratch.rules),
            removed,
            added,
            proposal: Some(CreatedProposalDto::from_proposal(&proposal, preview)),
        })
    }

    /// Register a rollback proposal (daemon-created): the scope is fixed to the rollback marker
    /// and the patch is the empty object (rollback restores content by candidate generation, not
    /// via merge semantics). The target receipt must be registered, Applied, and owned by the
    /// caller — a rollback proposal addresses a real transaction.
    pub fn create_rollback_proposal(
        &self,
        owner: &str,
        target_key: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<ConfigProposal, TxError> {
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals,
            ledger,
            live,
            ..
        } = &mut *inner;
        let target = ledger.receipt(target_key).ok_or_else(|| {
            TxError::not_found(
                "rollback.target.unknown",
                "target receipt is not on the books",
            )
        })?;
        if target.status != ApplyStatus::Applied {
            return Err(TxError::conflict(
                "rollback.target.not_applied",
                "target receipt is not Applied — nothing to roll back",
            ));
        }
        if target.owner != owner {
            return Err(TxError::forbidden(
                "rollback.target.foreign",
                "target receipt owner does not match the caller",
            ));
        }
        proposals
            .create(
                new_proposal_id(),
                ProposalInput {
                    base_generation: live.generation.clone(),
                    base_hash: live.hash.clone(),
                    owner: owner.to_string(),
                    scope: vec![ROLLBACK_SCOPE_MARKER.to_string()],
                    patch: JsonMergePatch::new(serde_json::json!({})),
                    ttl_ms,
                },
                now_ms,
            )
            .map_err(|e| TxError::from_proposal(&e))
    }

    /// Explicit approval (the operator's decision): the credential binds the proposal content
    /// digest + owner + authorized scope + validity period; one-time consumption belongs to
    /// apply/rollback's consume. Scope omitted = the proposal's full scope.
    pub fn approve(
        &self,
        proposal_id: &str,
        owner: &str,
        scope: Option<Vec<String>>,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<ProposalApproval, TxError> {
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals,
            approvals,
            ..
        } = &mut *inner;
        let proposal = proposals
            .peek(proposal_id, owner, now_ms)
            .map_err(TxError::from_guard_code)?;
        approvals
            .approve(proposal, scope, now_ms, ttl_ms)
            .map_err(|e| TxError::from_approval(&e))
    }

    /// preview (read-only projection surface — no state lands, no credential burned): applies the
    /// patch to the live config and produces four reports: diff / diagnostics / affected
    /// categories / side-effect notices.
    pub fn preview(&self, patch: &JsonMergePatch, scope: Option<&[String]>) -> ConfigPreview {
        let inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        preview_config_patch(&inner.live.config, patch, &self.capabilities, scope)
    }

    /// Forward apply (proposal guard -> version/content pre-checks -> credential consumption ->
    /// execution -> terminal receipt; both success and failure are terminal, an idempotent retry
    /// picks up the same receipt). Executor: merge patch -> deserialize -> capability validation
    /// -> renew the live face (the old face goes into history).
    pub fn apply(&self, request: TxApplyRequest, now_ms: u64) -> Result<ApplyOutcomeDto, TxError> {
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals,
            approvals,
            ledger,
            live,
            history,
        } = &mut *inner;

        // A rollback-marked proposal cannot go through forward apply (the two paths cannot be
        // crossed)
        if let Ok(proposal) = proposals.peek(&request.proposal_id, &request.caller_owner, now_ms) {
            if proposal.scope.len() == 1 && proposal.scope[0] == ROLLBACK_SCOPE_MARKER {
                return Err(TxError::bad_request(
                    "proposal.scope.invalid",
                    "a rollback-marked proposal must go through /config/rollback",
                ));
            }
            // Pre-execution preview fallback pre-check (no credential burned — a live-face shape
            // mismatch fails explicitly here, leaving executor failures only for
            // unpredictable internal errors)
            self.preview_checked(&live.config, &proposal.patch, &proposal.scope)?;
        }

        let pure_request = ApplyRequest {
            idempotency_key: request.idempotency_key,
            proposal_id: request.proposal_id,
            approval_id: request.approval_id,
            caller_owner: request.caller_owner,
            live_generation: live.generation.clone(),
            live_hash: live.hash.clone(),
        };

        let result = ledger
            .execute(proposals, approvals, pure_request, now_ms, |proposal| {
                let current =
                    ConfigDocument::new(serde_json::to_value(&live.config).map_err(|_| {
                        "live config serialization failed (internal shape error)".to_string()
                    })?);
                let merged = merge_patch(&current, &proposal.patch);
                let next: RillaneConfig =
                    serde_json::from_value(merged.into_inner()).map_err(|_| {
                        "merged result deserialization failed (shape mismatch — re-propose)"
                            .to_string()
                    })?;
                self.capabilities
                    .validate_config(&next)
                    .map_err(|e| format!("capability-set validation failed: {e}"))?;
                let (generation, hash) = config_identity(&next);
                let retired = std::mem::replace(
                    live,
                    LiveState {
                        generation: generation.clone(),
                        hash,
                        config: next,
                    },
                );
                let LiveState {
                    generation: rg,
                    hash: rh,
                    config: rc,
                } = retired;
                push_history(history, (rg, rh, rc));
                Ok(ExecutionOutcome {
                    generation_id: generation,
                    os_applied: true,
                })
            })
            .map_err(|e| TxError::from_apply(&e))?;
        Ok(ApplyOutcomeDto::from(&result))
    }

    /// Rollback execution: the candidate identity is taken by the server from the target receipt
    /// (the client supplies neither candidate nor live — both the blind-overwrite defense and
    /// the candidate comparison baseline are server-side self-attested); authorization runs a
    /// fresh chain (rollback proposal -> operator approval -> consumption). All three reports
    /// are faithful (receipt + drain compensation plan + connection truth).
    pub fn rollback(
        &self,
        request: TxRollbackRequest,
        now_ms: u64,
    ) -> Result<RollbackReportDto, TxError> {
        let mut inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let ConfigTxInner {
            proposals,
            approvals,
            ledger,
            live,
            history,
        } = &mut *inner;

        // Must be a rollback-marked proposal (a forward proposal cannot be borrowed as the
        // rollback credential carrier)
        if let Ok(proposal) = proposals.peek(&request.proposal_id, &request.caller_owner, now_ms) {
            if proposal.scope.len() != 1 || proposal.scope[0] != ROLLBACK_SCOPE_MARKER {
                return Err(TxError::bad_request(
                    "proposal.scope.invalid",
                    "rollback requires a rollback-marked proposal (created by /config/rollback-proposal)",
                ));
            }
        }

        // Candidate identity is filled in server-side (request-side relays are not trusted)
        let target = ledger.receipt(&request.target_key).ok_or_else(|| {
            TxError::not_found(
                "rollback.target.unknown",
                "target receipt is not on the books",
            )
        })?;
        if target.status != ApplyStatus::Applied {
            return Err(TxError::conflict(
                "rollback.target.not_applied",
                "target receipt is not Applied",
            ));
        }
        if target.owner != request.caller_owner {
            return Err(TxError::forbidden(
                "rollback.target.foreign",
                "target receipt owner does not match the caller",
            ));
        }
        let candidate_generation = target.base_generation.clone();
        let candidate_hash = target.base_hash.clone();

        let pure_request = RollbackRequest {
            idempotency_key: request.idempotency_key,
            target_key: request.target_key,
            proposal_id: request.proposal_id,
            approval_id: request.approval_id,
            caller_owner: request.caller_owner,
            live_generation: live.generation.clone(),
            live_hash: live.hash.clone(),
            candidate_generation: candidate_generation.clone(),
            candidate_hash: candidate_hash.clone(),
            drain_deadline_ms: request.drain_deadline_ms,
        };

        let report = rollback_apply(
            ledger,
            proposals,
            approvals,
            pure_request,
            now_ms,
            |_proposal| {
                let (_, _, restored) = history
                    .iter()
                    .find(|(g, h, _)| g == &candidate_generation && h == &candidate_hash)
                    .cloned()
                    .ok_or_else(|| {
                        "candidate generation is not in the service content history (past the retention bound) — recover via manual reconciliation".to_string()
                    })?;
                self.capabilities
                    .validate_config(&restored)
                    .map_err(|e| format!("candidate config capability validation failed: {e}"))?;
                let (gen_id, hash, config) =
                    (candidate_generation.clone(), candidate_hash, restored);
                let retired = std::mem::replace(
                    live,
                    LiveState {
                        generation: gen_id.clone(),
                        hash,
                        config,
                    },
                );
                let LiveState {
                    generation: rg,
                    hash: rh,
                    config: rc,
                } = retired;
                push_history(history, (rg, rh, rc));
                Ok(RollbackExecution {
                    generation_id: gen_id,
                    os_applied: true,
                    capabilities_validated: true,
                })
            },
        )
        .map_err(|e| TxError::from_rollback(&e))?;
        Ok(RollbackReportDto::from(&report))
    }

    /// Audit summary (GET /config/receipts): the receipt chain (seq descending) + the receipt
    /// chain vs the server-side live face reconcile (daemon self-attestation — no client relay
    /// is believed).
    pub fn audit(&self) -> ConfigAuditDto {
        let inner = self
            .inner
            .lock()
            .expect("config tx lock must not be poisoned");
        let reconcile = inner.ledger.reconcile(&inner.live.generation);
        ConfigAuditDto {
            live_generation: inner.live.generation.clone(),
            live_hash: inner.live.hash.clone(),
            reconcile: ReconcileDto::from(&reconcile),
            receipts: inner
                .ledger
                .receipts()
                .iter()
                .map(|r| ReceiptDto::from(*r))
                .collect(),
        }
    }

    /// preview pre-check entry (called while the guard is held): not applicable -> 400 (the
    /// stable codes sit alongside the human-readable message — the message surface is already
    /// sanitized); applicable -> hand back the preview projection (proposal registration books
    /// it at the same instant — the diff in the RIL-080 answer shares its source with the
    /// registration basis).
    fn preview_checked(
        &self,
        current: &RillaneConfig,
        patch: &JsonMergePatch,
        scope: &[String],
    ) -> Result<ConfigPreview, TxError> {
        let preview = preview_config_patch(current, patch, &self.capabilities, Some(scope));
        if !preview.applicable {
            let codes = preview
                .diagnostics
                .iter()
                .map(|d| d.code)
                .collect::<Vec<_>>()
                .join(",");
            return Err(TxError::bad_request(
                "preview.config.invalid",
                format!("patch not applicable ({codes})"),
            ));
        }
        Ok(preview)
    }
}

#[cfg(test)]
mod config_tx_tests {
    use super::*;

    const OWNER: &str = "cli:local";

    fn boot_config() -> RillaneConfig {
        RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            Some("yaml"),
        )
        .expect("baseline config should parse")
    }

    fn patch() -> JsonMergePatch {
        JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}}))
    }

    fn apply_req(key: &str, proposal_id: &str, approval_id: &str) -> TxApplyRequest {
        TxApplyRequest {
            idempotency_key: key.to_string(),
            proposal_id: proposal_id.to_string(),
            approval_id: Some(approval_id.to_string()),
            caller_owner: OWNER.to_string(),
        }
    }

    /// Full loop: propose (daemon fills in the base) -> approve -> apply -> live renewed +
    /// the old face enters history; a same-key retry picks up the receipt without renewing;
    /// a new proposal based on the new live can be applied again.
    #[test]
    fn propose_approve_apply_roundtrip_and_idempotent_retry() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let before = service.state();

        let proposal = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 0)
            .expect("proposal registration");
        assert_eq!(
            proposal.base_generation, before.live_generation,
            "daemon fills in the base itself"
        );
        assert_eq!(proposal.base_hash, before.live_hash);

        let approval = service
            .approve(&proposal.id, OWNER, None, 60_000, 1)
            .expect("approval");
        assert_eq!(approval.proposal_id, proposal.id);

        let outcome = service
            .apply(apply_req("k1", &proposal.id, &approval.approval_id), 2)
            .expect("apply should succeed");
        assert_eq!(outcome.phase, "executed");
        assert_eq!(outcome.receipt.status, "apply.applied");

        let after = service.state();
        assert_ne!(
            after.live_generation, before.live_generation,
            "live should have been renewed"
        );
        assert_eq!(after.history, 1, "the old face enters history");

        // Idempotent retry: same key picks up the receipt, live and history untouched
        let replay = service
            .apply(apply_req("k1", &proposal.id, &approval.approval_id), 3)
            .expect("same-key retry");
        assert_eq!(replay.phase, "replayed");
        assert_eq!(replay.receipt, outcome.receipt);
        assert_eq!(service.state().live_generation, after.live_generation);
        assert_eq!(service.state().history, 1);

        // New proposal based on the new live: the loop can continue
        let p2 = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 4)
            .expect("second proposal");
        let a2 = service
            .approve(&p2.id, OWNER, None, 60_000, 4)
            .expect("second approval");
        let o2 = service
            .apply(apply_req("k2", &p2.id, &a2.approval_id), 5)
            .expect("second apply");
        assert_eq!(o2.receipt.status, "apply.applied");
        assert_eq!(service.state().history, 2);
    }

    /// Authorization and version checks cannot be bypassed: no credential 403
    /// (approval.required), a foreign proposal, same key with a different proposal = key.mismatch
    /// (misappropriation defense), a stale proposal against the renewed live = base.conflict
    /// (decided by the daemon-filled live — the client cannot lie about its base).
    #[test]
    fn authorization_and_version_checks_cannot_be_bypassed() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let proposal = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 0)
            .expect("proposal registration");

        // No credential
        let mut noauth = apply_req("k-noauth", &proposal.id, "unused");
        noauth.approval_id = None;
        let err = service.apply(noauth, 1).unwrap_err();
        assert_eq!(err.code, "approval.required");
        assert_eq!(err.status, 403);

        // Someone else's proposal (foreign): the caller is not the owner
        let intruder = TxApplyRequest {
            idempotency_key: "k-f".to_string(),
            proposal_id: proposal.id.clone(),
            approval_id: Some("unused".to_string()),
            caller_owner: "intruder".to_string(),
        };
        let err = service.apply(intruder, 1).unwrap_err();
        assert_eq!(err.code, "proposal.foreign");

        // Apply normally after approval (content renews gen-A -> gen-B), then reuse the same key
        // with a different proposal = key.mismatch (misappropriation defense)
        let approval = service
            .approve(&proposal.id, OWNER, None, 60_000, 1)
            .expect("approval");
        service
            .apply(apply_req("k-id", &proposal.id, &approval.approval_id), 2)
            .expect("apply");
        let p_other = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 3)
            .expect("second proposal");
        let a_other = service
            .approve(&p_other.id, OWNER, None, 60_000, 3)
            .expect("second approval");
        let err = service
            .apply(apply_req("k-id", &p_other.id, &a_other.approval_id), 3)
            .unwrap_err();
        assert_eq!(err.code, "apply.key.mismatch");

        // Version check: a stale proposal (base = gen-B) against the renewed live = base.conflict
        // — register the stale proposal first, then renew with a proposal of **different content**
        // (gen-B -> gen-C); the stale proposal then hits the version gate (the daemon fills in
        // live, the client cannot lie about its base)
        let stale = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 4)
            .expect("proposal registered before renewal");
        let a_stale = service
            .approve(&stale.id, OWNER, None, 60_000, 4)
            .expect("approval");
        let mover = service
            .create_proposal(
                OWNER,
                &["routing".to_string()],
                &JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "backup"}})),
                60_000,
                4,
            )
            .expect("content-renewal proposal");
        let a_mover = service
            .approve(&mover.id, OWNER, None, 60_000, 4)
            .expect("approval");
        service
            .apply(apply_req("k-move", &mover.id, &a_mover.approval_id), 5)
            .expect("content-renewal apply");
        let err = service
            .apply(apply_req("k-stale", &stale.id, &a_stale.approval_id), 6)
            .unwrap_err();
        assert_eq!(
            err.code, "apply.base.conflict",
            "a stale proposal against the renewed live must conflict"
        );
        assert_eq!(err.status, 409);
    }

    /// Rollback loop: rollback proposal (marker scope) -> approval -> execution -> content
    /// restored to the candidate identity + reconcile closed; rolling back the rollback is also
    /// possible (the content history is bidirectional); all three reports faithful (receipt +
    /// drain plan + connection truth).
    #[test]
    fn rollback_restores_content_and_reconciles() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let boot = service.state();

        // Forward apply (content genuinely changes)
        let p1 = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 0)
            .expect("proposal");
        let a1 = service
            .approve(&p1.id, OWNER, None, 60_000, 0)
            .expect("approval");
        let fwd = service
            .apply(apply_req("k-fwd", &p1.id, &a1.approval_id), 1)
            .expect("apply");
        let after = service.state();
        assert_ne!(after.live_generation, boot.live_generation);
        let fwd_gen = fwd
            .receipt
            .generation
            .clone()
            .expect("an Applied receipt carries the product generation");

        // Rollback proposal + approval + execution
        let rp = service
            .create_rollback_proposal(OWNER, "k-fwd", 60_000, 2)
            .expect("rollback proposal");
        assert_eq!(rp.scope, vec![ROLLBACK_SCOPE_MARKER.to_string()]);
        let ra = service
            .approve(&rp.id, OWNER, None, 60_000, 2)
            .expect("rollback approval");
        let report = service
            .rollback(
                TxRollbackRequest {
                    idempotency_key: "k-rb".to_string(),
                    target_key: "k-fwd".to_string(),
                    proposal_id: rp.id,
                    approval_id: Some(ra.approval_id),
                    caller_owner: OWNER.to_string(),
                    drain_deadline_ms: Some(90_000),
                },
                3,
            )
            .expect("rollback should succeed");
        assert_eq!(report.receipt.status, "apply.applied");
        let drain = report
            .drain
            .expect("an Applied rollback carries the drain plan");
        assert_eq!(
            drain.retired_generation, fwd_gen,
            "retired generation = the original product"
        );
        assert_eq!(
            drain.readmitted_generation, boot.live_generation,
            "readmitted candidate = the boot generation"
        );
        let truth = report
            .connections
            .expect("an Applied rollback carries the connection truth");
        assert_eq!(truth.pinned_generation, fwd_gen);

        // Content restore: the live identity returns to the boot identity; reconcile closed
        let restored = service.state();
        assert_eq!(
            restored.live_generation, boot.live_generation,
            "restored to the candidate generation"
        );
        assert_eq!(
            restored.live_hash, boot.live_hash,
            "content restored verbatim"
        );
        let audit = service.audit();
        assert!(audit.reconcile.agrees);
        assert_eq!(
            audit.reconcile.applied_count, 2,
            "two Applied entries: forward + rollback"
        );

        // Rollback of the rollback: target k-rb (candidate = gen-B), history has it -> feasible
        let rp2 = service
            .create_rollback_proposal(OWNER, "k-rb", 60_000, 4)
            .expect("rollback-of-rollback proposal");
        let ra2 = service
            .approve(&rp2.id, OWNER, None, 60_000, 4)
            .expect("approval");
        let report2 = service
            .rollback(
                TxRollbackRequest {
                    idempotency_key: "k-rb2".to_string(),
                    target_key: "k-rb".to_string(),
                    proposal_id: rp2.id,
                    approval_id: Some(ra2.approval_id),
                    caller_owner: OWNER.to_string(),
                    drain_deadline_ms: None,
                },
                5,
            )
            .expect("rollback of the rollback should succeed");
        assert_eq!(report2.receipt.status, "apply.applied");
        assert_eq!(
            service.state().live_generation,
            fwd_gen,
            "content returns to the forward product"
        );
    }

    /// Proposal-time pre-checks and marker isolation: a bad patch fails explicitly at proposal
    /// time (no proposal lands); the rollback marker scope must not be used on forward
    /// proposals; an unregistered receipt is not addressable (404).
    #[test]
    fn proposal_time_gates_and_marker_isolation() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());

        // Bad patch: reported at proposal time, nothing lands
        let bad = JsonMergePatch::new(serde_json::json!({"routing": {"default_node": 42}}));
        let err = service
            .create_proposal(OWNER, &["routing".to_string()], &bad, 60_000, 0)
            .unwrap_err();
        assert_eq!(err.code, "preview.config.invalid");
        assert_eq!(
            service.state().proposals,
            0,
            "a rejected proposal lands nothing"
        );

        // The rollback marker scope is forbidden on forward proposals
        let err = service
            .create_proposal(OWNER, &["rollback".to_string()], &patch(), 60_000, 0)
            .unwrap_err();
        assert_eq!(err.code, "proposal.scope.invalid");

        // An unregistered receipt is not addressable
        let err = service
            .create_rollback_proposal(OWNER, "nope", 60_000, 0)
            .unwrap_err();
        assert_eq!(err.code, "rollback.target.unknown");
        assert_eq!(err.status, 404);
    }

    /// Audit summary: receipts in seq descending order, reconcile fields faithful, the live
    /// identity on the books.
    #[test]
    fn audit_summary_lists_receipts_newest_first() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let p = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 0)
            .expect("proposal");
        let a = service
            .approve(&p.id, OWNER, None, 60_000, 0)
            .expect("approval");
        service
            .apply(apply_req("k-a", &p.id, &a.approval_id), 1)
            .expect("apply");

        let audit = service.audit();
        assert_eq!(audit.receipts.len(), 1);
        assert_eq!(audit.receipts[0].idempotency_key, "k-a");
        assert_eq!(audit.receipts[0].status, "apply.applied");
        assert_eq!(audit.receipts[0].owner, OWNER);
        assert!(
            audit.reconcile.agrees,
            "the receipt chain closes against the live face"
        );
        assert_eq!(audit.reconcile.applied_count, 1);
        assert_eq!(audit.live_generation, service.state().live_generation);
    }

    /// preview projection surface: read-only (live unchanged, no proposal lands), diff /
    /// diagnostics faithful.
    #[test]
    fn preview_is_read_only_projection() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let before = service.state();

        let preview = service.preview(&patch(), Some(&["routing".to_string()]));
        assert!(preview.applicable);
        assert!(
            !preview.diff.is_empty(),
            "a non-empty diff is presented faithfully"
        );
        assert!(preview.scope_violations.is_empty());

        let bad = service.preview(
            &JsonMergePatch::new(serde_json::json!({"routing": {"default_node": 42}})),
            None,
        );
        assert!(
            !bad.applicable,
            "an invalid patch is reported explicitly on the diagnostics face"
        );
        assert!(!bad.diagnostics.is_empty());

        assert_eq!(
            service.state().live_generation,
            before.live_generation,
            "preview does not renew the live face"
        );
        assert_eq!(
            service.state().proposals,
            before.proposals,
            "preview does not land a proposal"
        );
    }

    /// RIL-080: the proposal registration answer carries the proposal-stage preview projection
    /// (one lock, one instant — the diff is the registration basis) and **does not echo the
    /// patch** (no patch key on the serialized surface — the caller is self-sufficient, a large
    /// patch does not bloat the answer, secret values do not gain an extra copy).
    #[test]
    fn created_proposal_carries_preview_and_omits_patch_echo() {
        let service = ConfigTxService::new(boot_config(), CapabilitySet::full());
        let created = service
            .create_proposal(OWNER, &["routing".to_string()], &patch(), 60_000, 0)
            .expect("proposal registration");
        assert!(
            created.preview.applicable,
            "the registration-surface pre-check must have passed"
        );
        assert!(
            !created.preview.diff.is_empty(),
            "diff is non-empty (default_node changed)"
        );
        assert_eq!(created.preview.diff[0].path, "routing.default_node");
        assert_eq!(created.scope, vec!["routing".to_string()]);

        let text = serde_json::to_string(&created).expect("serialization");
        let v: serde_json::Value = serde_json::from_str(&text).expect("parsing");
        assert!(
            v.get("patch").is_none(),
            "the registration answer does not echo the patch — a smaller surface"
        );
        assert!(
            v.get("preview").is_some(),
            "the preview projection is present"
        );
        assert!(v["preview"]["diff"].is_array());
    }
}
