//! Management-path watchdog (RIL-078): early warning for changes that may
//! sever the management connection, host-side timed confirmation, and
//! transactional recovery.
//!
//! **Why a watchdog is needed**: the management path (HTTP control plane /
//! MCP admin) is the only channel that can change configuration -- a bad
//! apply of the listen address / admin credentials / management toggle cuts
//! off that very channel, after which no client can fix it. The watchdog is a
//! **host-side** safety net (this module is pure logic; timers belong to the
//! host): warn before a change, open a confirmation window after it, and only
//! count it confirmed if the host's periodic probes show the management path
//! still responding within the window. No confirmation when the window expires
//! -> recover per the transaction (RIL-077 rollback).
//!
//! Structured mapping of the three sub-facets:
//!
//! 1. **Change warning** [`assess_management_risk`]: classify critical
//!    management-path segments (listen / credentials / toggle) for preview
//!    diff paths -- a hit sets `may_sever` and produces per-item advice; the
//!    host can inject extra critical prefixes (the host knows its topology,
//!    e.g. list `dns.listen` as critical when the management path rides on a
//!    DNS listener).
//! 2. **Timed confirmation** [`Watchdog::arm`] / [`Watchdog::confirm`] /
//!    [`Watchdog::miss`] / [`Watchdog::evaluate`]: arm addresses by **target
//!    receipt** (the receipt's artifact generation is the one under test -- do
//!    not trust caller-reported values); confirm must answer verbatim with the
//!    generation under test (probing the wrong one does not count); miss
//!    records an absence, not a failure; the window is supplied by the host.
//! 3. **Transactional recovery** [`Watchdog::take_recovery`]: when the window
//!    expires -> produce a `RecoveryPlan` (candidate identity = target receipt
//!    base_* -- restore per receipt, executed via RIL-077 `rollback_apply`;
//!    this module touches no IO or session ledger) ->
//!    [`Watchdog::verify_recovery`] verifies the recovery receipt is Applied
//!    and its artifact generation = candidate. Recovery failure
//!    (`RollbackError`) -> [`repair_guidance`] gives **concrete repair steps**
//!    classified by stable code (acceptance: "recovery failure gives concrete
//!    repair information").
//!
//! **Acceptance "transactional recovery and verification still work on client
//! disconnect / daemon restart"**:
//! - Client disconnect: the confirmation window is daemon-side state,
//!   independent of the client connection -- the window is not reset and
//!   misses are not cleared (tests pin down window semantics after a
//!   disconnect).
//! - Daemon restart: [`WatchdogSnapshot`] persistence belongs to the host;
//!   `resume` **does not trust the snapshot's word alone** -- the snapshot must
//!   reconcile with the receipt ledger (target receipt still on the books,
//!   still Applied, artifact generation verbatim identical) before the window
//!   is reinstated; the ledger is authoritative (same reconciliation discipline
//!   as the RIL-019 journal).
//!
//! **Boundary**: timers, management-path probes (HTTP / route liveness checks),
//! snapshot persistence, and rollback execution all belong to the host and
//! control plane (RIL-079/081 wiring); the blind-overwrite guard is the same
//! as RIL-077 -- verify live has not moved before producing a recovery plan
//! (`watchdog.live.moved`).

use serde::{Deserialize, Serialize};

use crate::apply::{ApplyLedger, ApplyStatus};

/// Stable reason code: invalid input label.
pub const CODE_WATCHDOG_INPUT_INVALID: &str = "watchdog.input.invalid";
/// Stable reason code: invalid confirmation window (zero or above the limit).
pub const CODE_WATCHDOG_WINDOW_INVALID: &str = "watchdog.window.invalid";
/// Stable reason code: confirmation generation differs from the one under
/// test (probing the wrong object does not count as confirmation).
pub const CODE_WATCHDOG_GENERATION_MISMATCH: &str = "watchdog.generation.mismatch";
/// Stable reason code: window already expired -- a late confirmation does not
/// clear the window (recovery is due).
pub const CODE_WATCHDOG_WINDOW_EXPIRED: &str = "watchdog.window.expired";
/// Stable reason code: confirmation window not yet due -- the watchdog does
/// not exit early.
pub const CODE_WATCHDOG_NOT_DUE: &str = "watchdog.not.due";
/// Stable reason code: target receipt not on the books (pruned).
pub const CODE_WATCHDOG_TARGET_UNKNOWN: &str = "watchdog.target.unknown";
/// Stable reason code: target receipt is no longer the Applied/artifact from
/// when it was under test (transactional state has changed).
pub const CODE_WATCHDOG_TARGET_GONE: &str = "watchdog.target.gone";
/// Stable reason code: live has moved -- restoring the pre-test state would
/// blindly overwrite out-of-band changes.
pub const CODE_WATCHDOG_LIVE_MOVED: &str = "watchdog.live.moved";
/// Stable reason code: recovery verification mismatch (receipt not registered /
/// not Applied / artifact generation differs).
pub const CODE_WATCHDOG_VERIFY_MISMATCH: &str = "watchdog.verify.mismatch";

/// Default confirmation window (the host may override; advisory only -- the
/// window itself is supplied by the host).
pub const WATCHDOG_DEFAULT_WINDOW_MS: u64 = 30_000;
/// Confirmation window ceiling (above it, reject -- the watchdog is not a
/// permanently pending state).
pub const WATCHDOG_MAX_WINDOW_MS: u64 = 3_600_000;

// -- 1 Change warning (deliverable 1: warning for changes that may sever the
//    management connection) --

/// Management-path risk category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementRiskKind {
    /// Listener surface (address / port / bind) -- a bad change removes the path
    Listen,
    /// Credential surface (admin token / password / auth) -- a bad change makes
    /// the path refuse to respond
    Auth,
    /// Toggle surface (enable / disable) -- turning it off takes the path down
    Toggle,
}

impl ManagementRiskKind {
    /// Stable category code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            ManagementRiskKind::Listen => "watchdog.risk.listen",
            ManagementRiskKind::Auth => "watchdog.risk.auth",
            ManagementRiskKind::Toggle => "watchdog.risk.toggle",
        }
    }
}

/// A single management-path risk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementRisk {
    /// Triggering path (diff path or extra critical segment injected by the host)
    pub path: String,
    /// Risk category
    pub kind: ManagementRiskKind,
    /// Per-item advice
    pub advice: &'static str,
}

/// Management-path risk assessment (called before apply -- wired to RIL-074
/// preview diff paths).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagementAssessment {
    /// Whether the management path may be severed (true if any risk hits)
    pub may_sever: bool,
    /// Matched critical paths (the host uses these to decide whether to arm a
    /// confirmation window)
    pub critical_paths: Vec<String>,
    /// Per-risk details
    pub risks: Vec<ManagementRisk>,
    /// Summary advice (fixed text)
    pub advice: &'static str,
}

const ASSESSMENT_ADVICE: &str =
    "This change may sever the management path -- after apply, immediately arm a confirmation window using the artifact receipt (Watchdog::arm); within the window the host periodically probes that the management path still responds";

/// Change warning: classify critical management-path segments in diff paths.
/// `extra_critical` is a list of extra critical segment prefixes injected by
/// the host (the host knows its topology, e.g. list `"dns.listen"` as critical
/// when the management path rides on a DNS listener). Hits are classified as
/// follows: listen/host/port/bind -> Listen; token/password/auth/secret/credential
/// -> Auth; enable/disable -> Toggle (a prefix hit is treated as a host-injected
/// segment, category Listen -- injected segments indicate listener topology).
pub fn assess_management_risk(
    diff_paths: &[&str],
    extra_critical: &[&str],
) -> ManagementAssessment {
    let mut assessment = ManagementAssessment::default();
    for path in diff_paths {
        if let Some(kind) = classify_management_path(path) {
            assessment.risks.push(ManagementRisk {
                path: (*path).to_string(),
                kind,
                advice: risk_advice(kind),
            });
            assessment.critical_paths.push((*path).to_string());
        }
    }
    for prefix in extra_critical {
        if prefix.is_empty() {
            continue;
        }
        let hit = diff_paths.iter().any(|p| {
            p == prefix
                || p.starts_with(&format!("{prefix}."))
                || p.starts_with(&format!("{prefix}/"))
        });
        if hit {
            assessment.risks.push(ManagementRisk {
                path: (*prefix).to_string(),
                kind: ManagementRiskKind::Listen,
                advice: risk_advice(ManagementRiskKind::Listen),
            });
            assessment.critical_paths.push((*prefix).to_string());
        }
    }
    assessment.may_sever = !assessment.risks.is_empty();
    if assessment.may_sever {
        assessment.advice = ASSESSMENT_ADVICE;
    }
    assessment
}

/// Critical segment classification (by sub-segment keyword within the
/// `management` block; no match for other paths).
fn classify_management_path(path: &str) -> Option<ManagementRiskKind> {
    let top = path.split(['.', '/']).next()?;
    if top != "management" {
        return None;
    }
    let lower = path.to_lowercase();
    if ["token", "password", "auth", "secret", "credential"]
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return Some(ManagementRiskKind::Auth);
    }
    if ["enable", "disable"].iter().any(|kw| lower.contains(kw)) {
        return Some(ManagementRiskKind::Toggle);
    }
    if ["listen", "host", "port", "bind"]
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return Some(ManagementRiskKind::Listen);
    }
    None
}

fn risk_advice(kind: ManagementRiskKind) -> &'static str {
    match kind {
        ManagementRiskKind::Listen => {
            "Listener surface change -- confirm the new address is reachable before arming the window; the old address is kept only in the rollback candidate"
        }
        ManagementRiskKind::Auth => {
            "Credential surface change -- verify the new credential is usable on the host side first; the old credential is not kept in the reporting surface (redaction discipline)"
        }
        ManagementRiskKind::Toggle => {
            "Toggle surface change -- before disabling the management path, prepare an out-of-band recovery path (host-side periodic probing + rollback candidate)"
        }
    }
}

// -- 2/3 Timed confirmation and transactional recovery (deliverables 2/3) --

/// Confirming state (daemon-side -- unrelated to the client connection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogSnapshot {
    /// Idempotency key of the apply under test (receipt addressing)
    pub receipt_key: String,
    /// Artifact generation under test (taken from the receipt -- caller
    /// reports are not trusted)
    pub generation: String,
    /// Arm time (epoch milliseconds)
    pub armed_ms: u64,
    /// Confirmation deadline (epoch milliseconds -- not reset on restart)
    pub deadline_ms: u64,
    /// Miss count within the window
    pub misses: u32,
}

/// Internal confirming state (same shape as the snapshot -- the snapshot is its
/// persistence face).
type ConfirmingState = WatchdogSnapshot;

/// Watchdog verdict (the read side of the host's timer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogVerdict {
    /// No confirmation window
    Idle,
    /// Confirming -- window not yet due
    Confirming {
        /// Receipt key under test
        receipt_key: String,
        /// Generation under test
        generation: String,
        /// Window remaining (milliseconds)
        remaining_ms: u64,
        /// Miss count
        misses: u32,
    },
    /// Window expired without confirmation -- recovery is due
    Due {
        /// Receipt key under test
        receipt_key: String,
        /// Generation under test
        generation: String,
        /// Milliseconds overdue
        overdue_ms: u64,
        /// Miss count
        misses: u32,
    },
}

/// Transactional recovery plan (restore per receipt -- execution belongs to
/// RIL-077 `rollback_apply`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// Idempotency key of the apply under test
    pub receipt_key: String,
    /// Recovery candidate generation (= target receipt base_generation --
    /// restore per receipt)
    pub candidate_generation: String,
    /// Recovery candidate digest (= target receipt base_hash)
    pub candidate_hash: String,
    /// Retired generation (= target receipt artifact -- existing sessions are
    /// pinned to it, and recovery likewise does not restore connections: see
    /// [`crate::rollback::CONNECTION_TRUTH_STATEMENT`])
    pub retired_generation: String,
    /// Miss count within the window (observation surface for the recovery
    /// decision)
    pub misses: u32,
    /// Pre-execution guidance (fixed steps)
    pub guidance: Vec<&'static str>,
}

/// Resume outcome verdict (acceptance surface for the daemon-restart half).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// No snapshot -- idle
    Idle,
    /// Snapshot agrees with the ledger -- window reinstated as-is (deadline
    /// not reset)
    Reinstated {
        /// Receipt key under test
        receipt_key: String,
        /// Generation under test
        generation: String,
        /// Original deadline (not reset)
        deadline_ms: u64,
    },
    /// Snapshot disagrees with the ledger (receipt pruned / not Applied /
    /// artifact generation differs)
    /// — the transactional state has changed, so confirmation is voided and
    /// the window is dropped (the snapshot's word alone is not trusted)
    TargetGone {
        /// Receipt key under test
        receipt_key: String,
        /// Stable mismatch code (`watchdog.target.unknown` /
        /// `watchdog.target.gone`)
        code: &'static str,
    },
}

/// Watchdog error (wording may evolve, `code()` stays constant).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WatchdogError {
    /// Invalid input label
    #[error("{CODE_WATCHDOG_INPUT_INVALID}: invalid input field: {field}")]
    InputInvalid {
        /// Human-readable field name (stable literal)
        field: &'static str,
    },
    /// Invalid confirmation window
    #[error("{CODE_WATCHDOG_WINDOW_INVALID}: confirmation window must be in (0, {WATCHDOG_MAX_WINDOW_MS}] milliseconds")]
    WindowInvalid,
    /// Confirmation generation mismatch
    #[error("{CODE_WATCHDOG_GENERATION_MISMATCH}: confirmation generation differs from the generation under test -- probing the wrong object does not count")]
    GenerationMismatch,
    /// Window already expired
    #[error("{CODE_WATCHDOG_WINDOW_EXPIRED}: confirmation window already due -- a late confirmation does not clear the window, recovery is due")]
    WindowExpired,
    /// Not yet due
    #[error("{CODE_WATCHDOG_NOT_DUE}: confirmation window not yet due -- the watchdog does not exit early")]
    NotDue,
    /// Target receipt not on the books
    #[error("{CODE_WATCHDOG_TARGET_UNKNOWN}: target receipt key has no ledger record")]
    TargetUnknown,
    /// Target receipt transactional state has changed
    #[error("{CODE_WATCHDOG_TARGET_GONE}: target receipt is no longer the Applied/artifact from when it was under test -- the transactional state has changed")]
    TargetGone,
    /// Live has moved (blind-overwrite guard)
    #[error("{CODE_WATCHDOG_LIVE_MOVED}: live generation has moved -- recovery would blindly overwrite out-of-band changes; verify before deciding")]
    LiveMoved,
    /// Recovery verification mismatch
    #[error("{CODE_WATCHDOG_VERIFY_MISMATCH}: recovery verification mismatch: {detail}")]
    VerifyMismatch {
        /// Human-readable detail (stable code combination, no sensitive values)
        detail: String,
    },
}

impl WatchdogError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            WatchdogError::InputInvalid { .. } => CODE_WATCHDOG_INPUT_INVALID,
            WatchdogError::WindowInvalid => CODE_WATCHDOG_WINDOW_INVALID,
            WatchdogError::GenerationMismatch => CODE_WATCHDOG_GENERATION_MISMATCH,
            WatchdogError::WindowExpired => CODE_WATCHDOG_WINDOW_EXPIRED,
            WatchdogError::NotDue => CODE_WATCHDOG_NOT_DUE,
            WatchdogError::TargetUnknown => CODE_WATCHDOG_TARGET_UNKNOWN,
            WatchdogError::TargetGone => CODE_WATCHDOG_TARGET_GONE,
            WatchdogError::LiveMoved => CODE_WATCHDOG_LIVE_MOVED,
            WatchdogError::VerifyMismatch { .. } => CODE_WATCHDOG_VERIFY_MISMATCH,
        }
    }
}

/// Management-path watchdog (pure state machine -- timers and probes belong to
/// the host).
#[derive(Debug, Default, Clone)]
pub struct Watchdog {
    /// Confirming state (None = idle)
    confirming: Option<ConfirmingState>,
}

impl Watchdog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether currently in a confirmation window (snapshot read side -- for
    /// host persistence).
    pub fn snapshot(&self) -> Option<WatchdogSnapshot> {
        self.confirming.clone()
    }

    /// Open a confirmation window (deliverable 2): address by target receipt --
    /// the generation under test is taken from the receipt, caller reports are
    /// not trusted. The receipt must be on the books and Applied; the window
    /// must be in (0, [`WATCHDOG_MAX_WINDOW_MS`]]. A later arm overrides the
    /// previous window (same discipline as RIL-023 "later event overrides
    /// earlier state" -- the window follows the most recent change that might
    /// sever the path).
    pub fn arm(
        &mut self,
        ledger: &ApplyLedger,
        receipt_key: &str,
        window_ms: u64,
        now_ms: u64,
    ) -> Result<WatchdogSnapshot, WatchdogError> {
        validate_label(receipt_key).map_err(|_| WatchdogError::InputInvalid {
            field: "receipt_key",
        })?;
        if window_ms == 0 || window_ms > WATCHDOG_MAX_WINDOW_MS {
            return Err(WatchdogError::WindowInvalid);
        }
        let receipt = ledger
            .receipt(receipt_key)
            .ok_or(WatchdogError::TargetUnknown)?;
        if receipt.status != ApplyStatus::Applied {
            return Err(WatchdogError::TargetGone);
        }
        let generation = receipt.generation.clone().unwrap_or_default();
        if generation.is_empty() {
            return Err(WatchdogError::TargetGone);
        }
        let state = ConfirmingState {
            receipt_key: receipt_key.to_string(),
            generation,
            armed_ms: now_ms,
            deadline_ms: now_ms.saturating_add(window_ms),
            misses: 0,
        };
        self.confirming = Some(state.clone());
        Ok(state)
    }

    /// Host probe succeeded -- confirm the response (deliverable 2): the
    /// generation must match the one under test verbatim (probing the wrong
    /// generation does not count); a late confirmation does not clear the
    /// window (recovery is due).
    pub fn confirm(&mut self, generation: &str, now_ms: u64) -> Result<(), WatchdogError> {
        let Some(state) = self.confirming.as_ref() else {
            return Err(WatchdogError::NotDue);
        };
        validate_label(generation).map_err(|_| WatchdogError::InputInvalid {
            field: "generation",
        })?;
        if generation != state.generation {
            return Err(WatchdogError::GenerationMismatch);
        }
        if now_ms >= state.deadline_ms {
            return Err(WatchdogError::WindowExpired);
        }
        self.confirming = None;
        Ok(())
    }

    /// Host probe failed -- record a miss (deliverable 2): do not declare
    /// failure immediately (transient blips are tolerated); the verdict is
    /// rendered at the deadline by [`Watchdog::evaluate`].
    pub fn miss(&mut self, reason: &str, now_ms: u64) -> Result<(), WatchdogError> {
        let Some(state) = self.confirming.as_mut() else {
            return Err(WatchdogError::NotDue);
        };
        validate_label(reason).map_err(|_| WatchdogError::InputInvalid { field: "reason" })?;
        if now_ms >= state.deadline_ms {
            return Err(WatchdogError::WindowExpired);
        }
        state.misses = state.misses.saturating_add(1);
        Ok(())
    }

    /// Host timer reading (deliverable 2).
    pub fn evaluate(&self, now_ms: u64) -> WatchdogVerdict {
        let Some(state) = self.confirming.as_ref() else {
            return WatchdogVerdict::Idle;
        };
        if now_ms < state.deadline_ms {
            WatchdogVerdict::Confirming {
                receipt_key: state.receipt_key.clone(),
                generation: state.generation.clone(),
                remaining_ms: state.deadline_ms - now_ms,
                misses: state.misses,
            }
        } else {
            WatchdogVerdict::Due {
                receipt_key: state.receipt_key.clone(),
                generation: state.generation.clone(),
                overdue_ms: now_ms - state.deadline_ms,
                misses: state.misses,
            }
        }
    }

    /// Window expired -> transactional recovery plan (deliverable 3):
    /// candidate identity = target receipt base_* (restore per receipt);
    /// verify live has not moved (blind-overwrite guard); recheck that the
    /// target receipt is still Applied with an identical artifact (the
    /// transactional state has not changed). Producing the plan clears the
    /// window (one-shot handoff -- repeated requests get `watchdog.not.due`).
    pub fn take_recovery(
        &mut self,
        ledger: &ApplyLedger,
        live_generation: &str,
        now_ms: u64,
    ) -> Result<RecoveryPlan, WatchdogError> {
        let Some(state) = self.confirming.as_ref() else {
            return Err(WatchdogError::NotDue);
        };
        if now_ms < state.deadline_ms {
            return Err(WatchdogError::NotDue);
        }
        validate_label(live_generation).map_err(|_| WatchdogError::InputInvalid {
            field: "live_generation",
        })?;
        if live_generation != state.generation {
            return Err(WatchdogError::LiveMoved);
        }
        let receipt = ledger
            .receipt(&state.receipt_key)
            .ok_or(WatchdogError::TargetUnknown)?;
        if receipt.status != ApplyStatus::Applied
            || receipt.generation.as_deref() != Some(state.generation.as_str())
        {
            return Err(WatchdogError::TargetGone);
        }
        let plan = RecoveryPlan {
            receipt_key: state.receipt_key.clone(),
            candidate_generation: receipt.base_generation.clone(),
            candidate_hash: receipt.base_hash.clone(),
            retired_generation: state.generation.clone(),
            misses: state.misses,
            guidance: RECOVERY_GUIDANCE.to_vec(),
        };
        self.confirming = None;
        Ok(plan)
    }

    /// Recovery verification (acceptance "recover and verify"): called after
    /// the host executes the rollback -- the recovery receipt must be on the
    /// books, Applied, with artifact generation = candidate.
    pub fn verify_recovery(
        &self,
        ledger: &ApplyLedger,
        recovery_key: &str,
        expected_generation: &str,
    ) -> Result<(), WatchdogError> {
        validate_label(recovery_key).map_err(|_| WatchdogError::InputInvalid {
            field: "recovery_key",
        })?;
        validate_label(expected_generation).map_err(|_| WatchdogError::InputInvalid {
            field: "expected_generation",
        })?;
        let Some(receipt) = ledger.receipt(recovery_key) else {
            return Err(WatchdogError::VerifyMismatch {
                detail: "recovery receipt not on the books (rollback not executed or key mismatch)"
                    .to_string(),
            });
        };
        if receipt.status != ApplyStatus::Applied {
            return Err(WatchdogError::VerifyMismatch {
                detail: format!(
                    "recovery receipt is not Applied (status {})",
                    receipt.status.code()
                ),
            });
        }
        if receipt.generation.as_deref() != Some(expected_generation) {
            return Err(WatchdogError::VerifyMismatch {
                detail: format!(
                    "recovery artifact generation mismatch (expected {expected_generation}, actual {})",
                    receipt.generation_or_empty()
                ),
            });
        }
        Ok(())
    }

    /// Daemon-restart recovery (acceptance "transactional recovery and
    /// verification still work on daemon restart"): the snapshot must
    /// reconcile with the receipt ledger -- the target receipt must be on the
    /// books, Applied, with a verbatim identical artifact generation before
    /// the window is reinstated (deadline not reset); on mismatch, drop the
    /// window outright (the ledger is authoritative; the snapshot's word
    /// alone is not trusted).
    pub fn resume(
        &mut self,
        snapshot: Option<WatchdogSnapshot>,
        ledger: &ApplyLedger,
    ) -> ResumeOutcome {
        let Some(snapshot) = snapshot else {
            return ResumeOutcome::Idle;
        };
        let Some(receipt) = ledger.receipt(&snapshot.receipt_key) else {
            self.confirming = None;
            return ResumeOutcome::TargetGone {
                receipt_key: snapshot.receipt_key,
                code: CODE_WATCHDOG_TARGET_UNKNOWN,
            };
        };
        if receipt.status != ApplyStatus::Applied
            || receipt.generation.as_deref() != Some(snapshot.generation.as_str())
        {
            self.confirming = None;
            return ResumeOutcome::TargetGone {
                receipt_key: snapshot.receipt_key,
                code: CODE_WATCHDOG_TARGET_GONE,
            };
        }
        self.confirming = Some(snapshot.clone());
        ResumeOutcome::Reinstated {
            receipt_key: snapshot.receipt_key,
            generation: snapshot.generation,
            deadline_ms: snapshot.deadline_ms,
        }
    }
}

const RECOVERY_GUIDANCE: &[&str] = &[
    "Restore candidate content from the publish journal staging/retention directory (<state_dir>/generations/<generation_id>)",
    "Re-propose based on the live surface and obtain approval (the original apply credential has been consumed)",
    "Execute rollback_apply with a new idempotency key -- candidate identity is verified verbatim",
    "Recovery likewise does not restore connections -- existing session migration is governed by the drain deadline (RIL-023)",
];

/// Recovery-failure repair guidance (acceptance "recovery failure gives
/// concrete repair information"): concrete steps classified by stable code --
/// unknown codes follow the default three-way reconciliation (live / disk /
/// receipt).
pub fn repair_guidance(code: &str) -> Vec<&'static str> {
    match code {
        "rollback.live.moved" | "watchdog.live.moved" => vec![
            "Verify the source of the live state (manual edit / subscription refresh / later apply) -- do not force a rollback",
            "Re-propose based on the new live state and re-decide (out-of-band changes require an explicit rebase)",
            "Reconcile: ApplyLedger::reconcile(live_generation) to find divergence between the receipt trail and live",
        ],
        "rollback.candidate.mismatch" => vec![
            "Restore the candidate again from the publish journal staging/retention directory (<state_dir>/generations/<generation_id>)",
            "Verify the candidate digest matches the target receipt base_hash verbatim, then retry with a new rollback key",
        ],
        "rollback.target.not_applied" | "rollback.target.unknown" | "rollback.target.foreign" => vec![
            "Target receipt cannot be rolled back (not Applied / not on the books / belongs to another) -- first check the receipt key you have",
            "Reconcile with PublishCoordinator::reconcile() to explain the disk directory vs. live generation",
        ],
        "apply.execute.failed" => vec![
            "Check side_effects ownership registration and reverse-undo status (OS-side compensation belongs to the executor)",
            "Manual recovery: restore candidate content from the retained generation directory, then re-propose against the candidate",
            "Reconcile the publish journal (publish is the commit point -- uncommitted means void)",
        ],
        "apply.capacity" => vec![
            "First run ApplyLedger::prune_older_than to reclaim receipts outside the window, then retry with a new idempotency key",
        ],
        "apply.base.conflict" | "apply.hash.conflict" => vec![
            "Live has moved / content drifted -- the old proposal is void; re-propose based on the current live state",
        ],
        code if code.starts_with("approval.") => vec![
            "Rollback needs fresh authorization: re-propose based on the live state and obtain approval (the old credential is consumed or mismatched)",
            "Bounded automation may self-approve within a PreauthorizedGrant (bounded by uses and deadline)",
        ],
        code if code.starts_with("proposal.") => vec![
            "Proposal is stale / out of scope / missing -- create a new proposal (TTL cap 24h) and then seek approval",
        ],
        _ => vec![
            "Default three-way reconciliation: live (ApplyLedger::reconcile) / disk (PublishCoordinator::reconcile) / receipt (ApplyLedger::receipt)",
            "Once all three agree, re-propose against the candidate; if still failing, repair the management path out of band and reconcile manually",
        ],
    }
}

/// Label discipline (same as the apply / rollback / proposal / approval faces).
fn validate_label(field: &str) -> Result<(), &'static str> {
    if field.is_empty() || field.chars().count() > 128 {
        return Err(CODE_WATCHDOG_INPUT_INVALID);
    }
    if field.chars().any(char::is_control) {
        return Err(CODE_WATCHDOG_INPUT_INVALID);
    }
    Ok(())
}

#[cfg(test)]
mod watchdog_tests {
    use super::*;
    use crate::apply::{ApplyRequest, ApplyResult, ExecutionOutcome, APPLY_LABEL_MAX_CHARS};
    use crate::approval::ApprovalAuthority;
    use crate::approval::ProposalApproval;
    use crate::patch::JsonMergePatch;
    use crate::proposal::ProposalStore;
    use crate::proposal::{new_proposal_id, ProposalInput};

    const OWNER: &str = "cli:local";
    const GEN_A: &str = "gen-a";
    const GEN_B: &str = "gen-b";
    const HASH_A: &str = "hash-a";
    const HASH_B: &str = "hash-b";

    fn input_on(gen_id: &str, hash: &str) -> ProposalInput {
        ProposalInput {
            base_generation: gen_id.to_string(),
            base_hash: hash.to_string(),
            owner: OWNER.to_string(),
            scope: vec!["management".to_string()],
            patch: JsonMergePatch::new(
                serde_json::json!({"management": {"listen": "127.0.0.1:9100"}}),
            ),
            ttl_ms: 600_000,
        }
    }

    /// Apply gen-A -> gen-B and return the receipt key under test (idempotency
    /// key "k-sev").
    fn seed_severing_apply(
        ledger: &mut ApplyLedger,
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
    ) -> String {
        let p = proposals
            .create(new_proposal_id(), input_on(GEN_A, HASH_A), 0)
            .expect("register proposal");
        let a: ProposalApproval = approvals.approve(&p, None, 0, 600_000).expect("approve");
        let req = ApplyRequest {
            idempotency_key: "k-sev".to_string(),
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
            .expect("severing apply succeeds")
        {
            ApplyResult::Executed(_) => "k-sev".to_string(),
            _ => panic!("expected Executed"),
        }
    }

    /// Deliverable 1: critical management-path segment classification
    /// (listen/credentials/toggle/host-injected prefixes).
    #[test]
    fn risk_assessment_flags_management_paths() {
        let assessment = assess_management_risk(
            &[
                "management.listen",
                "management.admin_token",
                "management.enable",
                "routing.default_node",
            ],
            &["dns.listen"],
        );
        assert!(assessment.may_sever);
        assert_eq!(
            assessment.critical_paths,
            vec![
                "management.listen".to_string(),
                "management.admin_token".to_string(),
                "management.enable".to_string()
            ]
        );
        let kinds: Vec<&str> = assessment.risks.iter().map(|r| r.kind.code()).collect();
        assert_eq!(
            kinds,
            vec![
                "watchdog.risk.listen",
                "watchdog.risk.auth",
                "watchdog.risk.toggle"
            ]
        );
        assert!(
            assessment.advice.contains("confirmation window"),
            "summary advice names the confirmation window"
        );

        // No management-path change: no warning; an injected segment warns only
        // when it hits a diff path
        let plain = assess_management_risk(&["routing.default_node"], &[]);
        assert!(!plain.may_sever);
        assert!(plain.advice.is_empty(), "no risk means no warning");
        let injected_miss = assess_management_risk(&["udp.ipv6"], &["dns.listen"]);
        assert!(
            !injected_miss.may_sever,
            "injected segment not in diff means no warning"
        );
    }

    /// Deliverable 2: arm -> Confirming -> verbatim confirm clears window ->
    /// Idle.
    #[test]
    fn arm_and_confirm_roundtrip() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        let state = watchdog
            .arm(&ledger, &key, WATCHDOG_DEFAULT_WINDOW_MS, 100)
            .expect("arm window");
        assert_eq!(
            state.generation, GEN_B,
            "generation under test comes from the receipt"
        );
        assert_eq!(state.deadline_ms, 100 + WATCHDOG_DEFAULT_WINDOW_MS);

        match watchdog.evaluate(200) {
            WatchdogVerdict::Confirming {
                receipt_key,
                generation,
                remaining_ms,
                misses,
            } => {
                assert_eq!(receipt_key, "k-sev");
                assert_eq!(generation, GEN_B);
                assert!(remaining_ms > 0);
                assert_eq!(misses, 0);
            }
            other => panic!("expected Confirming: {other:?}"),
        }

        // Probing the wrong generation does not count as confirmation
        let err = watchdog.confirm(GEN_A, 200).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_GENERATION_MISMATCH);

        watchdog.confirm(GEN_B, 200).expect("confirm");
        assert!(matches!(watchdog.evaluate(300), WatchdogVerdict::Idle));
        assert!(watchdog.snapshot().is_none());
    }

    /// A late confirmation does not clear the window (recovery is due);
    /// invalid windows (zero/above ceiling) are rejected.
    #[test]
    fn late_confirm_and_invalid_window_rejected() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        let err = watchdog.arm(&ledger, &key, 0, 0).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_WINDOW_INVALID);
        let err = watchdog
            .arm(&ledger, &key, WATCHDOG_MAX_WINDOW_MS + 1, 0)
            .unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_WINDOW_INVALID);

        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");
        let err = watchdog.confirm(GEN_B, 1_100).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_WINDOW_EXPIRED);
        assert!(
            matches!(watchdog.evaluate(1_100), WatchdogVerdict::Due { .. }),
            "late confirmation does not clear the window -- recovery is due"
        );
    }

    /// Misses accrue and are judged at the deadline; take_recovery produces a
    /// transactional plan and clears the window (one-shot).
    #[test]
    fn misses_accrue_and_recovery_plan_is_transactional() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");
        watchdog
            .miss("connection refused", 300)
            .expect("record miss");
        watchdog.miss("timeout", 500).expect("record miss");
        assert!(matches!(
            watchdog.evaluate(600),
            WatchdogVerdict::Confirming { misses: 2, .. }
        ));

        // Recovery requested before due: the watchdog does not exit early
        let err = watchdog.take_recovery(&ledger, GEN_B, 600).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_NOT_DUE);

        // At the deadline: plan candidate = receipt base_* (restore per
        // receipt), clearing the window once
        let plan = watchdog
            .take_recovery(&ledger, GEN_B, 1_200)
            .expect("produce recovery plan at deadline");
        assert_eq!(plan.receipt_key, "k-sev");
        assert_eq!(plan.candidate_generation, GEN_A);
        assert_eq!(plan.candidate_hash, HASH_A);
        assert_eq!(plan.retired_generation, GEN_B);
        assert_eq!(plan.misses, 2);
        assert!(!plan.guidance.is_empty(), "pre-execution guidance present");
        assert!(
            matches!(watchdog.evaluate(1_300), WatchdogVerdict::Idle),
            "handing off the plan clears the window"
        );
        let err = watchdog.take_recovery(&ledger, GEN_B, 1_300).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_NOT_DUE, "one-shot handoff");
    }

    /// The blind-overwrite guard also applies to recovery: no plan is produced
    /// after live has moved.
    #[test]
    fn recovery_refuses_when_live_moved() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");
        let err = watchdog.take_recovery(&ledger, "gen-x", 1_200).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_LIVE_MOVED);
    }

    /// Acceptance "transactional recovery and verification still work on client
    /// disconnect": the window is daemon-side state -- disconnect does not
    /// affect window semantics (not reset, not zeroed), and after a miss the
    /// window can still confirm.
    #[test]
    fn client_disconnect_does_not_reset_window() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");

        // Client disconnect (the pure module has nothing to do -- the window
        // is unaffected by any client event)
        watchdog.miss("client gone", 400).expect("record miss");
        // Probe succeeds after reconnection: the window keeps its original
        // deadline and the confirmation is valid
        watchdog
            .confirm(GEN_B, 900)
            .expect("confirm within original window");
        assert!(matches!(watchdog.evaluate(1_000), WatchdogVerdict::Idle));
    }

    /// Acceptance "transactional recovery and verification still work on daemon
    /// restart": snapshot reconciles with the ledger -- on agreement the window
    /// is reinstated (deadline not reset); on mismatch it is dropped (the ledger
    /// is authoritative; the snapshot's word alone is not trusted -- a tampered
    /// generation or a pruned receipt both yield TargetGone).
    #[test]
    fn restart_resumes_only_when_snapshot_agrees_with_ledger() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        let armed = watchdog
            .arm(&ledger, &key, 10_000, 100)
            .expect("arm window");

        // -- daemon restart: new process, new watchdog, snapshot read back from
        //    persistence --
        let mut restarted = Watchdog::new();
        match restarted.resume(Some(armed.clone()), &ledger) {
            ResumeOutcome::Reinstated {
                receipt_key,
                generation,
                deadline_ms,
            } => {
                assert_eq!(receipt_key, "k-sev");
                assert_eq!(generation, GEN_B);
                assert_eq!(deadline_ms, armed.deadline_ms, "deadline not reset");
            }
            other => panic!("expected Reinstated: {other:?}"),
        }
        // After reinstatement, a recovery plan is produced at the deadline as
        // usual
        let plan = restarted
            .take_recovery(&ledger, GEN_B, 10_200)
            .expect("recover at deadline");
        assert_eq!(plan.candidate_generation, GEN_A);

        // -- Snapshot generation tampered with: disagrees with the ledger,
        //    drop the window --
        let mut tampered = armed.clone();
        tampered.generation = "gen-fake".to_string();
        let mut w2 = Watchdog::new();
        match w2.resume(Some(tampered), &ledger) {
            ResumeOutcome::TargetGone { code, .. } => assert_eq!(code, CODE_WATCHDOG_TARGET_GONE),
            other => panic!("expected TargetGone: {other:?}"),
        }
        assert!(w2.snapshot().is_none(), "no window after dropping");

        // -- Receipt pruned: TargetUnknown --
        let mut prunable = ApplyLedger::new();
        let mut props = ProposalStore::new();
        let mut appr = ApprovalAuthority::new();
        let key2 = seed_severing_apply_named(&mut prunable, &mut props, &mut appr, "k-prune");
        let mut w3 = Watchdog::new();
        let armed3 = w3.arm(&prunable, &key2, 10_000, 100).expect("arm window");
        prunable.prune_older_than(10_000, 100);
        match w3.resume(Some(armed3), &prunable) {
            ResumeOutcome::TargetGone { code, .. } => {
                assert_eq!(code, CODE_WATCHDOG_TARGET_UNKNOWN)
            }
            other => panic!("expected TargetUnknown: {other:?}"),
        }

        // No snapshot: Idle
        assert!(matches!(
            Watchdog::new().resume(None, &ledger),
            ResumeOutcome::Idle
        ));
    }

    /// Acceptance "recover and verify" full cycle: plan -> rollback_apply
    /// execution -> verify_recovery checks the recovery receipt is Applied with
    /// artifact = candidate; failing receipts yield a verification mismatch.
    #[test]
    fn recovery_executes_via_rollback_and_verifies() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");
        let plan = watchdog
            .take_recovery(&ledger, GEN_B, 1_200)
            .expect("recover at deadline");

        // Follow the plan through the RIL-077 rollback (new proposal + new
        // credential, based on live gen-B)
        let p = proposals
            .create(new_proposal_id(), input_on(GEN_B, HASH_B), 2)
            .expect("register rollback proposal");
        let a = approvals
            .approve(&p, None, 2, 600_000)
            .expect("approve rollback");
        let report = crate::rollback::rollback_apply(
            &mut ledger,
            &mut proposals,
            &mut approvals,
            crate::rollback::RollbackRequest {
                idempotency_key: "k-recover".to_string(),
                target_key: plan.receipt_key.clone(),
                proposal_id: p.id,
                approval_id: Some(a.approval_id),
                caller_owner: OWNER.to_string(),
                live_generation: GEN_B.to_string(),
                live_hash: HASH_B.to_string(),
                candidate_generation: plan.candidate_generation.clone(),
                candidate_hash: plan.candidate_hash.clone(),
                drain_deadline_ms: Some(6_000),
            },
            3,
            |_| {
                Ok(crate::rollback::RollbackExecution {
                    generation_id: plan.candidate_generation.clone(),
                    os_applied: true,
                    capabilities_validated: true,
                })
            },
        )
        .expect("recovery rollback succeeds");

        // Verify: recovery receipt Applied with artifact = candidate
        watchdog
            .verify_recovery(&ledger, "k-recover", &plan.candidate_generation)
            .expect("recovery verification passes");
        assert_eq!(report.receipt.generation_or_empty(), GEN_A);

        // Failing recovery verification mismatches (wrong key / wrong
        // generation)
        let err = watchdog
            .verify_recovery(&ledger, "k-missing", GEN_A)
            .unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_VERIFY_MISMATCH);
        let err = watchdog
            .verify_recovery(&ledger, "k-recover", GEN_B)
            .unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_VERIFY_MISMATCH);
    }

    /// Acceptance "recovery failure gives concrete repair information":
    /// concrete steps classified by stable code, with unknown codes falling
    /// back to the default three-way reconciliation.
    #[test]
    fn repair_guidance_maps_failure_codes_concretely() {
        let cases: Vec<(&str, &str)> = vec![
            ("rollback.live.moved", "rebase"),
            ("rollback.candidate.mismatch", "journal"),
            (
                "rollback.target.not_applied",
                "PublishCoordinator::reconcile",
            ),
            ("apply.execute.failed", "side_effects"),
            ("apply.capacity", "prune_older_than"),
            ("apply.base.conflict", "re-propose"),
            ("approval.stale", "fresh authorization"),
            ("proposal.expired", "create a new proposal"),
        ];
        for (code, keyword) in cases {
            let steps = repair_guidance(code);
            assert!(!steps.is_empty(), "{code} must have concrete steps");
            let joined = steps.join(" | ");
            assert!(
                joined.contains(keyword),
                "{code} steps must name {keyword}: {joined}"
            );
        }
        // Unknown code: default three-way reconciliation
        let fallback = repair_guidance("some.unknown.code");
        assert!(fallback[0].contains("PublishCoordinator::reconcile"));
    }

    /// Input surface: arm with invalid receipt key / confirm with invalid
    /// generation / miss with invalid reason.
    #[test]
    fn input_labels_validated() {
        let mut ledger = ApplyLedger::new();
        let mut proposals = ProposalStore::new();
        let mut approvals = ApprovalAuthority::new();
        let key = seed_severing_apply(&mut ledger, &mut proposals, &mut approvals);

        let mut watchdog = Watchdog::new();
        let err = watchdog.arm(&ledger, "", 1_000, 0).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_INPUT_INVALID);
        let err = watchdog
            .arm(&ledger, &"x".repeat(APPLY_LABEL_MAX_CHARS + 1), 1_000, 0)
            .unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_INPUT_INVALID);

        watchdog.arm(&ledger, &key, 1_000, 100).expect("arm window");
        let err = watchdog.confirm("bad\u{7}gen", 200).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_INPUT_INVALID);
        let err = watchdog.miss("", 200).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_INPUT_INVALID);

        // Target not on the books / not Applied
        let err = watchdog.arm(&ledger, "k-missing", 1_000, 200).unwrap_err();
        assert_eq!(err.code(), CODE_WATCHDOG_TARGET_UNKNOWN);
    }

    /// Register a path-severing apply under a given idempotency key (reused by
    /// the restart case).
    fn seed_severing_apply_named(
        ledger: &mut ApplyLedger,
        proposals: &mut ProposalStore,
        approvals: &mut ApprovalAuthority,
        key: &str,
    ) -> String {
        let p = proposals
            .create(new_proposal_id(), input_on(GEN_A, HASH_A), 0)
            .expect("register proposal");
        let a = approvals.approve(&p, None, 0, 600_000).expect("approve");
        let req = ApplyRequest {
            idempotency_key: key.to_string(),
            proposal_id: p.id,
            approval_id: Some(a.approval_id),
            caller_owner: OWNER.to_string(),
            live_generation: GEN_A.to_string(),
            live_hash: HASH_A.to_string(),
        };
        let result = ledger
            .execute(proposals, approvals, req, 1, |_| {
                Ok(ExecutionOutcome {
                    generation_id: GEN_B.to_string(),
                    os_applied: true,
                })
            })
            .expect("apply succeeds");
        assert!(matches!(result, ApplyResult::Executed(_)));
        key.to_string()
    }
}
