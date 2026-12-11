mod config;

pub use config::*;

pub mod ai_preset;
pub mod apply;
pub mod approval;
pub mod contract;
pub mod generations;
pub mod git_preset;
pub mod mode;
pub mod patch;
pub mod preview;
pub mod proposal;
pub mod protocol_catalog;
pub mod region_preset;
pub mod rollback;
pub mod sniff;
pub mod source;
pub mod watchdog;

pub use apply::{
    ApplyError, ApplyLedger, ApplyReceipt, ApplyReconcile, ApplyRequest, ApplyResult, ApplyStatus,
    ExecutionOutcome, APPLY_LABEL_MAX_CHARS, APPLY_RECEIPT_CAP, CODE_APPLY_BASE_CONFLICT,
    CODE_APPLY_CAPACITY, CODE_APPLY_EXECUTE_FAILED, CODE_APPLY_HASH_CONFLICT,
    CODE_APPLY_INPUT_INVALID, CODE_APPLY_KEY_MISMATCH,
};
pub use approval::{
    proposal_digest, ApprovalAuthority, ApprovalError, PreauthorizedGrant, ProposalApproval,
    APPROVAL_STORE_CAP, CODE_APPROVAL_CAPACITY, CODE_APPROVAL_EXPIRED, CODE_APPROVAL_FOREIGN,
    CODE_APPROVAL_POLICY_EXHAUSTED, CODE_APPROVAL_REPLAYED, CODE_APPROVAL_REQUIRED,
    CODE_APPROVAL_SCOPE_EXCEEDED, CODE_APPROVAL_SCOPE_INVALID, CODE_APPROVAL_STALE,
    CODE_APPROVAL_UNKNOWN, PREAUTH_GRANT_CAP,
};
pub use contract::{
    CapabilitySet, ConfigError, ConfigVersion, CODE_UNKNOWN_VERSION, CODE_UNSUPPORTED_COMBINATION,
};
pub use generations::{
    digest_parts, GenerationEdge, GenerationError, GenerationObject, GenerationStore,
    RuntimeGeneration, CODE_GENERATION_CYCLE, CODE_GENERATION_DANGLING, CODE_GENERATION_DUPLICATE,
    CODE_GENERATION_ID_MISMATCH,
};
pub use git_preset::{
    git_preset_preview, git_preset_rule_names, git_preset_rule_sets, git_rule_set_cards,
    GitPresetBlock, GitPresetPreview, GitRuleSetCard, GIT_ASSETS_HOSTS_SET, GIT_ASSETS_RULE,
    GIT_HTTPS_HOSTS_SET, GIT_HTTPS_RULE, GIT_PRESET_VERSION, GIT_RULE_PREFIX,
    GIT_SSH_ALT_HOSTS_SET, GIT_SSH_ALT_RULE, GIT_SSH_HOSTS_SET, GIT_SSH_RULE,
};
pub use mode::{mode_override_preview, mode_receipt, ModeOverridePreview, ModeReceipt};
pub use patch::{merge_patch, ConfigDocument, DiffValue, JsonMergePatch};
pub use preview::{
    preview_config_patch, AffectedCategory, ConfigPreview, DiffEntry, DiffOp, PreviewDiagnostic,
    SideEffectHint, CODE_PREVIEW_CONFIG_INVALID, CODE_PREVIEW_PATCH_INVALID,
};
pub use proposal::{
    new_proposal_id, ConfigProposal, ProposalInput, ProposalRead, ProposalStore,
    ProposalStoreError, CODE_PROPOSAL_BASE_CHANGED, CODE_PROPOSAL_CAPACITY, CODE_PROPOSAL_EXPIRED,
    CODE_PROPOSAL_FOREIGN, CODE_PROPOSAL_ID_CLASH, CODE_PROPOSAL_INPUT_INVALID,
    CODE_PROPOSAL_SCOPE_INVALID, CODE_PROPOSAL_TTL_INVALID, CODE_PROPOSAL_UNKNOWN,
    PROPOSAL_MAX_TTL_MS, PROPOSAL_STORE_CAP,
};
pub use region_preset::{
    preset_rule_names, region_preset_preview, rule_set_cards, RegionPresetBlock, RegionPresetKind,
    RegionPresetPreview, RegionRuleSetCard, REGION_CN_DOMAIN_RULE, REGION_CN_DOMAIN_SAMPLE_SET,
    REGION_CN_IP_RULE, REGION_CN_IP_SAMPLE_SET, REGION_LAN_RULE, REGION_LAN_SET,
    REGION_PRESET_VERSION, REGION_RULE_PREFIX,
};
pub use rollback::{
    rollback_apply, ConnectionTruth, DrainPlan, RollbackError, RollbackExecution, RollbackReport,
    RollbackRequest, CODE_ROLLBACK_CANDIDATE_MISMATCH, CODE_ROLLBACK_INPUT_INVALID,
    CODE_ROLLBACK_LIVE_MOVED, CODE_ROLLBACK_TARGET_FOREIGN, CODE_ROLLBACK_TARGET_NOT_APPLIED,
    CODE_ROLLBACK_TARGET_UNKNOWN, CONNECTION_TRUTH_STATEMENT,
};
pub use sniff::{
    SniffMode, SniffPolicy, SNIFF_DEFAULT_MAX_BYTES, SNIFF_DEFAULT_TIMEOUT_MS, SNIFF_MAX_BYTES_CAP,
    SNIFF_TIMEOUT_MS_CAP,
};
pub use source::{
    derive_local_id, CompatibilityDiagnostic, ObjectCatalog, ObjectId, ObjectKind, ObjectRenamed,
    SnapshotDiff, SourceContractError, SourceId, SourceLocation, SourceObject, SourceSnapshot,
    CODE_COMPAT_LOSSY, CODE_COMPAT_UNSUPPORTED, CODE_SOURCE_ID_INVALID, CODE_SOURCE_MISMATCH,
};
pub use watchdog::{
    assess_management_risk, repair_guidance, ManagementAssessment, ManagementRisk,
    ManagementRiskKind, RecoveryPlan, ResumeOutcome, Watchdog, WatchdogError, WatchdogSnapshot,
    WatchdogVerdict, CODE_WATCHDOG_GENERATION_MISMATCH, CODE_WATCHDOG_INPUT_INVALID,
    CODE_WATCHDOG_LIVE_MOVED, CODE_WATCHDOG_NOT_DUE, CODE_WATCHDOG_TARGET_GONE,
    CODE_WATCHDOG_TARGET_UNKNOWN, CODE_WATCHDOG_VERIFY_MISMATCH, CODE_WATCHDOG_WINDOW_EXPIRED,
    CODE_WATCHDOG_WINDOW_INVALID, WATCHDOG_DEFAULT_WINDOW_MS, WATCHDOG_MAX_WINDOW_MS,
};
