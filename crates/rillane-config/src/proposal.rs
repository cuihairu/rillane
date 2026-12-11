//! ConfigProposal temporary state storage (RIL-073): the server-side staging surface for the
//! proposal lifecycle. A proposal = a pending config patch plus its bound base generation and
//! content hash, owner, scope, and TTL. Reads are guarded: unknown ID, foreign owner, expiry,
//! and changed base content are each explicitly rejected with a distinct stable reason code;
//! there is no silent fallback.
//!
//! Resource bounds: the store has a hard capacity limit; on insertion, expired entries are
//! swept first before checking capacity -- when full with nothing expired to reclaim,
//! `proposal.capacity` is returned explicitly (no silent eviction of live proposals).
//! Time is injected by the caller (pure storage, no clock dependency); ID randomness comes
//! from [`new_proposal_id`] (uuid v4, 122 random bits -- unguessability is the authorization
//! boundary of the proposal surface).
//!
//! Rejection order contract: `unknown -> foreign -> expired -> base_changed`. The foreign-owner
//! check precedes the expiry/hash checks, so a non-owner probing another caller's proposal only
//! ever sees `foreign` and cannot infer its liveness or whether its base changed from response
//! differences.
//!
//! Wiring boundary: this module only defines storage and guards; proposal validation/preview
//! (RIL-074), authorization binding (RIL-075), the Apply transaction (RIL-076), and the
//! HTTP/CLI/MCP surfaces are wired in their respective tasks.

use std::collections::HashMap;

use serde::Serialize;
use uuid::Uuid;

/// Stable reason code: proposal ID does not exist (or was swept/cancelled).
pub const CODE_PROPOSAL_UNKNOWN: &str = "proposal.unknown";
/// Stable reason code: caller is not the proposal owner (cross-caller read rejected).
pub const CODE_PROPOSAL_FOREIGN: &str = "proposal.foreign";
/// Stable reason code: proposal has passed its TTL.
pub const CODE_PROPOSAL_EXPIRED: &str = "proposal.expired";
/// Stable reason code: base content has changed (base_hash != current content hash) -- proposal invalid.
pub const CODE_PROPOSAL_BASE_CHANGED: &str = "proposal.base_changed";
/// Stable reason code: store is full and no expired entry can be reclaimed.
pub const CODE_PROPOSAL_CAPACITY: &str = "proposal.capacity";
/// Stable reason code: invalid scope (empty / too many items / too long / control characters).
pub const CODE_PROPOSAL_SCOPE_INVALID: &str = "proposal.scope.invalid";
/// Stable reason code: invalid TTL (0 or above the limit).
pub const CODE_PROPOSAL_TTL_INVALID: &str = "proposal.ttl.invalid";
/// Stable reason code: other invalid input fields (empty / too long / control characters / patch not an object).
pub const CODE_PROPOSAL_INPUT_INVALID: &str = "proposal.input.invalid";
/// Stable reason code: proposal ID collision (probable only from an implementation defect -- caller must retry with a new ID).
pub const CODE_PROPOSAL_ID_CLASH: &str = "proposal.id.clash";

/// Hard store capacity limit (temporary state, not a durable queue; reject when full rather than evicting live proposals).
pub const PROPOSAL_STORE_CAP: usize = 64;
/// TTL limit in milliseconds: temporary state must not occupy space indefinitely.
pub const PROPOSAL_MAX_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum character count for label fields such as owner / base_generation.
pub const PROPOSAL_MAX_LABEL_CHARS: usize = 128;
/// Maximum character count for base_hash (canonical SHA-256 hex is 64).
pub const PROPOSAL_MAX_HASH_CHARS: usize = 128;
/// Maximum number of scope items.
pub const PROPOSAL_MAX_SCOPE_ITEMS: usize = 16;
/// Maximum character count per scope item.
pub const PROPOSAL_MAX_SCOPE_ITEM_CHARS: usize = 64;
/// Maximum character count for a proposal ID (uuid simple form is 32).
pub const PROPOSAL_MAX_ID_CHARS: usize = 64;

/// Generate an unguessable proposal ID (uuid v4 simple form: 32 lowercase hex characters,
/// 122 random bits). The ID's randomness is half of the proposal surface's authorization
/// boundary -- the other half is owner binding (see [`ProposalStore::read`]'s rejection order
/// contract).
pub fn new_proposal_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// A config proposal awaiting application (RIL-073 storage form): the patch itself + its
/// preconditions (base generation and content hash) + ownership and authorization surface
/// (owner, scope) + lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigProposal {
    /// Unguessable ID (from [`new_proposal_id`])
    pub id: String,
    /// Base generation ID assumed when the proposal was created
    pub base_generation: String,
    /// Base content digest assumed when the proposal was created (compared with the current
    /// content hash on read -- changed content invalidates the proposal, `proposal.base_changed`)
    pub base_hash: String,
    /// Owner (opaque label supplied by the caller; must match exactly on read/cancel)
    pub owner: String,
    /// Authorization scope (names of config sections the proposal may touch; empty is invalid)
    pub scope: Vec<String>,
    /// Patch to apply (RFC 7396 JSON Merge Patch object; shape validation happens at creation)
    pub patch: crate::patch::JsonMergePatch,
    /// Creation time (caller's clock, milliseconds)
    pub created_ms: u64,
    /// Expiry time (creation + TTL; invalid once reached)
    pub expires_ms: u64,
}

/// Creation input ([`ProposalStore::create`]): the ID is passed separately (generated by the
/// caller via [`new_proposal_id`]; tests may inject deterministic IDs).
#[derive(Debug, Clone, PartialEq)]
pub struct ProposalInput {
    pub base_generation: String,
    pub base_hash: String,
    pub owner: String,
    pub scope: Vec<String>,
    pub patch: crate::patch::JsonMergePatch,
    /// Time to live in milliseconds (1..=[`PROPOSAL_MAX_TTL_MS`])
    pub ttl_ms: u64,
}

/// Store error (message text may evolve; `code()` is stable). Read-side rejections are carried
/// by [`ProposalRead::Rejected`]'s code; this enum covers the create and cancel write paths.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProposalStoreError {
    /// Proposal does not exist (or was swept/cancelled)
    #[error("{CODE_PROPOSAL_UNKNOWN}: proposal does not exist or was reclaimed/cancelled")]
    Unknown,
    /// Caller is not the proposal owner
    #[error("{CODE_PROPOSAL_FOREIGN}: caller is not the proposal owner")]
    Foreign,
    /// Proposal has expired
    #[error("{CODE_PROPOSAL_EXPIRED}: proposal has expired")]
    Expired,
    /// Store is full and no expired entry can be reclaimed
    #[error(
        "{CODE_PROPOSAL_CAPACITY}: proposal store is full and no expired entry can be reclaimed"
    )]
    Capacity,
    /// Invalid scope
    #[error(
        "{CODE_PROPOSAL_SCOPE_INVALID}: invalid proposal scope (non-empty, <=16 items, <=64 chars each, no control characters)"
    )]
    ScopeInvalid,
    /// Invalid TTL
    #[error("{CODE_PROPOSAL_TTL_INVALID}: invalid TTL (must be 1..={PROPOSAL_MAX_TTL_MS} ms)")]
    TtlInvalid,
    /// Other invalid input fields (field names the offending field)
    #[error("{CODE_PROPOSAL_INPUT_INVALID}: invalid proposal field {field:?} (empty / too long / control characters / patch not an object)")]
    InputInvalid {
        /// Named invalid field (id / base_generation / base_hash / owner / patch)
        field: &'static str,
    },
    /// Proposal ID collision
    #[error("{CODE_PROPOSAL_ID_CLASH}: proposal ID collision (retry with a different ID)")]
    IdClash,
}

impl ProposalStoreError {
    /// Stable reason code (machine-readable)
    pub fn code(&self) -> &'static str {
        match self {
            ProposalStoreError::Unknown => CODE_PROPOSAL_UNKNOWN,
            ProposalStoreError::Foreign => CODE_PROPOSAL_FOREIGN,
            ProposalStoreError::Expired => CODE_PROPOSAL_EXPIRED,
            ProposalStoreError::Capacity => CODE_PROPOSAL_CAPACITY,
            ProposalStoreError::ScopeInvalid => CODE_PROPOSAL_SCOPE_INVALID,
            ProposalStoreError::TtlInvalid => CODE_PROPOSAL_TTL_INVALID,
            ProposalStoreError::InputInvalid { .. } => CODE_PROPOSAL_INPUT_INVALID,
            ProposalStoreError::IdClash => CODE_PROPOSAL_ID_CLASH,
        }
    }
}

/// Guarded read result ([`ProposalStore::read`]): valid returns a copy of the proposal;
/// rejected carries a stable reason code (`unknown / foreign / expired / base_changed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalRead {
    Valid(ConfigProposal),
    Rejected {
        /// Stable reason code (CODE_PROPOSAL_UNKNOWN / FOREIGN / EXPIRED / BASE_CHANGED)
        code: &'static str,
    },
}

/// Proposal store (RIL-073): bounded HashMap + caller-supplied clock for sweeping. Pure storage
/// surface with no clock or threading dependency -- concurrency belongs in the daemon-side
/// wrapper (same discipline as the collector/TTL).
#[derive(Debug, Default)]
pub struct ProposalStore {
    entries: HashMap<String, ConfigProposal>,
}

impl ProposalStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently stored proposals (including unswept expired entries -- expired
    /// entries still answer `expired` explicitly on read; the count falls as they are swept).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Register a proposal. Sweep expired entries before checking capacity -- expired entries
    /// are reclaimed to make room; if still full, `proposal.capacity` is returned explicitly,
    /// never evicting live proposals.
    pub fn create(
        &mut self,
        id: String,
        input: ProposalInput,
        now_ms: u64,
    ) -> Result<ConfigProposal, ProposalStoreError> {
        validate_label(&id, PROPOSAL_MAX_ID_CHARS)
            .map_err(|_| ProposalStoreError::InputInvalid { field: "id" })?;
        validate_label(&input.base_generation, PROPOSAL_MAX_LABEL_CHARS).map_err(|_| {
            ProposalStoreError::InputInvalid {
                field: "base_generation",
            }
        })?;
        validate_label(&input.base_hash, PROPOSAL_MAX_HASH_CHARS)
            .map_err(|_| ProposalStoreError::InputInvalid { field: "base_hash" })?;
        validate_label(&input.owner, PROPOSAL_MAX_LABEL_CHARS)
            .map_err(|_| ProposalStoreError::InputInvalid { field: "owner" })?;
        validate_scope(&input.scope)?;
        if !input.patch.is_object() {
            return Err(ProposalStoreError::InputInvalid { field: "patch" });
        }
        if input.ttl_ms == 0 || input.ttl_ms > PROPOSAL_MAX_TTL_MS {
            return Err(ProposalStoreError::TtlInvalid);
        }

        self.sweep(now_ms);
        if self.entries.len() >= PROPOSAL_STORE_CAP {
            return Err(ProposalStoreError::Capacity);
        }
        if self.entries.contains_key(&id) {
            return Err(ProposalStoreError::IdClash);
        }

        let proposal = ConfigProposal {
            id: id.clone(),
            base_generation: input.base_generation,
            base_hash: input.base_hash,
            owner: input.owner,
            scope: input.scope,
            patch: input.patch,
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(input.ttl_ms),
        };
        self.entries.insert(id, proposal.clone());
        Ok(proposal)
    }

    /// Guarded read (rejection order: unknown -> foreign -> expired -> base_changed -- a
    /// non-owner gets no state side channel). `live_hash` is the content digest currently
    /// computed by the caller: if it differs from the proposal's recorded `base_hash`, the
    /// content has changed and the proposal is invalid.
    pub fn read(&self, id: &str, owner: &str, now_ms: u64, live_hash: &str) -> ProposalRead {
        let Some(proposal) = self.entries.get(id) else {
            return ProposalRead::Rejected {
                code: CODE_PROPOSAL_UNKNOWN,
            };
        };
        if proposal.owner != owner {
            return ProposalRead::Rejected {
                code: CODE_PROPOSAL_FOREIGN,
            };
        }
        if now_ms >= proposal.expires_ms {
            return ProposalRead::Rejected {
                code: CODE_PROPOSAL_EXPIRED,
            };
        }
        if proposal.base_hash != live_hash {
            return ProposalRead::Rejected {
                code: CODE_PROPOSAL_BASE_CHANGED,
            };
        }
        ProposalRead::Valid(proposal.clone())
    }

    /// Owner-checked cancellation (release early -- no need to wait for TTL). Rejection order
    /// matches [`read`]: a non-owner cancelling someone else's proposal only gets `foreign`.
    /// Cancelling an expired entry is treated as already invalid: `expired` is returned
    /// explicitly and the entry is reclaimed. Hash comparison is meaningless on cancel --
    /// this path does not compare `base_hash` (cancellation ignores content preconditions).
    pub fn cancel(&mut self, id: &str, owner: &str, now_ms: u64) -> Result<(), ProposalStoreError> {
        let Some(proposal) = self.entries.get(id) else {
            return Err(ProposalStoreError::Unknown);
        };
        if proposal.owner != owner {
            return Err(ProposalStoreError::Foreign);
        }
        if now_ms >= proposal.expires_ms {
            // Expired entries reclaimed alongside removal -- the canceller is the owner,
            // so reclamation leaks nothing
            self.entries.remove(id);
            return Err(ProposalStoreError::Expired);
        }
        self.entries.remove(id);
        Ok(())
    }

    /// Sweep expired entries; returns the number reclaimed.
    pub fn sweep(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, p| now_ms < p.expires_ms);
        before - self.entries.len()
    }

    /// Scope guard (consumed by RIL-074/075/076): after a guarded read passes, decides whether
    /// the proposal may touch `section`. If the read is rejected, the original code is passed
    /// through (Err).
    pub fn covers(
        &self,
        id: &str,
        owner: &str,
        now_ms: u64,
        live_hash: &str,
        section: &str,
    ) -> Result<bool, &'static str> {
        match self.read(id, owner, now_ms, live_hash) {
            ProposalRead::Valid(proposal) => Ok(proposal.scope.iter().any(|s| s == section)),
            ProposalRead::Rejected { code } => Err(code),
        }
    }

    /// In-transaction peek (consumed by RIL-076): only owner and liveness guards (unknown ->
    /// foreign -> expired); `base_hash` is not compared -- the version precondition check is
    /// the consumer's responsibility (apply distinguishes generation conflicts from content
    /// conflicts with separate stable codes, see `apply.base.conflict` / `apply.hash.conflict`).
    pub fn peek(
        &self,
        id: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<&ConfigProposal, &'static str> {
        let Some(proposal) = self.entries.get(id) else {
            return Err(CODE_PROPOSAL_UNKNOWN);
        };
        if proposal.owner != owner {
            return Err(CODE_PROPOSAL_FOREIGN);
        }
        if now_ms >= proposal.expires_ms {
            return Err(CODE_PROPOSAL_EXPIRED);
        }
        Ok(proposal)
    }
}

fn validate_label(field: &str, max_chars: usize) -> Result<(), &'static str> {
    if field.is_empty() || field.chars().count() > max_chars {
        return Err(CODE_PROPOSAL_INPUT_INVALID);
    }
    if field.chars().any(char::is_control) {
        return Err(CODE_PROPOSAL_INPUT_INVALID);
    }
    Ok(())
}

fn validate_scope(scope: &[String]) -> Result<(), ProposalStoreError> {
    if scope.is_empty() || scope.len() > PROPOSAL_MAX_SCOPE_ITEMS {
        return Err(ProposalStoreError::ScopeInvalid);
    }
    for item in scope {
        if item.is_empty()
            || item.chars().count() > PROPOSAL_MAX_SCOPE_ITEM_CHARS
            || item.chars().any(char::is_control)
        {
            return Err(ProposalStoreError::ScopeInvalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod proposal_tests {
    use super::*;
    use crate::generations::digest_parts;
    use crate::patch::JsonMergePatch;

    fn input() -> ProposalInput {
        ProposalInput {
            base_generation: digest_parts(&["gen-1"]),
            base_hash: digest_parts(&["config-v1"]),
            owner: "cli:local".to_string(),
            scope: vec!["routing".to_string(), "dns".to_string()],
            patch: JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}})),
            ttl_ms: 60_000,
        }
    }

    fn input_with_ttl(ttl_ms: u64) -> ProposalInput {
        ProposalInput { ttl_ms, ..input() }
    }

    #[test]
    fn proposal_ids_are_unguessable() {
        let a = new_proposal_id();
        let b = new_proposal_id();
        assert_ne!(a, b, "two generations must differ");
        assert_eq!(a.len(), 32, "uuid simple form is 32 characters");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "ID contains only lowercase hex digits: {a}"
        );
    }

    #[test]
    fn create_and_read_roundtrip() {
        let mut store = ProposalStore::new();
        let created = store
            .create(new_proposal_id(), input(), 1_000)
            .expect("valid input should register");
        assert_eq!(created.created_ms, 1_000);
        assert_eq!(created.expires_ms, 61_000);
        assert_eq!(store.len(), 1);

        let live_hash = digest_parts(&["config-v1"]);
        match store.read(&created.id, "cli:local", 2_000, &live_hash) {
            ProposalRead::Valid(p) => {
                assert_eq!(p, created, "read returns the registered proposal verbatim");
                assert_eq!(p.scope, vec!["routing".to_string(), "dns".to_string()]);
            }
            ProposalRead::Rejected { code } => panic!("valid read was rejected: {code}"),
        }
    }

    #[test]
    fn unknown_id_reads_explicit() {
        let store = ProposalStore::new();
        match store.read("nonexistent", "cli:local", 0, "h") {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_UNKNOWN),
            ProposalRead::Valid(_) => panic!("unknown ID must not be valid"),
        }
    }

    /// Cross-caller read rejection without state leak: construct a proposal that is both expired
    /// and has a changed base; the wrong owner still gets `foreign` -- the response difference
    /// cannot serve as a side channel.
    #[test]
    fn foreign_owner_rejected_without_state_leak() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input(), 0)
            .expect("register");
        // Expired (now >= expires) and changed content (live_hash != base_hash)
        let changed = digest_parts(&["config-v2"]);
        match store.read(&p.id, "attacker", p.expires_ms, &changed) {
            ProposalRead::Rejected { code } => {
                assert_eq!(code, CODE_PROPOSAL_FOREIGN, "non-owner only sees foreign");
            }
            ProposalRead::Valid(_) => panic!("non-owner must not see a valid proposal"),
        }
        // The same owner at the same instant sees expired
        match store.read(&p.id, "cli:local", p.expires_ms, &changed) {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_EXPIRED),
            ProposalRead::Valid(_) => panic!("expired proposal must not be valid"),
        }
    }

    /// Acceptance "content change invalidates proposal": a mismatched base content hash invalidates.
    #[test]
    fn base_change_invalidates_proposal() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input(), 0)
            .expect("register");
        let changed = digest_parts(&["config-v2"]);
        match store.read(&p.id, "cli:local", 1, &changed) {
            ProposalRead::Rejected { code } => {
                assert_eq!(code, CODE_PROPOSAL_BASE_CHANGED);
            }
            ProposalRead::Valid(_) => panic!("changed content must not be valid"),
        }
        // Restore a matching hash (as after a rollback) -> valid again
        let restored = digest_parts(&["config-v1"]);
        assert!(matches!(
            store.read(&p.id, "cli:local", 1, &restored),
            ProposalRead::Valid(_)
        ));
    }

    /// Acceptance "expiry rejection + reclamation": reads at expiry answer `expired`
    /// explicitly; after sweep reclaims, capacity is freed and the entry becomes unknown.
    #[test]
    fn expired_read_rejected_then_sweep_reclaims() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input_with_ttl(1_000), 0)
            .expect("register");
        match store.read(&p.id, "cli:local", 1_000, "h") {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_EXPIRED),
            ProposalRead::Valid(_) => panic!("expired as soon as expires_ms is reached"),
        }
        assert_eq!(store.sweep(1_000), 1, "sweep reclaims the expired entry");
        assert!(store.is_empty());
        match store.read(&p.id, "cli:local", 1_000, "h") {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_UNKNOWN),
            ProposalRead::Valid(_) => panic!("reclaimed entry must not be valid"),
        }
    }

    /// Acceptance "capacity and reclaim bound": hard capacity limit, explicit rejection when
    /// full (no eviction of live proposals), and expired entries reclaimed on insertion to
    /// make room.
    #[test]
    fn capacity_bounded_with_expired_reclaim() {
        let mut store = ProposalStore::new();
        // First CAP-1 long-lived entries
        let mut durable_id = String::new();
        for i in 0..PROPOSAL_STORE_CAP - 1 {
            let p = store
                .create(new_proposal_id(), input_with_ttl(60_000), 0)
                .unwrap_or_else(|e| panic!("entry {i} should register: {e}"));
            durable_id = p.id;
        }
        // CAP-th short-lived entry (expires = 1_000)
        let short = store
            .create(new_proposal_id(), input_with_ttl(1_000), 0)
            .expect("CAP-th entry should register");
        assert_eq!(store.len(), PROPOSAL_STORE_CAP);

        // Full: explicit rejection (even with valid input); store size unchanged
        let err = store
            .create(new_proposal_id(), input_with_ttl(1_000), 0)
            .expect_err("a full store must reject");
        assert_eq!(err.code(), CODE_PROPOSAL_CAPACITY);
        assert_eq!(
            store.len(),
            PROPOSAL_STORE_CAP,
            "rejection does not change the store size"
        );

        // Insertion after expiry: reclaim the short-lived entry first to make room
        // (live proposals are not evicted)
        let next = store
            .create(new_proposal_id(), input_with_ttl(60_000), 1_000)
            .expect("room should be made after expired reclamation");
        assert_eq!(store.len(), PROPOSAL_STORE_CAP, "reclaimed 1 + added 1");
        match store.read(&short.id, "cli:local", 1_000, "h") {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_UNKNOWN),
            ProposalRead::Valid(_) => panic!("reclaimed entry must not be valid"),
        }
        assert!(matches!(
            store.read(
                &durable_id,
                "cli:local",
                1_000,
                &digest_parts(&["config-v1"])
            ),
            ProposalRead::Valid(_)
        ));
        assert!(matches!(
            store.read(&next.id, "cli:local", 1_000, &digest_parts(&["config-v1"])),
            ProposalRead::Valid(_)
        ));
    }

    /// Input validation names the offending field: empty/too long/control characters, scope,
    /// TTL range, patch shape; rejected inputs leave no trace.
    #[test]
    fn create_rejects_invalid_inputs() {
        let mut store = ProposalStore::new();

        let mut bad = input();
        bad.owner = String::new();
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_INPUT_INVALID
        );

        let mut bad = input();
        bad.base_generation = "x".repeat(200);
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_INPUT_INVALID
        );

        let mut bad = input();
        bad.owner = "cli\u{0}local".to_string();
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_INPUT_INVALID
        );

        let mut bad = input();
        bad.scope = Vec::new();
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_SCOPE_INVALID
        );

        let mut bad = input();
        bad.scope = vec!["x\u{7}".to_string()];
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_SCOPE_INVALID
        );

        let mut bad = input();
        bad.ttl_ms = 0;
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_TTL_INVALID
        );

        let mut bad = input();
        bad.ttl_ms = PROPOSAL_MAX_TTL_MS + 1;
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_TTL_INVALID
        );

        let mut bad = input();
        bad.patch = JsonMergePatch::new(serde_json::json!("not-an-object"));
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_INPUT_INVALID
        );

        let mut bad = input();
        bad.patch = JsonMergePatch::new(serde_json::json!(null));
        assert_eq!(
            store
                .create(new_proposal_id(), bad, 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_INPUT_INVALID
        );

        assert!(store.is_empty(), "all rejected inputs must leave no trace");
    }

    /// ID collision explicitly rejected (probable only from an implementation defect -- no
    /// silent overwrite of an existing proposal).
    #[test]
    fn duplicate_id_rejected() {
        let mut store = ProposalStore::new();
        let p = store
            .create("fixed-id".to_string(), input(), 0)
            .expect("first registration");
        let err = store
            .create("fixed-id".to_string(), input(), 0)
            .expect_err("duplicate ID must be rejected");
        assert_eq!(err.code(), CODE_PROPOSAL_ID_CLASH);
        // The original proposal is not overwritten
        assert!(matches!(
            store.read(&p.id, "cli:local", 1, &digest_parts(&["config-v1"])),
            ProposalRead::Valid(_)
        ));
    }

    /// Cancel is owner-checked: a non-owner cancelling someone else's proposal gets only
    /// `foreign` and the proposal survives; an owner's cancel frees capacity; cancelling an
    /// expired entry treats it as already invalid (reclaim + explicit `expired`); an unknown ID
    /// answers `unknown` explicitly.
    #[test]
    fn cancel_is_owner_checked() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input_with_ttl(1_000), 0)
            .expect("register");

        // Non-owner cancel -> foreign, proposal still present
        assert_eq!(
            store.cancel(&p.id, "attacker", 1).err().unwrap().code(),
            CODE_PROPOSAL_FOREIGN
        );
        assert_eq!(store.len(), 1);

        // Owner cancel -> released
        store.cancel(&p.id, "cli:local", 1).expect("owner cancel");
        assert!(store.is_empty());
        match store.read(&p.id, "cli:local", 1, "h") {
            ProposalRead::Rejected { code } => assert_eq!(code, CODE_PROPOSAL_UNKNOWN),
            ProposalRead::Valid(_) => panic!("must not be valid after cancel"),
        }

        // Expired cancel: treated as already invalid (reclaim + explicit expired), no revival
        let q = store
            .create(new_proposal_id(), input_with_ttl(1_000), 0)
            .expect("register");
        assert_eq!(
            store
                .cancel(&q.id, "cli:local", 2_000)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_EXPIRED
        );
        assert!(
            store.is_empty(),
            "cancelling an expired entry also reclaims it"
        );

        // Unknown ID answers unknown explicitly
        assert_eq!(
            store
                .cancel("nonexistent", "cli:local", 0)
                .err()
                .unwrap()
                .code(),
            CODE_PROPOSAL_UNKNOWN
        );
    }

    /// Scope guard: a valid proposal is judged segment by segment; on rejected reads the original
    /// code passes through.
    #[test]
    fn covers_checks_scope_owner_and_expiry() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input(), 0)
            .expect("register");
        let hash = digest_parts(&["config-v1"]);

        assert!(store
            .covers(&p.id, "cli:local", 1, &hash, "routing")
            .expect("a valid proposal answers a scope check"));
        assert!(!store
            .covers(&p.id, "cli:local", 1, &hash, "egress")
            .expect("a valid proposal answers a scope check"));
        assert_eq!(
            store
                .covers(&p.id, "attacker", 1, &hash, "routing")
                .unwrap_err(),
            CODE_PROPOSAL_FOREIGN
        );
        assert_eq!(
            store
                .covers(&p.id, "cli:local", p.expires_ms, &hash, "routing")
                .unwrap_err(),
            CODE_PROPOSAL_EXPIRED
        );
    }

    /// In-transaction peek (consumed by RIL-076): does not compare hashes -- the version
    /// precondition check is the consumer's responsibility; the unknown -> foreign -> expired
    /// guard order matches read.
    #[test]
    fn peek_guards_owner_and_expiry_without_hash() {
        let mut store = ProposalStore::new();
        let p = store
            .create(new_proposal_id(), input(), 0)
            .expect("register");

        // Valid: the body is returned even when the hash does not match (the precondition
        // check belongs to the apply surface)
        let peeked = store
            .peek(&p.id, "cli:local", 1)
            .expect("should peek the body");
        assert_eq!(peeked.base_hash, digest_parts(&["config-v1"]));
        assert_eq!(peeked.owner, "cli:local");

        assert_eq!(
            store.peek("missing", "cli:local", 1).unwrap_err(),
            CODE_PROPOSAL_UNKNOWN
        );
        assert_eq!(
            store.peek(&p.id, "attacker", 1).unwrap_err(),
            CODE_PROPOSAL_FOREIGN
        );
        assert_eq!(
            store.peek(&p.id, "cli:local", p.expires_ms).unwrap_err(),
            CODE_PROPOSAL_EXPIRED
        );
    }
}
