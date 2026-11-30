//! System side-effect plan/compensation contract (RIL-018): route/DNS/firewall changes all go
//! into a change journal. Each record carries **ownership** -- `PreExisting` (system config
//! that existed before this instance started: observed and registered only, never undone) and
//! `Owned` (created/modified by this instance: undoable, with the undo action carried
//! explicitly). A rollback plan contains only the applied entries of this instance (same owner)
//! replayed in reverse; every undo action is interpreted under the idempotency contract (a
//! missing target counts as already undone; DNS undo **restores the previous content** rather
//! than deleting -- existing system config is never wrongly deleted). When any apply step
//! fails, the executor only needs to take [`SideEffectJournal::rollback_plan`] over the
//! succeeded entries and replay it in reverse; failed steps never enter the journal.
//!
//! Wiring boundary: this module is a pure contract (zero OS calls, zero process execution);
//! the Linux-side argv construction and execution lives in [`super::linux`] (the existing
//! `AppliedStep` journal on the TUN escape plane converges to this contract when the RIL-019
//! config publication coordinator is wired).

/// Stable reason code: attempted to undo an entry not owned by this instance (someone else's
/// Owned or a PreExisting entry).
pub const CODE_SIDE_EFFECT_FOREIGN: &str = "side_effect.foreign";
/// Stable reason code: the entry does not exist in the journal.
pub const CODE_SIDE_EFFECT_UNKNOWN: &str = "side_effect.unknown";

/// System plane involved in a change (RIL-018). `as_str()` is the machine-facing name, stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemArea {
    /// Routing table
    Route,
    /// DNS config (resolv.conf etc.)
    Dns,
    /// Firewall rules
    Firewall,
}

impl SystemArea {
    /// Machine-facing name (stable string)
    pub fn as_str(self) -> &'static str {
        match self {
            SystemArea::Route => "route",
            SystemArea::Dns => "dns",
            SystemArea::Firewall => "firewall",
        }
    }
}

/// Ownership (RIL-018 acceptance core): undo targets only `Owned` entries whose owner matches;
/// `PreExisting` is existing system config observed and registered at startup, never undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Created/modified by this instance -- undoable by this instance
    Owned,
    /// Existed before this instance started -- audit registration only; no undo path may ever
    /// touch it
    PreExisting,
}

/// Undo action (RIL-018): carried explicitly, no "reverse inference". All idempotent -- a
/// missing target counts as already undone (ENOENT/EEXIST tolerated); DNS undo restores the
/// previous content rather than deleting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InverseChange {
    /// Remove a route added by this instance (idempotent: a missing route counts as already
    /// undone)
    RemoveRoute {
        /// Destination network (CIDR)
        destination: String,
        /// Interface
        interface: String,
    },
    /// Restore the previous DNS config content (**restore, not delete**; None = no custom
    /// config existed before enabling, restore system default behavior)
    RestoreDns {
        /// Previous content (snapshot taken before enabling)
        previous_content: Option<String>,
    },
    /// Delete a firewall rule added by this instance (idempotent: a missing rule counts as
    /// already undone)
    DeleteFirewallRule {
        /// Rule description (the executor locates the rule by it)
        rule: String,
    },
    /// Remove a policy routing rule added by this instance (fwmark -> table)
    RemoveFwmarkRule {
        /// Firewall mark
        mark: u32,
        /// Policy routing table
        table: u32,
    },
    /// Restore the previous link state (an interface brought up by this instance goes back
    /// down; interfaces already up before are not covered here -- those are registered as
    /// PreExisting)
    RestoreLinkState {
        /// Interface name
        interface: String,
    },
}

/// Side-effect journal entry (RIL-018): monotonic sequence + system plane + ownership +
/// human-readable description + optional undo action (`PreExisting` never carries one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeEntry {
    /// Monotonically increasing sequence within the journal
    pub id: u64,
    /// System plane
    pub area: SystemArea,
    /// Ownership
    pub ownership: Ownership,
    /// Owner identity (instance identity for Owned entries; empty string for PreExisting)
    pub owner: String,
    /// Human-readable description (e.g. `route 10.7.0.0/24 dev rillane0`)
    pub description: String,
    /// Undo action (carried only by Owned entries; always None for PreExisting)
    pub inverse: Option<InverseChange>,
}

/// Side-effect contract errors (RIL-018): wording may evolve, `code()` stays stable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SideEffectError {
    /// Attempted to undo an entry not owned by this instance (someone else's Owned or
    /// PreExisting)
    #[error("{CODE_SIDE_EFFECT_FOREIGN}: entry {id} does not belong to the current instance (owner: {owner:?}), refusing to undo")]
    ForeignEntry {
        /// Entry sequence number
        id: u64,
        /// The entry's actual owner (empty string for PreExisting)
        owner: String,
    },
    /// The entry does not exist in the journal
    #[error("{CODE_SIDE_EFFECT_UNKNOWN}: entry {id} is not in the change journal")]
    UnknownEntry {
        /// Entry sequence number
        id: u64,
    },
}

impl SideEffectError {
    /// Stable reason code (machine-facing name)
    pub fn code(&self) -> &'static str {
        match self {
            SideEffectError::ForeignEntry { .. } => CODE_SIDE_EFFECT_FOREIGN,
            SideEffectError::UnknownEntry { .. } => CODE_SIDE_EFFECT_UNKNOWN,
        }
    }
}

/// System side-effect change journal (RIL-018): one successfully applied step, one journaled
/// entry; failed steps never enter the journal. The rollback plan = this instance's Owned
/// entries in reverse -- replaying that plan when any step fails means "undo only this
/// instance's modifications"; PreExisting and others' entries never appear.
#[derive(Debug, Clone, Default)]
pub struct SideEffectJournal {
    entries: Vec<ChangeEntry>,
    next_id: u64,
}

impl SideEffectJournal {
    /// Empty journal
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers system config that existed before startup (audit footprint, never undone)
    pub fn record_pre_existing(&mut self, area: SystemArea, description: impl Into<String>) -> u64 {
        let id = self.take_id();
        self.entries.push(ChangeEntry {
            id,
            area,
            ownership: Ownership::PreExisting,
            owner: String::new(),
            description: description.into(),
            inverse: None,
        });
        id
    }

    /// Registers a change this instance applied successfully (called after a successful apply
    /// -- failed steps do not enter the journal)
    pub fn record_owned(
        &mut self,
        area: SystemArea,
        owner: impl Into<String>,
        description: impl Into<String>,
        inverse: InverseChange,
    ) -> u64 {
        let id = self.take_id();
        self.entries.push(ChangeEntry {
            id,
            area,
            ownership: Ownership::Owned,
            owner: owner.into(),
            description: description.into(),
            inverse: Some(inverse),
        });
        id
    }

    /// All entries (including PreExisting -- visible to audit)
    pub fn entries(&self) -> &[ChangeEntry] {
        &self.entries
    }

    /// Entry count
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the journal is empty
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up an entry by sequence number
    pub fn get(&self, id: u64) -> Option<&ChangeEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Rollback plan: the `owner` instance's Owned entries **in reverse** (last applied,
    /// first undone -- safe for dependency order, e.g. delete a policy rule before deleting
    /// the table route it points to). PreExisting and others' entries never appear
    /// (acceptance: "existing system config is never wrongly deleted").
    pub fn rollback_plan(&self, owner: &str) -> Vec<InverseChange> {
        self.entries
            .iter()
            .rev()
            .filter(|entry| entry.ownership == Ownership::Owned && entry.owner == owner)
            .filter_map(|entry| entry.inverse.clone())
            .collect()
    }

    /// Single-entry undo action (idempotent execution semantics are the executor's
    /// responsibility): only the entry's own owner may undo it; PreExisting or others' entries
    /// return [`SideEffectError::ForeignEntry`].
    pub fn undo_entry(&self, id: u64, owner: &str) -> Result<InverseChange, SideEffectError> {
        let entry = self.get(id).ok_or(SideEffectError::UnknownEntry { id })?;
        if entry.ownership != Ownership::Owned || entry.owner != owner {
            return Err(SideEffectError::ForeignEntry {
                id,
                owner: entry.owner.clone(),
            });
        }
        entry
            .inverse
            .clone()
            .ok_or(SideEffectError::UnknownEntry { id })
    }

    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned_route(destination: &str) -> InverseChange {
        InverseChange::RemoveRoute {
            destination: destination.to_string(),
            interface: "rillane0".to_string(),
        }
    }

    #[test]
    fn rollback_plan_contains_only_owned_reversed() {
        let mut journal = SideEffectJournal::new();
        journal.record_pre_existing(SystemArea::Route, "default via 192.168.1.1 dev eth0");
        journal.record_pre_existing(SystemArea::Dns, "resolv.conf (pre-existing)");
        journal.record_owned(
            SystemArea::Route,
            "instance-a",
            "route 10.7.0.0/24 dev rillane0",
            owned_route("10.7.0.0/24"),
        );
        journal.record_owned(
            SystemArea::Dns,
            "instance-a",
            "resolv.conf rewritten",
            InverseChange::RestoreDns {
                previous_content: Some("nameserver 192.168.1.1\n".to_string()),
            },
        );
        journal.record_owned(
            SystemArea::Firewall,
            "instance-a",
            "fwmark rule 0x1 table 518",
            InverseChange::RemoveFwmarkRule {
                mark: 1,
                table: 518,
            },
        );

        let plan = journal.rollback_plan("instance-a");
        assert_eq!(
            plan,
            vec![
                InverseChange::RemoveFwmarkRule {
                    mark: 1,
                    table: 518
                },
                InverseChange::RestoreDns {
                    previous_content: Some("nameserver 192.168.1.1\n".to_string())
                },
                owned_route("10.7.0.0/24"),
            ],
            "rollback plan = Owned in reverse; PreExisting never appears"
        );

        // Journal entry ids are monotonic; PreExisting has no undo action
        let ids: Vec<u64> = journal.entries().iter().map(|e| e.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted, "ids are monotonic");
        for entry in journal.entries() {
            if entry.ownership == Ownership::PreExisting {
                assert!(
                    entry.inverse.is_none(),
                    "PreExisting never has an undo action"
                );
            }
        }
    }

    #[test]
    fn pre_existing_never_undone() {
        let mut journal = SideEffectJournal::new();
        let id = journal.record_pre_existing(SystemArea::Dns, "resolv.conf (pre-existing)");

        let err = journal
            .undo_entry(id, "instance-a")
            .expect_err("PreExisting refuses undo");
        assert_eq!(err.code(), CODE_SIDE_EFFECT_FOREIGN);
        match err {
            SideEffectError::ForeignEntry { owner, .. } => {
                assert_eq!(owner, "", "PreExisting owner is the empty string");
            }
            other => panic!("expected ForeignEntry, got {other:?}"),
        }
        assert!(
            journal.rollback_plan("instance-a").is_empty(),
            "rollback plan must not contain PreExisting"
        );
    }

    #[test]
    fn rollback_scoped_to_owner() {
        let mut journal = SideEffectJournal::new();
        journal.record_owned(
            SystemArea::Route,
            "instance-a",
            "route 10.7.0.1/24",
            owned_route("10.7.0.1/24"),
        );
        let b_id = journal.record_owned(
            SystemArea::Firewall,
            "instance-b",
            "fwmark rule 0x2 table 519",
            InverseChange::RemoveFwmarkRule {
                mark: 2,
                table: 519,
            },
        );

        // instance-a's rollback plan excludes instance-b's entries (acceptance: undo only this
        // instance's modifications)
        let plan = journal.rollback_plan("instance-a");
        assert_eq!(plan, vec![owned_route("10.7.0.1/24")]);

        // Undoing someone else's entry out of scope -> refused with a stable code
        let err = journal.undo_entry(b_id, "instance-a").unwrap_err();
        assert_eq!(err.code(), CODE_SIDE_EFFECT_FOREIGN);

        // The owner itself may undo
        let inverse = journal.undo_entry(b_id, "instance-b").unwrap();
        assert_eq!(
            inverse,
            InverseChange::RemoveFwmarkRule {
                mark: 2,
                table: 519
            }
        );

        // Unknown entry -> stable code
        let err = journal.undo_entry(999, "instance-a").unwrap_err();
        assert_eq!(err.code(), CODE_SIDE_EFFECT_UNKNOWN);
    }

    #[test]
    fn failed_step_rolls_back_only_applied() {
        // Simulated apply sequence: step1 succeeds, step2 succeeds, step3 fails (never journaled)
        let mut journal = SideEffectJournal::new();
        journal.record_pre_existing(SystemArea::Route, "default via 192.168.1.1 dev eth0");
        let _step1 = journal.record_owned(
            SystemArea::Route,
            "instance-a",
            "route 10.7.0.0/24 dev rillane0",
            owned_route("10.7.0.0/24"),
        );
        let _step2 = journal.record_owned(
            SystemArea::Firewall,
            "instance-a",
            "fwmark rule 0x1 table 518",
            InverseChange::RemoveFwmarkRule {
                mark: 1,
                table: 518,
            },
        );
        // step3 failed: record_owned was not called -- the journal has no such step
        assert_eq!(journal.len(), 3, "failed steps do not enter the journal");

        // Rollback plan after the failure: only this instance's succeeded entries, in reverse
        let plan = journal.rollback_plan("instance-a");
        assert_eq!(
            plan,
            vec![
                InverseChange::RemoveFwmarkRule {
                    mark: 1,
                    table: 518
                },
                owned_route("10.7.0.0/24"),
            ],
            "any failing step undoes only this instance's applied entries"
        );
        assert!(
            !plan
                .iter()
                .any(|inverse| matches!(inverse, InverseChange::RestoreLinkState { .. })),
            "no undo action exists for steps that never ran"
        );
    }

    #[test]
    fn dns_undo_restores_not_deletes() {
        let mut journal = SideEffectJournal::new();
        journal.record_owned(
            SystemArea::Dns,
            "instance-a",
            "resolv.conf rewritten",
            InverseChange::RestoreDns {
                previous_content: Some("nameserver 192.168.1.1\n".to_string()),
            },
        );
        // No custom DNS before enabling: restore system default behavior (None), not delete the file
        journal.record_owned(
            SystemArea::Dns,
            "instance-a",
            "resolv.conf rewritten (was system default)",
            InverseChange::RestoreDns {
                previous_content: None,
            },
        );

        let plan = journal.rollback_plan("instance-a");
        assert_eq!(plan.len(), 2);
        // Rollback plan is reversed: the later-recorded entry (previous_content: None) undoes first
        assert!(matches!(
            &plan[0],
            InverseChange::RestoreDns {
                previous_content: None
            }
        ));
        assert!(matches!(
            &plan[1],
            InverseChange::RestoreDns {
                previous_content: Some(_)
            }
        ));
    }

    #[test]
    fn area_strings_are_stable() {
        assert_eq!(SystemArea::Route.as_str(), "route");
        assert_eq!(SystemArea::Dns.as_str(), "dns");
        assert_eq!(SystemArea::Firewall.as_str(), "firewall");
    }
}
