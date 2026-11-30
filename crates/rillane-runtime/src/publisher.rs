//! Config publish coordinator (RIL-019): transactional publication of generated
//! generations — the five phases prepare → apply → publish → drain → reclaim and
//! their persistence order.
//!
//! **Persistence order (acceptance: disk and effective state are explainable and
//! reconcilable)**: the journal file is the sole authority — each phase writes the
//! journal first (temp file + atomic rename), then mutates the in-memory mirror and
//! on-disk directories. publish is the **commit point**: flipping `effective` to
//! the new generation in the journal makes it live; any interruption before the
//! commit point (a suspended prepare/applied) is rolled back on recovery — the old
//! generation stays effective, and startup assembly re-exports the OS surface from
//! the effective generation; there is no "half-applied" steady state.
//!
//! **Crash-recoverable**: `recover()` reads the journal at startup —
//! `pending: Prepared` (candidate staged but not applied) discards the staging
//! directory; `pending: Applied` (applied successfully but not committed) is also
//! rolled back (application is idempotent; uncommitted means void).
//!
//! **Reconcilable**: `reconcile()` reports four categories — effective / staged /
//! retained / orphan (a directory on disk with no journal record) — and `reclaim()`
//! converges: orphans and retained generations beyond the retention bound are
//! removed together.
//!
//! Wiring boundary: runtime config-plane wiring (subscription refresh → generation
//! → transact) and OS-plane drain session evacuation belong to the RIL-022/023
//! consumer side; this module only contracts the publish transaction and disk state.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use rillane_config::RuntimeGeneration;

/// Stable reason code: journal corrupted (unparseable / identity mismatch) — no semantic guessing.
pub const CODE_JOURNAL_CORRUPT: &str = "publish.journal.corrupt";
/// Stable reason code: the transaction's generation equals the effective generation (no change; rejects a no-op commit).
pub const CODE_GENERATION_UNCHANGED: &str = "publish.generation.unchanged";

/// Publish coordinator error (message text may evolve; `code()` is stable).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    /// Journal file corrupted
    #[error("{CODE_JOURNAL_CORRUPT}: publish journal is unparseable: {detail}")]
    JournalCorrupt {
        /// Human-readable detail
        detail: String,
    },
    /// Candidate generation equals the effective generation
    #[error("{CODE_GENERATION_UNCHANGED}: candidate generation {generation_id} equals the effective generation; refusing a no-op publish")]
    GenerationUnchanged {
        /// Candidate generation identity
        generation_id: String,
    },
    /// apply phase failed (OS/runtime plane application failed — old generation retained)
    #[error("publish transaction apply failed (old generation retained): {0}")]
    ApplyFailed(String),
}

impl PublishError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            PublishError::JournalCorrupt { .. } => CODE_JOURNAL_CORRUPT,
            PublishError::GenerationUnchanged { .. } => CODE_GENERATION_UNCHANGED,
            PublishError::ApplyFailed(_) => "publish.apply.failed",
        }
    }
}

/// Transaction phase (journal persistence surface): Prepared = candidate staged;
/// Applied = apply callback succeeded but commit not written. Recovery policy:
/// both roll back (publish is the commit point).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishPhase {
    Prepared,
    Applied,
}

/// Suspended transaction (journal `pending` face): Some = an unfinished transaction exists; decided at recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTx {
    /// Candidate generation identity
    pub generation_id: String,
    /// Phase reached
    pub phase: PublishPhase,
    /// Transaction start time (epoch seconds; diagnostics only, not used in recovery decisions)
    pub started_at_epoch: u64,
}

/// Effective-generation entry (journal `effective` face).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveEntry {
    /// Effective generation identity
    pub generation_id: String,
    /// Publish time (epoch seconds)
    pub published_at_epoch: u64,
}

/// Retired generation kept for draining (drain-plane product, reclaimed by `reclaim()`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetainedEntry {
    /// Retired generation identity
    pub generation_id: String,
    /// Retirement time (epoch seconds)
    pub retired_at_epoch: u64,
}

/// Publish journal (authoritative on-disk state): `<state_dir>/publish-journal.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PublishJournal {
    /// Effective generation; None = never published
    #[serde(default)]
    pub effective: Option<EffectiveEntry>,
    /// Unfinished transaction; None = no pending transaction
    #[serde(default)]
    pub pending: Option<PendingTx>,
    /// Retired generations kept (newest→oldest; reclaim converges from the tail)
    #[serde(default)]
    pub retained: Vec<RetainedEntry>,
}

impl PublishJournal {
    fn load(path: &Path) -> Result<Self, PublishError> {
        match fs::read_to_string(path) {
            Ok(text) => {
                if text.trim().is_empty() {
                    return Ok(Self::default());
                }
                serde_json::from_str(&text).map_err(|e| PublishError::JournalCorrupt {
                    detail: e.to_string(),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(PublishError::JournalCorrupt {
                detail: e.to_string(),
            }),
        }
    }

    /// Atomic write: temp file + rename (persistence order — the journal is the
    /// commit authority; a half-written temp file never takes effect).
    fn store(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(
            &tmp,
            serde_json::to_string_pretty(self).expect("journal should serialize"),
        )?;
        fs::rename(&tmp, path)
    }
}

/// Reconcile report (product of `reconcile()`): the four-way explanation of disk
/// vs effective state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    /// Effective generation (journal authority); None = never published
    pub effective: Option<String>,
    /// Candidate staging directories (pending present or left behind)
    pub staged: Vec<String>,
    /// Retained generations (journal retained face)
    pub retained: Vec<String>,
    /// Orphans: a directory on disk with no journal record at all (removed by reclaim)
    pub orphans: Vec<String>,
}

fn epoch_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Config publish coordinator: manages the journal and generation staging
/// directories under `<state_dir>`.
pub struct PublishCoordinator {
    state_dir: PathBuf,
    journal_path: PathBuf,
    journal: PublishJournal,
}

impl PublishCoordinator {
    /// Open (or initialize) the coordinator. An unparseable journal is rejected —
    /// corrupted disk means no semantic guessing; manual reconciliation is required
    /// (`CODE_JOURNAL_CORRUPT`).
    pub fn open(state_dir: impl Into<PathBuf>) -> Result<Self, PublishError> {
        let state_dir = state_dir.into();
        let journal_path = state_dir.join("publish-journal.json");
        let journal = PublishJournal::load(&journal_path)?;
        Ok(Self {
            state_dir,
            journal_path,
            journal,
        })
    }

    /// Generation staging directory
    fn gen_dir(&self, generation_id: &str) -> PathBuf {
        self.state_dir.join("generations").join(generation_id)
    }

    /// Stage the candidate generation (disk face of the prepare phase): serialize
    /// into `generations/<gid>/generation.json`. An existing directory with the
    /// same identity is treated as an idempotent re-entry (same content implies
    /// the same identity).
    fn stage(&self, generation: &RuntimeGeneration) -> std::io::Result<()> {
        let dir = self.gen_dir(generation.generation_id());
        fs::create_dir_all(&dir)?;
        let text = serde_json::to_string_pretty(generation).expect("generation should serialize");
        fs::write(dir.join("generation.json"), text)
    }

    fn persist(&mut self) -> Result<(), PublishError> {
        self.journal
            .store(&self.journal_path)
            .map_err(|e| PublishError::JournalCorrupt {
                detail: format!("journal write failed: {e}"),
            })
    }

    /// Current effective generation identity
    pub fn effective(&self) -> Option<&str> {
        self.journal
            .effective
            .as_ref()
            .map(|e| e.generation_id.as_str())
    }

    /// Read-only journal mirror (diagnostics / control-plane data source)
    pub fn journal(&self) -> &PublishJournal {
        &self.journal
    }

    /// Recover: adjudicate the suspended transaction (call once at startup).
    ///
    /// - `pending: Prepared` → discard the staging directory and clear pending
    ///   (the old generation stays effective)
    /// - `pending: Applied`  → clear pending and likewise discard staging
    ///   (application is idempotent; uncommitted means void; the OS surface is
    ///   re-exported by startup assembly from `effective`)
    ///
    /// Returns recovery action notes (observability; empty = no pending transaction).
    pub fn recover(&mut self) -> Result<Vec<String>, PublishError> {
        let Some(pending) = self.journal.pending.take() else {
            return Ok(Vec::new());
        };
        let dir = self.gen_dir(&pending.generation_id);
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| PublishError::JournalCorrupt {
                detail: format!("staging directory cleanup failed: {e}"),
            })?;
        }
        let note = format!(
            "rolled back pending transaction {} ({:?}): publish commit point not passed; old generation stays effective",
            pending.generation_id, pending.phase
        );
        self.persist()?;
        Ok(vec![note])
    }

    /// Full publish transaction: prepare → apply → publish (commit point) → drain accounting.
    ///
    /// Persistence order:
    /// 1. prepare: stage the directory + write journal `pending{Prepared}` first
    /// 2. apply: caller callback applies the candidate to the runtime/OS plane;
    ///    on failure → clear pending (return Err, **old generation retained** —
    ///    acceptance: "OS apply failure retains the old generation")
    /// 3. publish: flip journal `effective` + clear pending in one atomic write —
    ///    the commit point; afterwards the old generation moves to `retained`
    ///    (drain accounting face; session evacuation is performed by the consumer
    ///    side against retained old generations)
    ///
    /// The `apply` callback must be idempotent: recovery may cause startup assembly
    /// to re-apply `effective`.
    pub fn transact<F>(
        &mut self,
        candidate: &RuntimeGeneration,
        apply: F,
    ) -> Result<PublishTxnOutcome, PublishError>
    where
        F: FnOnce(&RuntimeGeneration) -> Result<(), String>,
    {
        let candidate_id = candidate.generation_id().to_string();
        if self.effective() == Some(candidate_id.as_str()) {
            return Err(PublishError::GenerationUnchanged {
                generation_id: candidate_id,
            });
        }

        // —— prepare: disk first, then journal (mid-crash recovery handled by recover) ——
        self.stage(candidate)
            .map_err(|e| PublishError::JournalCorrupt {
                detail: format!("failed to stage candidate generation: {e}"),
            })?;
        self.journal.pending = Some(PendingTx {
            generation_id: candidate_id.clone(),
            phase: PublishPhase::Prepared,
            started_at_epoch: epoch_now(),
        });
        self.persist()?;

        // —— apply: on failure roll back pending; old generation retained ——
        if let Err(reason) = apply(candidate) {
            self.journal.pending = None;
            self.persist()?;
            let _ = fs::remove_dir_all(self.gen_dir(&candidate_id));
            return Err(PublishError::ApplyFailed(reason));
        }
        self.journal.pending = Some(PendingTx {
            phase: PublishPhase::Applied,
            ..self.journal.pending.take().expect("pending is present")
        });
        self.persist()?;

        // —— publish: commit point (one atomic write flips effective and clears pending) ——
        let previous = self.journal.effective.take();
        let previous_id = previous.as_ref().map(|e| e.generation_id.clone());
        self.journal.effective = Some(EffectiveEntry {
            generation_id: candidate_id.clone(),
            published_at_epoch: epoch_now(),
        });
        self.journal.pending = None;
        self.persist()?;

        // —— drain accounting: old generation moves to retained (consumer side evacuates sessions against it) ——
        if let Some(old) = previous {
            self.journal.retained.insert(
                0,
                RetainedEntry {
                    generation_id: old.generation_id,
                    retired_at_epoch: epoch_now(),
                },
            );
            self.persist()?;
        }

        Ok(PublishTxnOutcome {
            published: candidate_id,
            previous: previous_id,
        })
    }

    /// Reconcile: the four-way explanation of disk vs effective state
    /// (acceptance: "explainable and reconcilable").
    pub fn reconcile(&self) -> ReconcileReport {
        let mut report = ReconcileReport {
            effective: self.effective().map(str::to_string),
            ..Default::default()
        };
        let gens_dir = self.state_dir.join("generations");
        let entries = match fs::read_dir(&gens_dir) {
            Ok(entries) => entries,
            Err(_) => return report,
        };
        let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();
        if let Some(pending) = &self.journal.pending {
            report.staged.push(pending.generation_id.clone());
            known.insert(pending.generation_id.clone());
        }
        for entry in &self.journal.retained {
            report.retained.push(entry.generation_id.clone());
            known.insert(entry.generation_id.clone());
        }
        if let Some(effective) = &self.journal.effective {
            known.insert(effective.generation_id.clone());
        }
        let mut disk_ids: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        disk_ids.sort();
        for id in disk_ids {
            if !known.contains(&id) {
                report.orphans.push(id);
            }
        }
        report
    }

    /// Converge (reclaim phase): remove orphan directories and retired generations
    /// beyond the retention bound (keeping the newest `keep_retained`). Journal
    /// persistence happens before directory deletion — record first, act second;
    /// an interruption can only leave extra directories (visible at the next
    /// reconcile), never unaccounted ones.
    pub fn reclaim(&mut self, keep_retained: usize) -> Result<Vec<String>, PublishError> {
        let mut removed = Vec::new();

        // Orphans: on-disk directories with no journal record
        let report = self.reconcile();
        for orphan in &report.orphans {
            let dir = self.state_dir.join("generations").join(orphan);
            if fs::remove_dir_all(&dir).is_ok() {
                removed.push(orphan.clone());
            }
        }

        // Retired generations over the bound: remove the journal record first, then the directory
        while self.journal.retained.len() > keep_retained {
            let entry = self.journal.retained.pop().expect("length was checked");
            removed.push(entry.generation_id.clone());
        }
        self.persist()?;
        for id in &removed {
            let _ = fs::remove_dir_all(self.state_dir.join("generations").join(id));
        }
        Ok(removed)
    }
}

/// The outcome of one publish transaction (observable surface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishTxnOutcome {
    /// New effective generation
    pub published: String,
    /// Replaced previous generation (None = first publish)
    pub previous: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::{GenerationObject, ObjectId, ObjectKind, SourceId};

    fn temp_state_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rillane-publish-test-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Build a generation containing one node object; the tag goes into the object
    /// content hash — different tags always yield different generations.
    fn gen(tag: &str) -> RuntimeGeneration {
        let source = SourceId::new("local").expect("valid SourceId");
        RuntimeGeneration::build(
            vec![GenerationObject {
                id: ObjectId::new(source, "n1"),
                kind: ObjectKind::Node,
                content_hash: format!("hash-{tag}"),
            }],
            vec![],
        )
        .expect("valid generation")
    }

    #[test]
    fn transact_publishes_and_persists_commit_point() {
        let dir = temp_state_dir("txn");
        let mut coord = PublishCoordinator::open(&dir).expect("open");
        assert_eq!(coord.effective(), None, "no effective generation initially");

        let g1 = gen("v1");
        let outcome = coord
            .transact(&g1, |_| Ok(()))
            .expect("first publish succeeds");
        assert_eq!(outcome.published, g1.generation_id());
        assert_eq!(outcome.previous, None);
        assert_eq!(coord.effective(), Some(g1.generation_id()));

        // journal is disk-authoritative: re-open reads the same effective (persisted before in-memory)
        let reread = PublishCoordinator::open(&dir).expect("re-open");
        assert_eq!(reread.effective(), Some(g1.generation_id()));
        assert!(reread.journal().pending.is_none(), "no pending transaction");
        assert!(
            dir.join("generations")
                .join(g1.generation_id())
                .join("generation.json")
                .exists(),
            "generation content is staged and persisted"
        );

        // second publish: old generation moves to retained (drain accounting face)
        let g2 = gen("v2");
        let outcome = coord.transact(&g2, |_| Ok(())).expect("second publish");
        assert_eq!(outcome.previous, Some(g1.generation_id().to_string()));
        assert_eq!(coord.journal().retained.len(), 1);
        assert_eq!(
            coord.journal().retained[0].generation_id,
            g1.generation_id(),
            "old generation is retained in accounting"
        );
    }

    #[test]
    fn apply_failure_keeps_old_generation() {
        let dir = temp_state_dir("apply-fail");
        let mut coord = PublishCoordinator::open(&dir).expect("open");
        let g1 = gen("v1");
        coord.transact(&g1, |_| Ok(())).expect("first publish");
        let old_effective = g1.generation_id().to_string();

        // candidate apply failure → Err, old generation retained, no pending, staging removed
        let g2 = gen("v2");
        let err = coord
            .transact(&g2, |_| {
                Err("OS apply failed: route rule write rejected".to_string())
            })
            .expect_err("apply failure must propagate");
        assert!(matches!(err, PublishError::ApplyFailed(_)));
        assert_eq!(
            coord.effective(),
            Some(old_effective.as_str()),
            "old generation retained"
        );
        assert!(coord.journal().pending.is_none(), "no pending transaction");
        let reread = PublishCoordinator::open(&dir).expect("re-open");
        assert_eq!(reread.effective(), Some(old_effective.as_str()));
        assert!(reread.journal().pending.is_none());
        assert!(
            !dir.join("generations").join(g2.generation_id()).exists(),
            "failed candidate's staging directory removed"
        );

        // re-publishing the same generation rejects the no-op
        let err = coord
            .transact(&g1, |_| Ok(()))
            .expect_err("same generation rejected");
        assert_eq!(err.code(), CODE_GENERATION_UNCHANGED);
    }

    #[test]
    fn recovery_rolls_back_prepared_and_applied() {
        // crash after prepare: journal has pending Prepared + staging directory
        let dir = temp_state_dir("recover-prepared");
        let mut coord = PublishCoordinator::open(&dir).expect("open");
        let g1 = gen("v1");
        coord.transact(&g1, |_| Ok(())).expect("first publish");
        let g2 = gen("v2");
        let staged = dir.join("generations").join(g2.generation_id());
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("generation.json"), "x").unwrap();
        coord.journal.pending = Some(PendingTx {
            generation_id: g2.generation_id().to_string(),
            phase: PublishPhase::Prepared,
            started_at_epoch: 0,
        });
        coord.persist().expect("persist");

        let notes = coord.recover().expect("recover");
        assert_eq!(notes.len(), 1, "rollback notes: {notes:?}");
        assert_eq!(
            coord.effective(),
            Some(g1.generation_id()),
            "old generation stays effective"
        );
        assert!(coord.journal.pending.is_none());
        assert!(!staged.exists(), "staging directory removed");

        // crash after apply, before publish: pending Applied is rolled back likewise
        let dir = temp_state_dir("recover-applied");
        let mut coord = PublishCoordinator::open(&dir).expect("open");
        coord.transact(&g1, |_| Ok(())).expect("first publish");
        coord.journal.pending = Some(PendingTx {
            generation_id: g2.generation_id().to_string(),
            phase: PublishPhase::Applied,
            started_at_epoch: 0,
        });
        coord.persist().expect("persist");
        let notes = coord.recover().expect("recover");
        assert_eq!(notes.len(), 1);
        assert_eq!(
            coord.effective(),
            Some(g1.generation_id()),
            "uncommitted means void"
        );
        assert!(coord.journal.pending.is_none());
    }

    #[test]
    fn reconcile_reports_disk_vs_effective_and_reclaim_converges() {
        let dir = temp_state_dir("reconcile");
        let mut coord = PublishCoordinator::open(&dir).expect("open");

        // publish three generations in a row (each replaces the previous; retained grows)
        let g1 = gen("v1");
        coord.transact(&g1, |_| Ok(())).expect("p1");
        let g2 = gen("v2");
        coord.transact(&g2, |_| Ok(())).expect("p2");
        let g3 = gen("v3");
        coord.transact(&g3, |_| Ok(())).expect("p3");

        // manually create an orphan directory (on disk, absent from journal)
        let orphan = dir.join("generations").join("orphan-gid");
        fs::create_dir_all(&orphan).unwrap();

        let report = coord.reconcile();
        assert_eq!(report.effective, Some(g3.generation_id().to_string()));
        assert!(report.staged.is_empty(), "no pending: {:?}", report.staged);
        assert_eq!(
            report.retained,
            vec![
                g2.generation_id().to_string(),
                g1.generation_id().to_string()
            ],
            "retained in newest→oldest order"
        );
        assert_eq!(report.orphans, vec!["orphan-gid".to_string()]);

        // reclaim: orphan removed + retained converged to 1 (newest retirement)
        let removed = coord.reclaim(1).expect("reclaim");
        assert!(
            removed.iter().any(|i| i == "orphan-gid"),
            "orphan removed: {removed:?}"
        );
        assert!(
            removed.iter().any(|id| id == g1.generation_id()),
            "oldest retirement removed: {removed:?}"
        );
        assert!(!orphan.exists());
        let report = coord.reconcile();
        assert_eq!(report.orphans.len(), 0);
        assert_eq!(report.retained.len(), 1);
        assert_eq!(
            report.retained[0],
            g2.generation_id().to_string(),
            "newest retirement retained"
        );

        // journal is disk-authoritative for reconciliation: re-open reads the converged state
        let reread = PublishCoordinator::open(&dir).expect("re-open");
        assert_eq!(reread.journal().retained.len(), 1);
        assert_eq!(reread.effective(), Some(g3.generation_id()));
    }

    #[test]
    fn corrupt_journal_is_rejected_not_guessed() {
        let dir = temp_state_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("publish-journal.json"), "{{{ not json").unwrap();
        let err = PublishCoordinator::open(&dir)
            .err()
            .expect("corrupt journal rejected");
        assert_eq!(err.code(), CODE_JOURNAL_CORRUPT);
    }
}
