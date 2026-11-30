//! Lifecycle recovery (RIL-031, OS-neutral plane; the RIL-035 Windows plane reuses the same
//! journal): crash journal (persisted JSONL) + reboot repair + network-switch recovery action
//! mapping. The journal itself and the event -> action mapping are OS-neutral (ungated); the
//! three exec entries (recover/journaling_executor/handle_network_event) fork per platform on
//! parser and missing-target predicate: the Linux shape is item-level gated here, the Windows
//! shape lives in [`super::win_recovery`] (reusing this module's journal types and
//! [`plan_for_event`]).
//!
//! Division of labor vs the RIL-018 in-memory [`SideEffectJournal`](crate::network::SideEffectJournal):
//! that one is the change ledger within a single run (in-process rollback on graceful shutdown --
//! runtime stop already has TUN teardown route rollback/DNS service stop); this module handles
//! the **post-crash** leftovers -- once the process dies the in-memory ledger is gone, hence the
//! disk persistence:
//!
//! - **Journaling**: [`journaling_executor`] wraps the route executor -- **journals only on
//!   successful execution** (a failure produces no system change, no undo needed); the payload
//!   uses the RIL-029 `step_payload` shape ("plan = execution" from the same source, no second
//!   construction path); on recovery it is parsed back into `AppliedStep` and undone via
//!   `undo_argv`. argv outside the shape family executes successfully but is not journaled
//!   (audit warn names it -- the journaling plane only covers the RIL-029 shape family).
//! - **Recovery**: [`recover`] undoes in reverse order (newest first); a missing target counts
//!   as already undone (idempotent, same wording as takeover `is_missing`); failures are
//!   reported item by item without swallowing and the remaining entries continue; a
//!   `FileSnapshot` entry is written back only when the current content != the backup (equal =
//!   already restored, idempotent skip that does not touch mtime); the ledger is cleared at the
//!   end -- **repeated starts leave no residue** (the second recover has zero pending items and
//!   zero actions).
//! - **Switching**: [`handle_network_event`] maps an RIL-029 [`NetworkEvent`] to a recovery
//!   action: egress restored/default route changed -> idempotent replay of route entries
//!   (EEXIST counts as already-present success); connectivity lost/DNS changed -> leave the
//!   system state alone (following DNS hijack changes belongs to the DNS service plane; undoing
//!   them here would only cause churn -- the audit honestly records `none`). DNS recovery on the
//!   crash path is carried by `FileSnapshot`: when resolv.conf is stuck in the hijack state and
//!   the listener is dead, startup recovery writes back the pre-takeover original.
//! - **Audit**: every undo/restore/corrupt-line skip goes through `tracing` (target
//!   `rillane::recovery`) -- the abnormal-exit log plane.
//!
//! Test surface: journal path and executors are all injectable (temp dir + recording closures);
//! the real `ip` binary is not on the test path.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::network::NetworkEvent;

// Platform dependencies of the Linux exec entries (parser/predicates/executor types) --
// item-level gated; the module body is OS-neutral (the RIL-035 Windows plane reuses the journal
// in win_recovery.rs)
#[cfg(target_os = "linux")]
use std::sync::Arc;

#[cfg(target_os = "linux")]
use crate::network::{parse_step_payload, StepExecutor};

/// Audit log target (abnormal exits/recovery actions all go here; filterable by target).
pub const AUDIT_TARGET: &str = "rillane::recovery";

/// Crash journal entry (one per JSONL line).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEntry {
    /// Route step: `payload` is the space-joined argv sequence of an RIL-029 AppliedStep;
    /// on recovery it is parsed back into a step and its `undo_argv` is executed in reverse.
    RouteStep { seq: u64, payload: String },
    /// File snapshot: the full original of a system file (e.g. resolv.conf) taken before
    /// takeover; on recovery it is written back only when the current content != the backup.
    FileSnapshot {
        seq: u64,
        path: String,
        backup: String,
    },
}

/// Recovery report (honest per item, no swallowed errors).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Undone steps (undo argv space-joined strings)
    pub undone: Vec<String>,
    /// Target was already absent = counted as undone (idempotent)
    pub already_gone: Vec<String>,
    /// Undo failures (`"<argv>: <error>"`) -- remaining entries continue to be processed
    pub failed: Vec<String>,
    /// Number of file snapshots written back
    pub snapshots_restored: usize,
    /// Number of snapshots skipped because content already equals the backup (idempotent)
    pub snapshots_skipped: usize,
    /// Number of corrupt ledger lines skipped (visible to audit, not silently dropped)
    pub corrupt_lines_skipped: u32,
}

/// Pending snapshot: entries + corrupt line count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSnapshot {
    pub entries: Vec<JournalEntry>,
    pub corrupt_lines: u32,
}

/// Persisted crash journal (JSONL; path injected, real deployments put it under
/// /var/lib/rillane).
pub struct CrashJournal {
    path: PathBuf,
}

impl CrashJournal {
    /// Opens (does not create -- the file appears when the first entry is journaled).
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Journal file path (used to reopen the same file in tests).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads pending items: parses line by line, skips and counts corrupt lines
    /// (audit at [`AUDIT_TARGET`]).
    pub fn pending(&self) -> JournalSnapshot {
        let mut entries = Vec::new();
        let mut corrupt = 0;
        let Ok(raw) = std::fs::read_to_string(&self.path) else {
            return JournalSnapshot {
                entries,
                corrupt_lines: 0,
            };
        };
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<JournalEntry>(line) {
                Ok(entry) => entries.push(entry),
                Err(e) => {
                    corrupt += 1;
                    warn!(
                        target: AUDIT_TARGET,
                        line = line.get(..80).unwrap_or(line),
                        error = %e,
                        "skipping corrupt crash-journal line (not silently dropped)"
                    );
                }
            }
        }
        JournalSnapshot {
            entries,
            corrupt_lines: corrupt,
        }
    }

    /// Appends one entry (creates missing parent dirs); returns the sequence number.
    pub fn append(&self, entry: JournalEntry) -> io::Result<u64> {
        let seq = self.next_seq();
        let mut line_entry = entry;
        match &mut line_entry {
            JournalEntry::RouteStep { seq: s, .. } => *s = seq,
            JournalEntry::FileSnapshot { seq: s, .. } => *s = seq,
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(
            f,
            "{}",
            serde_json::to_string(&line_entry).expect("entry must serialize")
        )?;
        Ok(seq)
    }

    /// Journals one route step (apply payload).
    pub fn append_route_step(&self, payload: &str) -> io::Result<u64> {
        self.append(JournalEntry::RouteStep {
            seq: 0,
            payload: payload.to_string(),
        })
    }

    /// Journals one file snapshot (full original).
    pub fn append_file_snapshot(&self, path: &str, backup: &str) -> io::Result<u64> {
        self.append(JournalEntry::FileSnapshot {
            seq: 0,
            path: path.to_string(),
            backup: backup.to_string(),
        })
    }

    /// Clears the ledger (graceful shutdown/recovery wrap-up): truncates to empty.
    pub fn clear(&self) -> io::Result<()> {
        std::fs::write(&self.path, b"")
    }

    /// Keeps only the given entries (recovery wrap-up: failed entries stay for retry, succeeded
    /// entries are cleared).
    pub fn retain(&self, keep: &[JournalEntry]) -> io::Result<()> {
        if keep.is_empty() {
            return self.clear();
        }
        let mut body = String::new();
        for e in keep {
            body.push_str(&serde_json::to_string(e).expect("entry must serialize"));
            body.push('\n');
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, body)
    }

    /// Next sequence number = max existing entry sequence + 1.
    fn next_seq(&self) -> u64 {
        self.pending()
            .entries
            .iter()
            .map(|e| match e {
                JournalEntry::RouteStep { seq, .. } => *seq,
                JournalEntry::FileSnapshot { seq, .. } => *seq,
            })
            .max()
            .unwrap_or(0)
            + 1
    }
}

/// Whether the `io::Error` means "target does not exist" (same wording as takeover is_missing:
/// ip output "No such..." / "Cannot find device").
#[cfg(target_os = "linux")]
fn is_missing(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || e.to_string().contains("No such")
        || e.to_string().contains("Cannot find device")
}

/// Whether the `io::Error` means "target already exists" (same wording as takeover is_eexist).
#[cfg(target_os = "linux")]
fn is_eexist(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AlreadyExists || e.to_string().contains("File exists")
}

/// Reboot repair: undoes all pending items in reverse order (newest first), clearing the ledger
/// at the end. A single failure is neither swallowed nor fatal -- failures go into `failed` and
/// **stay journaled** (retried on the next start), succeeded entries are cleared; if all
/// succeed the ledger is emptied (repeated starts leave no residue).
#[cfg(target_os = "linux")]
pub fn recover(journal: &CrashJournal, exec: &StepExecutor) -> io::Result<RecoveryReport> {
    let snapshot = journal.pending();
    let mut report = RecoveryReport {
        corrupt_lines_skipped: snapshot.corrupt_lines,
        ..Default::default()
    };
    let mut failed_entries: Vec<JournalEntry> = Vec::new();
    for entry in snapshot.entries.iter().rev() {
        match entry {
            JournalEntry::RouteStep { payload, .. } => {
                let step = match parse_step_payload(payload) {
                    Ok(s) => s,
                    Err(e) => {
                        report
                            .failed
                            .push(format!("{payload}: unparseable payload: {e}"));
                        continue;
                    }
                };
                let undo = step.undo_argv();
                match exec(&undo) {
                    Ok(()) => {
                        tracing::info!(target: AUDIT_TARGET, argv = %undo.join(" "), "crash residue undone");
                        report.undone.push(undo.join(" "));
                    }
                    Err(e) if is_missing(&e) => {
                        tracing::info!(target: AUDIT_TARGET, argv = %undo.join(" "), "target absent, counted as undone");
                        report.already_gone.push(undo.join(" "));
                    }
                    Err(e) => {
                        tracing::warn!(target: AUDIT_TARGET, argv = %undo.join(" "), error = %e, "undo failed");
                        report.failed.push(format!("{}: {e}", undo.join(" ")));
                        failed_entries.push(entry.clone());
                    }
                }
            }
            JournalEntry::FileSnapshot { path, backup, .. } => {
                match std::fs::read_to_string(path) {
                    Ok(current) if current == *backup => {
                        // Content already equals the backup: already-restored state, idempotent
                        // skip (does not touch mtime)
                        report.snapshots_skipped += 1;
                    }
                    _ => {
                        if let Some(parent) = Path::new(path).parent() {
                            if std::fs::create_dir_all(parent).is_ok() {
                                // Rebuild missing parent dirs on demand; write failures are still
                                // reported honestly
                            }
                        }
                        match std::fs::write(path, backup) {
                            Ok(()) => {
                                tracing::info!(target: AUDIT_TARGET, path, "system file restored to pre-takeover original");
                                report.snapshots_restored += 1;
                            }
                            Err(e) => {
                                tracing::warn!(target: AUDIT_TARGET, path, error = %e, "file restore failed");
                                report.failed.push(format!("{path}: {e}"));
                                failed_entries.push(entry.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    // Failed entries stay journaled (retried on the next start), succeeded entries are cleared;
    // all succeeded = ledger emptied
    journal.retain(&failed_entries)?;
    Ok(report)
}

/// Journaling executor: wraps the real route executor -- **journals only on successful
/// execution** (the undo payload is derived from the apply payload, no second construction
/// path); argv outside the shape family executes successfully but is not journaled (audit warn
/// names it); a journaling write failure does not affect an already-applied system change
/// (reported via warn).
#[cfg(target_os = "linux")]
pub fn journaling_executor(journal: Arc<CrashJournal>, inner: StepExecutor) -> StepExecutor {
    Arc::new(move |argv: &[String]| {
        inner(argv)?;
        let payload = argv.join(" ");
        match parse_step_payload(&payload) {
            Ok(_) => {
                if let Err(e) = journal.append_route_step(&payload) {
                    warn!(
                        target: AUDIT_TARGET,
                        payload = %payload,
                        error = %e,
                        "failed to write crash journal (system change already applied; the recovery plane is missing this entry)"
                    );
                }
            }
            Err(e) => {
                warn!(
                    target: AUDIT_TARGET,
                    payload = %payload,
                    error = %e,
                    "payload outside shape family: executed successfully but not journaled (no undo construction path)"
                );
            }
        }
        Ok(())
    })
}

/// Network-switch recovery action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkRecoveryAction {
    /// Idempotent replay of route entries (apply argv; EEXIST counts as already-present success)
    ReassertRoutes,
    /// Leave the system state alone (following DNS hijack changes belongs to the DNS service
    /// plane; audit records none)
    None,
}

/// Event -> action mapping: egress restored/default route switch (a new egress exists) -> route
/// replay; everything else (egress fully lost, DNS changed) -> do nothing -- undoing would only
/// cause churn.
pub fn plan_for_event(event: &NetworkEvent) -> NetworkRecoveryAction {
    match event {
        NetworkEvent::DefaultRouteChanged { interface: Some(_) }
        | NetworkEvent::ConnectivityRestored => NetworkRecoveryAction::ReassertRoutes,
        NetworkEvent::DefaultRouteChanged { interface: None }
        | NetworkEvent::ConnectivityLost
        | NetworkEvent::SystemDnsChanged => NetworkRecoveryAction::None,
    }
}

/// Handles one network event: executes the recovery action per the mapping and returns the
/// audit name (`"reassert_routes"` / `"none"`). Route replay: EEXIST = already present
/// (success); other failures warn per item (do not interrupt subsequent entries).
#[cfg(target_os = "linux")]
pub fn handle_network_event(
    journal: &CrashJournal,
    exec: &StepExecutor,
    event: &NetworkEvent,
) -> &'static str {
    match plan_for_event(event) {
        NetworkRecoveryAction::None => {
            tracing::info!(target: AUDIT_TARGET, event = "none", "event requires no recovery action");
            "none"
        }
        NetworkRecoveryAction::ReassertRoutes => {
            let snapshot = journal.pending();
            for entry in snapshot.entries.iter().rev() {
                if let JournalEntry::RouteStep { payload, .. } = entry {
                    let step = match parse_step_payload(payload) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(
                                target: AUDIT_TARGET,
                                payload = %payload,
                                error = %e,
                                "replay skipped: unparseable payload"
                            );
                            continue;
                        }
                    };
                    let argv = step.argv();
                    match exec(&argv) {
                        Ok(()) => {
                            tracing::info!(target: AUDIT_TARGET, argv = %argv.join(" "), "route entry replayed");
                        }
                        Err(e) if is_eexist(&e) => {
                            tracing::info!(target: AUDIT_TARGET, argv = %argv.join(" "), "route entry already present (EEXIST counts as success)");
                        }
                        Err(e) => {
                            tracing::warn!(
                                target: AUDIT_TARGET,
                                argv = %argv.join(" "),
                                error = %e,
                                "route replay failed (continuing with remaining entries)"
                            );
                        }
                    }
                }
            }
            "reassert_routes"
        }
    }
}

// -- Unit tests: temp journal + injected executors; the real ip binary is not on the test path --

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Two valid RIL-029 shape payloads (fwmark rule / escape route).
    const STEP_A: &str = "ip rule add fwmark 24180 table 518";
    const STEP_B: &str = "ip route replace default wg-ril table 518";

    fn temp_journal(tag: &str) -> (PathBuf, CrashJournal) {
        let dir = std::env::temp_dir().join(format!(
            "ril031-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let journal = CrashJournal::open(dir.join("crash.jsonl"));
        (dir, journal)
    }

    fn recording() -> (StepExecutor, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let exec: StepExecutor = Arc::new(move |argv: &[String]| {
            l.lock().unwrap().push(argv.join(" "));
            Ok(())
        });
        (exec, log)
    }

    fn undo_of(payload: &str) -> String {
        parse_step_payload(payload).unwrap().undo_argv().join(" ")
    }

    fn err(msg: &str) -> io::Error {
        io::Error::other(msg.to_string())
    }

    #[test]
    fn append_and_pending_roundtrip_across_reopen() {
        let (_dir, journal) = temp_journal("roundtrip");
        assert_eq!(journal.append_route_step(STEP_A).unwrap(), 1);
        assert_eq!(
            journal
                .append_file_snapshot("/etc/resolv.conf", "nameserver 192.168.5.1\n")
                .unwrap(),
            2
        );
        let snap = journal.pending();
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.corrupt_lines, 0);
        assert_eq!(
            snap.entries[0],
            JournalEntry::RouteStep {
                seq: 1,
                payload: STEP_A.into()
            }
        );
        // The persisted ledger survives reopening across instances (simulating a reboot)
        let reopened = CrashJournal::open(journal.path());
        assert_eq!(reopened.pending(), snap);
    }

    #[test]
    fn corrupt_lines_skipped_and_counted() {
        let (dir, journal) = temp_journal("corrupt");
        journal.append_route_step(STEP_A).unwrap();
        // Power loss mid-write leaves a half line / manual corruption -- corrupt lines
        // are skipped and counted, not silently dropped
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("crash.jsonl"))
            .unwrap();
        writeln!(f, "{{broken json line").unwrap();
        journal.append_route_step(STEP_B).unwrap();
        let snap = journal.pending();
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.corrupt_lines, 1);
    }

    #[test]
    fn recover_undoes_in_reverse_order_and_clears() {
        let (_dir, journal) = temp_journal("reverse");
        journal.append_route_step(STEP_A).unwrap();
        journal.append_route_step(STEP_B).unwrap();
        let (exec, log) = recording();
        let report = recover(&journal, &exec).unwrap();
        // Newest undone first
        assert_eq!(*log.lock().unwrap(), vec![undo_of(STEP_B), undo_of(STEP_A)]);
        assert_eq!(report.undone.len(), 2);
        assert!(report.failed.is_empty());
        // Wrap-up clears the ledger: pending drops to zero
        assert!(journal.pending().entries.is_empty());
    }

    #[test]
    fn recover_missing_target_is_already_gone() {
        let (_dir, journal) = temp_journal("gone");
        journal.append_route_step(STEP_A).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let exec: StepExecutor = Arc::new(move |argv: &[String]| {
            l.lock().unwrap().push(argv.join(" "));
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        let report = recover(&journal, &exec).unwrap();
        assert_eq!(
            report.already_gone,
            vec![undo_of(STEP_A)],
            "absent target = already undone (idempotent), not a failure"
        );
        assert!(report.failed.is_empty());
        assert!(journal.pending().entries.is_empty());
    }

    #[test]
    fn recover_failure_reported_and_entry_retained_for_retry() {
        let (_dir, journal) = temp_journal("retry");
        journal.append_route_step(STEP_A).unwrap();
        journal.append_route_step(STEP_B).unwrap();
        // The first undo fails permanently, the second succeeds -- failures are not swallowed
        // and do not interrupt
        let exec: StepExecutor = Arc::new(|argv: &[String]| {
            if argv.first().map(|s| s.as_str()) == Some("ip")
                && argv.get(1).map(|s| s.as_str()) == Some("rule")
            {
                Err(err("permission denied"))
            } else {
                Ok(())
            }
        });
        let report = recover(&journal, &exec).unwrap();
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.undone.len(), 1);
        // Failed entries stay journaled for retry on the next start (leftovers are not
        // silently dropped)
        let leftover = journal.pending();
        assert_eq!(leftover.entries.len(), 1);
        assert_eq!(
            leftover.entries[0],
            JournalEntry::RouteStep {
                seq: 1,
                payload: STEP_A.into()
            }
        );
        // After a successful retry the ledger is emptied
        let (exec2, _log2) = recording();
        let report2 = recover(&journal, &exec2).unwrap();
        assert_eq!(report2.undone.len(), 1);
        assert!(journal.pending().entries.is_empty());
    }

    #[test]
    fn snapshot_restored_when_differs_and_skipped_when_equal() {
        let (dir, journal) = temp_journal("snapshot");
        let resolv = dir.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.66.66.66\n").unwrap(); // hijacked state
        let original = "nameserver 192.168.5.1\n";
        journal
            .append_file_snapshot(resolv.to_str().unwrap(), original)
            .unwrap();
        let (exec, _log) = recording();
        let report = recover(&journal, &exec).unwrap();
        assert_eq!(report.snapshots_restored, 1);
        assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);
        // Content already equals the backup: idempotent skip, no spurious rewrite
        journal
            .append_file_snapshot(resolv.to_str().unwrap(), original)
            .unwrap();
        let report2 = recover(&journal, &exec).unwrap();
        assert_eq!(report2.snapshots_skipped, 1);
        assert_eq!(report2.snapshots_restored, 0);
        assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);
    }

    #[test]
    fn repeat_start_leaves_no_residue() {
        let (dir, journal) = temp_journal("residue");
        journal.append_route_step(STEP_A).unwrap();
        journal
            .append_file_snapshot(
                dir.join("resolv.conf").to_str().unwrap(),
                "nameserver 1.1.1.1\n",
            )
            .unwrap();
        let (exec, _log) = recording();
        recover(&journal, &exec).unwrap();
        assert!(journal.pending().entries.is_empty());
        // Second start (repeated starts leave no residue): zero pending, zero actions
        let report2 = recover(&journal, &exec).unwrap();
        assert_eq!(report2, RecoveryReport::default());
    }

    #[test]
    fn journaling_executor_records_only_on_success() {
        let (_dir, journal) = temp_journal("journaling");
        // Success -> journal the undo entry
        let ok_exec: StepExecutor = Arc::new(|_: &[String]| Ok(()));
        let j = Arc::new(CrashJournal::open(journal.path()));
        let wrapped = journaling_executor(j.clone(), ok_exec);
        let argv: Vec<String> = STEP_A.split_whitespace().map(String::from).collect();
        wrapped(&argv).unwrap();
        let snap = j.pending();
        assert_eq!(
            snap.entries,
            vec![JournalEntry::RouteStep {
                seq: 1,
                payload: STEP_A.into()
            }]
        );
        // Failure -> no journaling (a failure produces no system change)
        let fail_exec: StepExecutor = Arc::new(|_: &[String]| Err(err("boom")));
        let wrapped2 = journaling_executor(j.clone(), fail_exec);
        let argv_b: Vec<String> = STEP_B.split_whitespace().map(String::from).collect();
        assert!(wrapped2(&argv_b).is_err());
        assert_eq!(j.pending().entries.len(), 1, "failures are not journaled");
        // Outside the shape family: executes successfully but is not journaled (no undo
        // construction path, audit warn)
        let ok_exec2: StepExecutor = Arc::new(|_: &[String]| Ok(()));
        let wrapped3 = journaling_executor(j.clone(), ok_exec2);
        let foreign: Vec<String> = ["rm", "-rf", "/"].iter().map(|s| s.to_string()).collect();
        wrapped3(&foreign).unwrap();
        assert_eq!(
            j.pending().entries.len(),
            1,
            "outside shape family is not journaled"
        );
    }

    #[test]
    fn event_mapping_routes_replay_on_restore_only() {
        assert_eq!(
            plan_for_event(&NetworkEvent::ConnectivityRestored),
            NetworkRecoveryAction::ReassertRoutes
        );
        assert_eq!(
            plan_for_event(&NetworkEvent::DefaultRouteChanged {
                interface: Some("wlan0".into())
            }),
            NetworkRecoveryAction::ReassertRoutes
        );
        // Egress fully lost / DNS changed: leave the system state alone (hijack following
        // belongs to the DNS service plane)
        assert_eq!(
            plan_for_event(&NetworkEvent::ConnectivityLost),
            NetworkRecoveryAction::None
        );
        assert_eq!(
            plan_for_event(&NetworkEvent::DefaultRouteChanged { interface: None }),
            NetworkRecoveryAction::None
        );
        assert_eq!(
            plan_for_event(&NetworkEvent::SystemDnsChanged),
            NetworkRecoveryAction::None
        );
    }

    #[test]
    fn reassert_replays_apply_argv_eexist_is_success() {
        let (_dir, journal) = temp_journal("reassert");
        journal.append_route_step(STEP_A).unwrap();
        journal.append_route_step(STEP_B).unwrap();
        // EEXIST wording: already-present counts as success, no error, no interruption
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let exec: StepExecutor = Arc::new(move |argv: &[String]| {
            l.lock().unwrap().push(argv.join(" "));
            if argv.first().map(|s| s.as_str()) == Some("ip")
                && argv.get(1).map(|s| s.as_str()) == Some("rule")
            {
                Err(err("RTNETLINK answers: File exists"))
            } else {
                Ok(())
            }
        });
        let action = handle_network_event(&journal, &exec, &NetworkEvent::ConnectivityRestored);
        assert_eq!(action, "reassert_routes");
        // Apply argv is replayed (not undo)
        let applied = log.lock().unwrap().clone();
        assert!(applied.contains(&parse_step_payload(STEP_A).unwrap().argv().join(" ")));
        assert!(applied.contains(&parse_step_payload(STEP_B).unwrap().argv().join(" ")));
        // A real failure neither panics nor interrupts (remaining entries continue)
        let fail_exec: StepExecutor = Arc::new(|_: &[String]| Err(err("no permission")));
        let action2 = handle_network_event(
            &journal,
            &fail_exec,
            &NetworkEvent::DefaultRouteChanged {
                interface: Some("eth1".into()),
            },
        );
        assert_eq!(action2, "reassert_routes");
    }

    #[test]
    fn seq_increases_across_reopen() {
        let (dir, journal) = temp_journal("seq");
        assert_eq!(journal.append_route_step(STEP_A).unwrap(), 1);
        drop(journal);
        let reopened = CrashJournal::open(dir.join("crash.jsonl"));
        assert_eq!(
            reopened.append_route_step(STEP_B).unwrap(),
            2,
            "sequence keeps increasing after reopen"
        );
    }

    #[test]
    fn snapshot_write_failure_retains_entry() {
        let (dir, journal) = temp_journal("snapfail");
        // The target directory is a file -- the write-back must fail and the entry stays
        // journaled
        let blocker = dir.join("blocked.conf");
        std::fs::write(&blocker, "x").unwrap();
        let target = blocker.join("resolv.conf");
        journal
            .append_file_snapshot(target.to_str().unwrap(), "original\n")
            .unwrap();
        let (exec, _log) = recording();
        let report = recover(&journal, &exec).unwrap();
        assert_eq!(report.failed.len(), 1);
        assert_eq!(
            journal.pending().entries.len(),
            1,
            "failed entry stays journaled"
        );
    }
}
