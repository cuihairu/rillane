//! Windows lifecycle recovery execution plane (RIL-035 first code
//! deliverable): reuses [`super::recovery::CrashJournal`] (the same JSONL
//! ledger, the same [`plan_for_event`] mapping, the same
//! [`RecoveryReport`] shape) — only the payload parser
//! ([`parse_win_step_payload`]'s route/netsh shape family) and the
//! missing/already-exists text predicates (Windows real-machine wording)
//! change. Honest entry by entry, no swallowed errors, failures stay in
//! the ledger for retry, nothing omitted relative to the Linux plane.
//!
//! OS-free: the executor is injectable and the ledger lands in a temp
//! directory — deterministically testable on the Linux verification seat;
//! real-machine IO (route.exe/netsh.exe actually executed via
//! [`super::win_net::win_step_executor`]) and the SCM service lifecycle /
//! driver dependency checks / signature constraints (real-machine evidence
//! for acceptance "service crash, hibernate, network switch, and
//! uninstall leave no routes/DNS behind; signature and dependency
//! constraints published") belong to the machine batch — hand-written
//! never-run FFI/SCM surfaces are not delivered (same discipline as
//! RIL-033/034).
//!
//! Covered semantics (mirroring the Linux recover):
//! - **Reverse-order undo**: newest first; a missing target = already
//!   undone (idempotent); a single entry failing is neither swallowed nor
//!   interrupting — it lands in `failed` and **stays in the ledger**
//!   (retried on next start), successful entries are cleared → repeated
//!   starts leave no residue;
//! - **File snapshots**: written back only when current content ≠ backup
//!   (equal = already-restored state, idempotent skip without touching
//!   mtime); a write failure stays in the ledger;
//! - **Network-switch replay**: [`plan_for_event`] decides (egress
//!   restored / default route changed → route entries replayed
//!   idempotently, EEXIST = already in place and successful; egress lost /
//!   DNS changed → do nothing — undoing would only create oscillation);
//!   replay **skips the DNS hijack shape** (on a network switch the
//!   listener address may have changed with the interface, DNS follows the
//!   DNS service plane — same reasoning as the Linux `None` mapping,
//!   honestly named in the audit);
//! - **Journaling executor**: only successful execution is journaled (a
//!   failure produces no system change, no undo needed); argv outside the
//!   Windows shape family executes but is not journaled (named in an
//!   audit warn).

use std::io;
use std::path::Path;
use std::sync::Arc;

use tracing::warn;

use super::recovery::{
    plan_for_event, CrashJournal, JournalEntry, NetworkRecoveryAction, RecoveryReport, AUDIT_TARGET,
};
use super::win_takeover::{
    is_eexist, is_missing, parse_win_step_payload, WinAppliedStep, WinStepExecutor,
};
use crate::network::NetworkEvent;

/// Startup repair (Windows payload family): undo all pending entries in
/// reverse order (newest first) and clear the ledger at the end.
/// Semantics match the Linux recover (module header).
pub fn recover_windows(
    journal: &CrashJournal,
    exec: &WinStepExecutor,
) -> io::Result<RecoveryReport> {
    let snapshot = journal.pending();
    let mut report = RecoveryReport {
        corrupt_lines_skipped: snapshot.corrupt_lines,
        ..Default::default()
    };
    let mut failed_entries: Vec<JournalEntry> = Vec::new();
    for entry in snapshot.entries.iter().rev() {
        match entry {
            JournalEntry::RouteStep { payload, .. } => {
                let undo = match parse_win_step_payload(payload) {
                    Ok(step) => step.undo_argv(),
                    Err(e) => {
                        report
                            .failed
                            .push(format!("{payload}: payload unparseable: {e}"));
                        continue;
                    }
                };
                match exec(&undo) {
                    Ok(()) => {
                        tracing::info!(target: AUDIT_TARGET, argv = %undo.join(" "), "crash residue undone");
                        report.undone.push(undo.join(" "));
                    }
                    Err(e) if is_missing(&e) => {
                        tracing::info!(target: AUDIT_TARGET, argv = %undo.join(" "), "missing target counts as already undone");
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
                        // Content already equals the backup: already
                        // restored, idempotent skip (mtime untouched)
                        report.snapshots_skipped += 1;
                    }
                    _ => {
                        if let Some(parent) = Path::new(path).parent() {
                            if std::fs::create_dir_all(parent).is_ok() {
                                // Recreate a missing parent as needed; a
                                // write failure is still reported honestly
                            }
                        }
                        match std::fs::write(path, backup) {
                            Ok(()) => {
                                tracing::info!(target: AUDIT_TARGET, path, "system file restored to pre-takeover text");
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
    // Failed entries stay in the ledger (retried next start), successful
    // entries are cleared; all successful = empty ledger
    journal.retain(&failed_entries)?;
    Ok(report)
}

/// Journaling executor (Windows shape family): wraps the real executor —
/// **only successful execution is journaled** (the undo payload is parsed
/// from the apply payload, no second construction path); argv outside the
/// Windows shape family executes but is not journaled (named in an audit
/// warn); a journal write failure does not affect an already-successful
/// system change (reported as a warn).
pub fn win_journaling_executor(
    journal: Arc<CrashJournal>,
    inner: WinStepExecutor,
) -> WinStepExecutor {
    Arc::new(move |argv: &[String]| {
        inner(argv)?;
        let payload = argv.join(" ");
        if parse_win_step_payload(&payload).is_ok() {
            if let Err(e) = journal.append_route_step(&payload) {
                warn!(
                    target: AUDIT_TARGET,
                    payload = %payload,
                    error = %e,
                    "crash journal write failed (system change already in effect, recovery plane is missing this entry)"
                );
            }
        } else {
            warn!(
                target: AUDIT_TARGET,
                payload = %payload,
                "payload outside the shape family: executed but not journaled (no undo construction path)"
            );
        }
        Ok(())
    })
}

/// Handle one network event (Windows payload family): execute the
/// recovery action per the [`plan_for_event`] mapping and return the
/// audit name (`"reassert_routes"` / `"none"`). Route replay: route
/// shapes replay idempotently (EEXIST = already in place and successful);
/// netsh DNS hijack shapes are **not replayed** (on a network switch the
/// listener address may have changed with the interface — DNS follows the
/// DNS service plane, same reasoning as the Linux `None` mapping); other
/// failures warn per entry (no interruption).
pub fn handle_network_event_windows(
    journal: &CrashJournal,
    exec: &WinStepExecutor,
    event: &NetworkEvent,
) -> &'static str {
    match plan_for_event(event) {
        NetworkRecoveryAction::None => {
            tracing::info!(target: AUDIT_TARGET, event = "none", "event needs no recovery action");
            "none"
        }
        NetworkRecoveryAction::ReassertRoutes => {
            let snapshot = journal.pending();
            for entry in snapshot.entries.iter().rev() {
                if let JournalEntry::RouteStep { payload, .. } = entry {
                    let parsed = parse_win_step_payload(payload);
                    let argv = match parsed {
                        Ok(step @ WinAppliedStep::RouteAdded { .. }) => step.argv(),
                        Ok(WinAppliedStep::DnsHijack { .. }) => {
                            tracing::info!(
                                target: AUDIT_TARGET,
                                payload = %payload,
                                "DNS hijack shape not replayed (follows the DNS service plane)"
                            );
                            continue;
                        }
                        Err(e) => {
                            warn!(
                                target: AUDIT_TARGET,
                                payload = %payload,
                                error = %e,
                                "replay skipped: payload unparseable"
                            );
                            continue;
                        }
                    };
                    match exec(&argv) {
                        Ok(()) => {
                            tracing::info!(target: AUDIT_TARGET, argv = %argv.join(" "), "route entry replayed successfully");
                        }
                        Err(e) if is_eexist(&e) => {
                            tracing::info!(target: AUDIT_TARGET, argv = %argv.join(" "), "route entry already in place (EEXIST counts as success)");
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Two valid payloads of the Windows shape family (include route /
    /// DNS hijack).
    fn step_route() -> WinAppliedStep {
        WinAppliedStep::RouteAdded {
            destination: "198.18.0.0".into(),
            mask: "255.254.0.0".into(),
            gateway: "192.168.5.1".into(),
            metric: 5,
            interface_index: 12,
        }
    }

    fn step_dns() -> WinAppliedStep {
        WinAppliedStep::DnsHijack {
            interface: "Wi-Fi".into(),
            address: "127.0.0.1".parse().unwrap(),
        }
    }

    fn temp_journal(tag: &str) -> (PathBuf, CrashJournal) {
        let dir = std::env::temp_dir().join(format!(
            "ril035-{}-{}-{}",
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

    fn recording() -> (WinStepExecutor, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let exec: WinStepExecutor = Arc::new(move |argv: &[String]| {
            l.lock().unwrap().push(argv.join(" "));
            Ok(())
        });
        (exec, log)
    }

    fn err(msg: &str) -> io::Error {
        io::Error::other(msg.to_string())
    }

    #[test]
    fn win_recover_undoes_in_reverse_and_reports_honestly() {
        let (_dir, journal) = temp_journal("undo");
        journal
            .append_route_step(&step_route().argv().join(" "))
            .unwrap();
        journal
            .append_route_step(&step_dns().argv().join(" "))
            .unwrap();
        let (exec, log) = recording();
        let report = recover_windows(&journal, &exec).unwrap();
        // Reverse order: newest (DNS) undone first
        assert_eq!(report.undone.len(), 2);
        assert_eq!(
            log.lock().unwrap().as_slice(),
            [
                step_dns().undo_argv().join(" "),
                step_route().undo_argv().join(" ")
            ]
        );
        // All successful = ledger cleared (repeated starts leave no
        // residue)
        assert!(journal.pending().entries.is_empty());
        let (exec2, _log2) = recording();
        let again = recover_windows(&journal, &exec2).unwrap();
        assert_eq!(again, RecoveryReport::default());
    }

    #[test]
    fn win_recover_missing_target_is_already_gone_and_failure_retained() {
        let (_dir, journal) = temp_journal("missing");
        journal
            .append_route_step(&step_route().argv().join(" "))
            .unwrap();
        // route delete finds nothing → Windows real-machine text →
        // idempotent already-undone
        let exec: WinStepExecutor = Arc::new(|argv: &[String]| {
            if argv[0] == "route" && argv[1] == "delete" {
                Err(err(
                    "The route deletion failed: The element could not be found.",
                ))
            } else {
                Ok(())
            }
        });
        let report = recover_windows(&journal, &exec).unwrap();
        assert!(report.undone.is_empty());
        assert_eq!(report.already_gone.len(), 1);
        assert!(report.failed.is_empty());
        assert!(
            journal.pending().entries.is_empty(),
            "idempotent undo clears the ledger too"
        );

        // A real failure: stays in the ledger for retry
        let (_d2, j2) = temp_journal("retain");
        j2.append_route_step(&step_route().argv().join(" "))
            .unwrap();
        let exec2: WinStepExecutor = Arc::new(|_: &[String]| Err(err("execution denied")));
        let r2 = recover_windows(&j2, &exec2).unwrap();
        assert_eq!(r2.failed.len(), 1);
        assert_eq!(
            j2.pending().entries.len(),
            1,
            "failed entry retained in the ledger"
        );
        // Retry after fixing succeeds and clears the ledger
        let (exec3, _) = recording();
        let r3 = recover_windows(&j2, &exec3).unwrap();
        assert_eq!(r3.undone.len(), 1);
        assert!(j2.pending().entries.is_empty());
    }

    #[test]
    fn win_recover_file_snapshot_skip_equal_and_restore_differs() {
        let (dir, journal) = temp_journal("snapshot");
        let snap_path = dir.join("resolver-state.txt");
        std::fs::write(&snap_path, "hijacked").unwrap();
        journal
            .append_file_snapshot(snap_path.to_str().unwrap(), "original")
            .unwrap();
        let (exec, _) = recording();
        let report = recover_windows(&journal, &exec).unwrap();
        assert_eq!(report.snapshots_restored, 1);
        assert_eq!(std::fs::read_to_string(&snap_path).unwrap(), "original");
        // Content already equals the backup: idempotent skip without
        // rewriting (journaling again simulates the snapshot of a second
        // takeover session — isomorphic to the Linux plane; under the
        // clear-ledger semantics the successful entry was already cleared
        // by the first recover, so the entry must be re-created to have
        // pending work)
        journal
            .append_file_snapshot(snap_path.to_str().unwrap(), "original")
            .unwrap();
        let report2 = recover_windows(&journal, &exec).unwrap();
        assert_eq!(report2.snapshots_skipped, 1);
        assert_eq!(report2.snapshots_restored, 0);
        assert_eq!(std::fs::read_to_string(&snap_path).unwrap(), "original");
    }

    #[test]
    fn win_journaling_executor_records_only_win_shapes_on_success() {
        let (dir, journal) = temp_journal("journaling");
        let (inner, _calls) = recording();
        let journalled = win_journaling_executor(Arc::new(journal), inner);
        // Windows shape success → journaled
        journalled(&step_route().argv()).unwrap();
        // Outside the shape family (Linux ip payload) executes but is not
        // journaled (no undo construction path)
        journalled(&["ip".to_string(), "route".to_string(), "replace".to_string()]).unwrap();
        // Windows shape execution failure → not journaled (a failure
        // produces no system change)
        let failing: WinStepExecutor = Arc::new(|_: &[String]| Err(err("execution denied")));
        let journalled2 = win_journaling_executor(
            Arc::new(CrashJournal::open(dir.join("crash.jsonl"))),
            failing,
        );
        assert!(journalled2(&step_dns().argv()).is_err());
        // Only the one successful in-family entry; zero journaling for
        // out-of-family and failures (reopening the path = the same shape
        // as a production restart)
        let snap = CrashJournal::open(dir.join("crash.jsonl")).pending();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(
            snap.entries[0],
            JournalEntry::RouteStep {
                seq: 1,
                payload: step_route().argv().join(" ")
            }
        );
    }

    #[test]
    fn win_network_event_reassert_replays_routes_skips_dns_hijack() {
        let (_dir, journal) = temp_journal("reassert");
        journal
            .append_route_step(&step_route().argv().join(" "))
            .unwrap();
        journal
            .append_route_step(&step_dns().argv().join(" "))
            .unwrap();

        // Egress lost / DNS changed → system state untouched (the executor
        // must never be called)
        let noop_exec: WinStepExecutor =
            Arc::new(|argv: &[String]| Err(err(&format!("must not execute: {argv:?}"))));
        assert_eq!(
            handle_network_event_windows(&journal, &noop_exec, &NetworkEvent::ConnectivityLost),
            "none"
        );
        assert_eq!(
            handle_network_event_windows(
                &journal,
                &noop_exec,
                &NetworkEvent::DefaultRouteChanged { interface: None }
            ),
            "none"
        );

        // Egress restored → route entries replayed idempotently; DNS
        // hijack shapes skipped (follows the DNS plane)
        let (exec, log) = recording();
        assert_eq!(
            handle_network_event_windows(&journal, &exec, &NetworkEvent::ConnectivityRestored),
            "reassert_routes"
        );
        assert_eq!(
            log.lock().unwrap().as_slice(),
            [step_route().argv().join(" ")],
            "only route shapes replay; netsh shapes do not replay"
        );

        // EEXIST = already in place (success)
        let eexist_exec: WinStepExecutor =
            Arc::new(|_: &[String]| Err(err("The object already exists.")));
        assert_eq!(
            handle_network_event_windows(
                &journal,
                &eexist_exec,
                &NetworkEvent::DefaultRouteChanged {
                    interface: Some("192.168.6.14".into())
                }
            ),
            "reassert_routes"
        );
    }
}
