//! Transaction and fault-injection acceptance (RIL-088 / RIL-019 publish coordinator × RIL-023 safe
//! revocation): per-phase failures (prepare/apply/post-commit accounting) and disk errors leave no half-state —
//! reopening is consistent (the journal is the sole authority); an apply failure (network-disconnected surface)
//! keeps the old generation and the same candidate replays successfully once repaired; a real child-process
//! crash (SIGABRT) before the commit point always rolls back a Prepared/Applied pending transaction, with recover
//! idempotent and replayable; a crash after the commit point but before drain accounting — the successful receipt
//! (effective) is retained, but the uncompensated old generation directory stays visible as an orphan (not hidden
//! by the successful receipt) and reclaim converges; session draining precedes generation reclaim (the retained
//! surface drives drain, and reclaim happens only after drain); concurrent readers across multiple clients never
//! see a torn journal (atomic rename is the commit point).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use rillane_config::{GenerationObject, ObjectId, ObjectKind, RuntimeGeneration, SourceId};
use rillane_core::plan::EndpointRef;
use rillane_core::resources::{LeaseGuard, LeaseKey, PoolResourceKind};
use rillane_runtime::{
    EffectiveEntry, PendingTx, PublishCoordinator, PublishError, PublishJournal, PublishPhase,
    CODE_GENERATION_UNCHANGED, CODE_JOURNAL_CORRUPT,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Isolated temp state directory (process-unique — child-process crash simulations do not interfere)
fn temp_state_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rillane-txn-fault-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp directory");
    dir
}

/// Build a generation with one node object; the tag enters the content hash — different tags always yield different generations
fn mk_gen(tag: &str) -> RuntimeGeneration {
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

/// Write the journal directly (simulating "process dead, disk frozen" — fault-injection surface: the
/// coordinator's private surface is unreachable, the disk bytes are the crash scene)
fn write_journal_raw(dir: &Path, journal: &PublishJournal) {
    let path = dir.join("publish-journal.json");
    let tmp = path.with_extension("json.tmp");
    fs::write(
        &tmp,
        serde_json::to_string_pretty(journal).expect("journal is serializable"),
    )
    .expect("temp journal write");
    fs::rename(&tmp, &path).expect("journal atomic replace");
}

/// Child-process crash body: freeze disk state at the requested phase then SIGABRT (a real crash — not an
/// Err return simulation). Runs only when RIL088_CHILD is injected.
fn crash_child(phase: &str, dir: &Path) {
    let g1 = mk_gen("v1");
    let g2 = mk_gen("v2");
    // Staging directory landed (prepare-phase artifact)
    let staged = dir.join("generations").join(g2.generation_id());
    fs::create_dir_all(&staged).expect("child staging directory");
    fs::write(staged.join("generation.json"), "candidate").expect("staging content");
    // journal frozen: effective = g1 (committed old active generation); pending per injected phase
    let journal = PublishJournal {
        effective: Some(EffectiveEntry {
            generation_id: g1.generation_id().to_string(),
            published_at_epoch: 0,
        }),
        pending: Some(PendingTx {
            generation_id: g2.generation_id().to_string(),
            phase: if phase == "applied" {
                PublishPhase::Applied
            } else {
                PublishPhase::Prepared
            },
            started_at_epoch: 0,
        }),
        retained: vec![],
    };
    write_journal_raw(dir, &journal);
    std::process::abort();
}

// ---------------------------------------------------------------------------
// Contract tests
// ---------------------------------------------------------------------------

/// Per-phase failures and compensating replay: prepare staging failure → Err, old generation retained, no
/// pending; apply failure (network-disconnected surface: egress apply unreachable) → ApplyFailed, old generation
/// retained, failed candidate's staging cleaned; after repair the same candidate replays successfully; a
/// no-op commit of the same generation is rejected.
#[test]
fn phase_failures_preserve_state_and_replay() {
    let dir = temp_state_dir("phase-fail");
    let mut coord = PublishCoordinator::open(&dir).expect("open");
    let g1 = mk_gen("v1");
    coord.transact(&g1, |_| Ok(())).expect("initial publish");
    let g2 = mk_gen("v2");
    let g3 = mk_gen("v3");

    // prepare-phase failure: staging path occupied by a file → create_dir_all fails
    let gens_root = dir.join("generations");
    fs::create_dir_all(&gens_root).expect("generations root directory");
    let sabotage = gens_root.join(g2.generation_id());
    fs::write(&sabotage, "not-a-dir").expect("placeholder file");
    let err = coord
        .transact(&g2, |_| Ok(()))
        .expect_err("prepare failure must propagate");
    let PublishError::JournalCorrupt { detail } = &err else {
        panic!("prepare failure should be JournalCorrupt: {err:?}");
    };
    assert!(
        detail.contains("stage candidate generation"),
        "failure point is explainable: {detail}"
    );
    assert_eq!(
        coord.effective(),
        Some(g1.generation_id()),
        "old generation retained"
    );

    // Reopen is consistent: disk authority has no half-state (no pending — prepare never posted an entry)
    let reread = PublishCoordinator::open(&dir).expect("reopen");
    assert_eq!(reread.effective(), Some(g1.generation_id()));
    assert!(
        reread.journal().pending.is_none(),
        "no pending leftover after prepare failure"
    );

    // Compensating replay: same candidate succeeds after repair
    fs::remove_file(&sabotage).expect("repair fault");
    let outcome = coord.transact(&g2, |_| Ok(())).expect("replay succeeded");
    assert_eq!(outcome.published, g2.generation_id());
    assert_eq!(coord.effective(), Some(g2.generation_id()));

    // apply-phase failure (network-disconnected surface): egress apply unreachable → old generation retained, staging cleaned
    let err = coord
        .transact(&g3, |_| {
            Err("network unreachable: egress rule delivery timed out".to_string())
        })
        .expect_err("apply failure must propagate");
    let PublishError::ApplyFailed(reason) = &err else {
        panic!("apply failure should be ApplyFailed: {err:?}");
    };
    assert!(
        reason.contains("network unreachable"),
        "reason propagated: {reason}"
    );
    assert_eq!(
        coord.effective(),
        Some(g2.generation_id()),
        "old generation retained"
    );
    assert!(
        !dir.join("generations").join(g3.generation_id()).exists(),
        "failed candidate staging cleaned"
    );
    let reread = PublishCoordinator::open(&dir).expect("reopen");
    assert!(
        reread.journal().pending.is_none(),
        "no pending after apply failure"
    );

    // Compensating replay: same candidate succeeds after network recovery
    let outcome = coord
        .transact(&g3, |_| Ok(()))
        .expect("replay after network recovery");
    assert_eq!(outcome.previous, Some(g2.generation_id().to_string()));

    // No-op rejection: duplicate commit of the same generation
    let err = coord
        .transact(&g3, |_| Ok(()))
        .expect_err("same-generation rejection");
    assert_eq!(err.code(), CODE_GENERATION_UNCHANGED);
}

/// Real crash is replayable: the child process SIGABRTs before the commit point (Prepared / Applied phases)
/// to freeze state; the parent reopens and decides — always roll back the pending transaction, keep the old
/// generation effective, clean the staging directory; recover is idempotent (a second recovery does nothing).
#[test]
fn commit_point_crash_replay_subprocess() {
    // Child-process entry: if the injection env var is present, run the crash body (never returns)
    if let Ok(phase) = std::env::var("RIL088_CHILD") {
        let dir = PathBuf::from(std::env::var("RIL088_DIR").expect("child must carry RIL088_DIR"));
        crash_child(&phase, &dir);
        unreachable!("crash_child must abort");
    }

    let dir = temp_state_dir("crash");
    let mut coord = PublishCoordinator::open(&dir).expect("open");
    let g1 = mk_gen("v1");
    coord.transact(&g1, |_| Ok(())).expect("initial publish");
    let g2 = mk_gen("v2");

    for phase in ["prepared", "applied"] {
        // Real child process: freeze disk then SIGABRT (exit status must be unsuccessful)
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .arg("commit_point_crash_replay_subprocess")
            .env("RIL088_CHILD", phase)
            .env("RIL088_DIR", &dir)
            .status()
            .expect("child started");
        assert!(!status.success(), "child simulated crash ({phase})");

        // Reopen decision: pending present → roll back
        let mut coord = PublishCoordinator::open(&dir).expect("reopen after crash");
        let pending = coord
            .journal()
            .pending
            .as_ref()
            .expect("pending transaction present");
        assert_eq!(
            pending.generation_id,
            g2.generation_id(),
            "pending points at candidate"
        );
        assert_eq!(
            coord.effective(),
            Some(g1.generation_id()),
            "old generation effective before commit point"
        );
        assert!(
            dir.join("generations").join(g2.generation_id()).exists(),
            "staging directory present at crash scene"
        );

        let notes = coord.recover().expect("recovery");
        assert_eq!(notes.len(), 1, "rollback notes: {notes:?}");
        assert_eq!(
            coord.effective(),
            Some(g1.generation_id()),
            "old generation stays effective after rollback ({phase})"
        );
        assert!(coord.journal().pending.is_none(), "pending cleared");
        assert!(
            !dir.join("generations").join(g2.generation_id()).exists(),
            "staging directory cleaned"
        );

        // Idempotent and replayable: second recovery does nothing
        let notes = coord.recover().expect("second recovery");
        assert!(notes.is_empty(), "recover idempotent: {notes:?}");
        // Clear this crash's candidate directory first to give the next phase a clean scene
        coord.reclaim(0).expect("scene reset");
    }

    // After two crash injections the active generation is still g1 (the publish surface was not polluted by crashes)
    let reread = PublishCoordinator::open(&dir).expect("final reopen");
    assert_eq!(reread.effective(), Some(g1.generation_id()));
}

/// Disk errors and uncompensated visibility: journal path corrupted (directory placeholder) → disk write
/// fails with Err, reopening is consistent (no half-state retained), leftover staging is visible as an orphan
/// (not silently absorbed), and replay succeeds after repair; a crash after the commit point / before accounting
/// — the successful receipt (effective) is retained, the unaccounted old generation is visible as an orphan,
/// reclaim converges without rolling back the receipt; draining precedes reclaim (retained drives drain, and
/// reclaim runs only after drain).
#[test]
fn disk_faults_reopen_consistent_and_uncompensated_visible() {
    // —— journal disk-write failure: no half-state, leftovers visible, replay after repair ——
    let dir = temp_state_dir("disk-fault");
    let mut coord = PublishCoordinator::open(&dir).expect("open");
    let g1 = mk_gen("v1");
    coord.transact(&g1, |_| Ok(())).expect("initial publish");
    let g2 = mk_gen("v2");

    // journal disk-write failure: the temp write path (*.json.tmp) is occupied by a directory → disk-write phase
    // fails; the journal original is intact (old state fully preserved)
    let tmp_path = dir.join("publish-journal.json.tmp");
    fs::create_dir_all(&tmp_path).expect("tmp directory placeholder");
    let err = coord
        .transact(&g2, |_| Ok(()))
        .expect_err("disk-write failure must propagate");
    let PublishError::JournalCorrupt { detail } = &err else {
        panic!("disk-write failure should be JournalCorrupt: {err:?}");
    };
    assert!(
        detail.contains("journal write failed"),
        "failure point is explainable: {detail}"
    );
    assert_eq!(
        err.code(),
        CODE_JOURNAL_CORRUPT,
        "disk error uses the corruption code"
    );
    // Staging directory landed (prepare precedes disk write) — visible to reconciliation on reopen
    assert!(
        dir.join("generations").join(g2.generation_id()).exists(),
        "half-done prepare leftover directory present"
    );
    // Reopen after repairing the temp write path: journal original intact — no half-state retained
    fs::remove_dir(&tmp_path).expect("repair tmp path");
    let mut reread = PublishCoordinator::open(&dir).expect("reopen");
    assert_eq!(
        reread.effective(),
        Some(g1.generation_id()),
        "no half-state retained"
    );
    assert!(reread.journal().pending.is_none(), "no pending leftover");
    let report = reread.reconcile();
    assert_eq!(
        report.orphans,
        vec![g2.generation_id().to_string()],
        "leftover staging visible as orphan (not silently absorbed)"
    );

    // Converge orphan + compensating replay
    reread.reclaim(0).expect("converge orphan");
    let outcome = reread
        .transact(&g2, |_| Ok(()))
        .expect("replay after repair");
    assert_eq!(outcome.published, g2.generation_id());
    assert_eq!(reread.effective(), Some(g2.generation_id()));

    // —— Crash after commit point / before accounting: receipt retained, unaccounted orphan visible, reclaim converges —
    let dir2 = temp_state_dir("retained-gap");
    let mut coord2 = PublishCoordinator::open(&dir2).expect("open");
    coord2.transact(&g1, |_| Ok(())).expect("publish g1");
    // Manually frozen: g2 committed (effective refreshed) but g1 retirement accounting not written (crash window)
    let staged2 = dir2.join("generations").join(g2.generation_id());
    fs::create_dir_all(&staged2).expect("candidate staging directory");
    fs::write(staged2.join("generation.json"), "candidate").expect("staging content");
    write_journal_raw(
        &dir2,
        &PublishJournal {
            effective: Some(EffectiveEntry {
                generation_id: g2.generation_id().to_string(),
                published_at_epoch: 0,
            }),
            pending: None,
            retained: vec![],
        },
    );
    let mut coord2 = PublishCoordinator::open(&dir2).expect("reopen after crash");
    assert_eq!(
        coord2.effective(),
        Some(g2.generation_id()),
        "successful receipt retained (no rollback after commit point)"
    );
    let report = coord2.reconcile();
    assert_eq!(
        report.retained,
        Vec::<String>::new(),
        "accounting was indeed missed"
    );
    assert_eq!(
        report.orphans,
        vec![g1.generation_id().to_string()],
        "unaccounted old generation visible as orphan — not hidden by the successful receipt"
    );
    let removed = coord2.reclaim(2).expect("convergence");
    assert!(
        removed.contains(&g1.generation_id().to_string()),
        "unaccounted orphan converged: {removed:?}"
    );
    assert_eq!(
        PublishCoordinator::open(&dir2)
            .expect("reopen after convergence")
            .effective(),
        Some(g2.generation_id()),
        "convergence does not roll back the receipt"
    );

    // —— Draining before reclaim (RIL-023 consumer-side reconciliation): retained drives drain —
    let dir3 = temp_state_dir("drain-before-reclaim");
    let mut coord3 = PublishCoordinator::open(&dir3).expect("open");
    coord3.transact(&g1, |_| Ok(())).expect("publish g1");
    coord3.transact(&g2, |_| Ok(())).expect("publish g2");
    let retired: Vec<String> = coord3
        .journal()
        .retained
        .iter()
        .map(|e| e.generation_id.clone())
        .collect();
    assert_eq!(
        retired,
        vec![g1.generation_id().to_string()],
        "retained surface present"
    );
    // Sessions on the old generation: drain first (safe revocation — close leaves a trace after drain)
    let key = LeaseKey::new(
        &retired[0],
        "n1",
        Some(EndpointRef::new("203.0.113.10", 443)),
        "tenant-1",
        &["tls"],
    )
    .expect("valid lease key");
    let guard = LeaseGuard::begin(
        key,
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("203.0.113.10", 443),
            reclaimable: true,
        },
    );
    guard
        .drain("generation retired")
        .expect("drain")
        .close()
        .expect("close leaves trace");
    // Drain complete → reclaim may act: old generation directory removed, active generation untouched
    coord3.reclaim(0).expect("reclaim");
    assert!(
        !dir3.join("generations").join(g1.generation_id()).exists(),
        "old generation directory reclaimed after drain"
    );
    assert_eq!(
        PublishCoordinator::open(&dir3)
            .expect("reopen after reclaim")
            .effective(),
        Some(g2.generation_id()),
        "reclaim does not harm the active generation"
    );
}

/// Concurrent clients: one writer publishing continuously + multiple readers reopening concurrently — readers
/// never see a torn journal (atomic rename is the commit point: what they read is always one complete commit),
/// and effective always belongs to the known generation set (or the initial None); final state = the last
/// commit, with the full retained ledger.
#[test]
fn concurrent_readers_never_observe_torn_journal() {
    let dir = temp_state_dir("concurrent");
    let tags: Vec<String> = (0..16).map(|i| format!("w{i}")).collect();
    let ids: Vec<String> = tags
        .iter()
        .map(|t| mk_gen(t).generation_id().to_string())
        .collect();
    let known: Arc<Vec<String>> = Arc::new(ids.clone());
    let done = Arc::new(AtomicBool::new(false));
    let opens = Arc::new(AtomicUsize::new(0));

    let mut readers = Vec::new();
    for _ in 0..3 {
        let dir = dir.clone();
        let known = known.clone();
        let done = done.clone();
        let opens = opens.clone();
        readers.push(std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let coord = PublishCoordinator::open(&dir).expect("concurrent reopen must succeed");
                let seen = coord.effective().map(str::to_string).unwrap_or_default();
                assert!(
                    seen.is_empty() || known.iter().any(|k| k == &seen),
                    "reader sees only committed generations, never a torn state: {seen}"
                );
                // Mirrored ledger is self-consistent: pending (if any) must be a real candidate and ≠ effective —
                // atomic rename guarantees a complete commit was read, never a torn state
                if let Some(pending) = &coord.journal().pending {
                    assert!(
                        known.iter().any(|k| k == &pending.generation_id),
                        "pending candidate belongs to the known generation set"
                    );
                    assert_ne!(
                        pending.generation_id, seen,
                        "pending candidate differs from effective (no-op rejected)"
                    );
                }
                opens.fetch_add(1, Ordering::Relaxed);
                std::thread::yield_now();
            }
        }));
    }

    // Single writer: 16 consecutive commits (several atomic disk writes each — a wide observation window for readers)
    let writer = {
        let dir = dir.clone();
        let tags = tags.clone();
        std::thread::spawn(move || {
            let mut coord = PublishCoordinator::open(&dir).expect("writer open");
            for tag in &tags {
                let g = mk_gen(tag);
                coord
                    .transact(&g, |_| Ok(()))
                    .expect("concurrent write commit");
            }
        })
    };
    writer.join().expect("writer joined");
    done.store(true, Ordering::SeqCst);
    for r in readers {
        r.join().expect("reader joined");
    }
    assert!(
        opens.load(Ordering::Relaxed) > 100,
        "concurrency window really happened ({} reopens)",
        opens.load(Ordering::Relaxed)
    );

    // Final reconciliation: last commit present, full retained ledger (15 old generations)
    let final_coord = PublishCoordinator::open(&dir).expect("final reopen");
    assert_eq!(
        final_coord.effective(),
        Some(ids.last().expect("non-empty").as_str()),
        "final state = last commit"
    );
    assert_eq!(
        final_coord.journal().retained.len(),
        15,
        "full retained ledger"
    );
    assert!(final_coord.journal().pending.is_none());
    let report = final_coord.reconcile();
    assert!(
        report.orphans.is_empty(),
        "no orphans: {:?}",
        report.orphans
    );
}
