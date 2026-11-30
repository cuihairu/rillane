//! RIL-059 probe job service acceptance (contract surface, cross-module
//! integration):
//! - **Scope closure**: untrusted text (unregistered host/addr/egress) has
//!   no entry — TargetScope is a closed set (no FromStr, text cannot extend
//!   the scope); the submit surface checks each target type, rejects
//!   out-of-scope explicitly and creates no job;
//! - **Budget**: submission reserves, completion settles by actual usage
//!   (the difference is refunded), exhaustion is explicitly rejected with no
//!   job created;
//! - **Concurrency**: max_active is a mandatory queueing point (no dropping,
//!   no bypass);
//! - **Timeout/cancel**: classified with stable codes; queued cancellation
//!   never reaches the executor, running cancellation goes through a
//!   cooperative token;
//! - **Read-only surfaces have zero probe side effects**: `result`/`list`
//!   cannot trigger a probe by construction;
//! - **Explicit measurements**: snapshot measurements match the executor's
//!   report field by field (no response means no fabricated RTT).
//!
//! The real network executor (DNS/TCP/UDP/proxy handshake) is RIL-061 runtime
//! assembly — this contract uses injected executors throughout (deterministic,
//! no network dependency).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rillane_core::{
    ProbeExecError, ProbeExecutor, ProbeLimits, ProbeOutcome, ProbeService, ProbeTarget,
    TargetScope, CODE_PROBE_BUDGET_EXHAUSTED, CODE_PROBE_CANCELLED, CODE_PROBE_CANCEL_REQUESTED,
    CODE_PROBE_EXEC_FAILED, CODE_PROBE_JOB_UNKNOWN, CODE_PROBE_TARGET_OUT_OF_SCOPE,
    CODE_PROBE_TIMEOUT, JOB_STATE_CANCELLED, JOB_STATE_COMPLETED, JOB_STATE_FAILED,
    JOB_STATE_QUEUED, JOB_STATE_RUNNING, JOB_STATE_TIMED_OUT,
};

const IN_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 443);

fn scope() -> TargetScope {
    let mut scope = TargetScope::empty();
    scope.allow_addr(IN_ADDR);
    scope.allow_host("example.invalid");
    scope.allow_egress("direct");
    scope
}

fn limits(max_active: usize, timeout_ms: u64, budget: u64) -> ProbeLimits {
    ProbeLimits {
        max_active,
        job_timeout_ms: timeout_ms,
        udp_payload_max_bytes: 512,
        byte_budget: budget,
    }
}

fn fixed_clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(|| 1_760_000_000_000)
}

/// Executor that immediately returns a Connect measurement (RTT always 7 ms).
struct InstantExec;

#[async_trait::async_trait]
impl ProbeExecutor for InstantExec {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: Instant,
        _cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        Ok(ProbeOutcome::Connect { rtt_ms: 7 })
    }
}

/// Counting executor: records the number of executor runs (used for
/// read-only-surface zero-side-effect assertions).
struct CountingExec(Arc<AtomicU32>);

#[async_trait::async_trait]
impl ProbeExecutor for CountingExec {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: Instant,
        _cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ProbeOutcome::Connect { rtt_ms: 1 })
    }
}

/// Gated executor: returns a measurement when the gate is open; loops while
/// the gate is closed (checking the cancel token — cooperative exit path).
/// Counts executor runs.
struct GatedExec {
    gate: Arc<AtomicBool>,
    runs: Arc<AtomicU32>,
}

#[async_trait::async_trait]
impl ProbeExecutor for GatedExec {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: Instant,
        cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        loop {
            if cancel.is_cancelled() {
                return Err(ProbeExecError {
                    code: CODE_PROBE_CANCELLED,
                    detail: "cancelled at checkpoint".into(),
                });
            }
            if self.gate.load(Ordering::SeqCst) {
                return Ok(ProbeOutcome::Connect { rtt_ms: 1 });
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Reports UdpEcho per sent (used for budget-settlement assertions).
/// payload_len is always 1 — sent is the byte-denominated basis, aligned
/// number by number with the existing assertions of reserved/refunded
/// arithmetic.
struct SettlingExec {
    sent: u32,
    replies: u32,
}

#[async_trait::async_trait]
impl ProbeExecutor for SettlingExec {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: Instant,
        _cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        Ok(ProbeOutcome::UdpEcho {
            sent: self.sent,
            replies: self.replies,
            payload_len: 1,
            rtt_ms: if self.replies == 0 { None } else { Some(9) },
        })
    }
}

/// Always-failing executor (used for stable-code assertions).
struct FailingExec;

#[async_trait::async_trait]
impl ProbeExecutor for FailingExec {
    async fn run(
        &self,
        _target: &ProbeTarget,
        _deadline: Instant,
        _cancel: &rillane_core::probe::CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        Err(ProbeExecError::failed("boom"))
    }
}

/// Polls until the job reaches the expected state (5s cap — guards against
/// waiting forever).
async fn wait_state(service: &ProbeService, id: u64, want: &str) {
    for _ in 0..500 {
        if service.result(id).map(|s| s.state == want) == Ok(true) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let snap = service.result(id).expect("job should exist");
    panic!("job {id} did not enter {want} (current {})", snap.state);
}

// —— Scope closure ——

#[tokio::test]
async fn untrusted_text_cannot_extend_scope() {
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 64_000),
        Arc::new(InstantExec),
        fixed_clock(),
    );

    // Unregistered host: explicitly rejected (out-of-scope text has no
    // entry — TargetScope has no FromStr, text cannot extend the scope; the
    // submit surface is the only check point)
    let err = service
        .submit(ProbeTarget::Dns {
            host: "evil.example".into(),
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);
    assert!(err.detail.contains("dns:evil.example"));

    // Unregistered egress name: explicitly rejected
    let err = service
        .submit(ProbeTarget::ProxyHandshake {
            egress: "hidden".into(),
            addr: IN_ADDR,
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);

    // Rejections create no jobs (no side-door submit entry by construction)
    assert!(service.list().is_empty());
}

#[tokio::test]
async fn udp_payload_over_limit_is_rejected_before_job_creation() {
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 64_000),
        Arc::new(InstantExec),
        fixed_clock(),
    );
    let err = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 513,
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);
    assert!(service.list().is_empty());
}

// —— Budget ——

#[tokio::test]
async fn budget_exhaustion_rejects_without_job() {
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 100),
        Arc::new(InstantExec),
        fixed_clock(),
    );
    service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 100,
        })
        .expect("the first submission is within budget");
    // The budget is reserved by the first submission: asking for the same
    // amount again is explicitly rejected
    let err = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 100,
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_BUDGET_EXHAUSTED);
    // Even the remainder (need 1 > left 0) is rejected
    let err = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 1,
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_BUDGET_EXHAUSTED);
    // The rejected submission left no job behind
    assert_eq!(service.list().len(), 1);
}

#[tokio::test]
async fn budget_settles_by_actual_usage_on_completion() {
    // Budget 1000; submission reserves 100, actual usage 40 → refund 60,
    // leaving 960 available. The payload cap is raised (the default 512 would
    // reject the 960 submission first — the budget item is pinned alone).
    let mut cap = limits(2, 1_000, 1_000);
    cap.udp_payload_max_bytes = 2_048;
    let service = ProbeService::new(
        scope(),
        cap,
        Arc::new(SettlingExec {
            sent: 40,
            replies: 2,
        }),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 100,
        })
        .unwrap();
    wait_state(&service, id, JOB_STATE_COMPLETED).await;
    // Exactly 960 available: pins the settlement figure (the
    // reserved-minus-spent difference was refunded)
    service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 960,
        })
        .expect("960 should be available after settlement");
    // Even one byte more is rejected
    let err = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 1,
        })
        .unwrap_err();
    assert_eq!(err.code, CODE_PROBE_BUDGET_EXHAUSTED);
}

// —— Concurrency ——

#[tokio::test]
async fn concurrency_cap_queues_instead_of_dropping() {
    let gate = Arc::new(AtomicBool::new(false));
    let runs = Arc::new(AtomicU32::new(0));
    let service = ProbeService::new(
        scope(),
        limits(1, 10_000, 64_000),
        Arc::new(GatedExec {
            gate: gate.clone(),
            runs: runs.clone(),
        }),
        fixed_clock(),
    );
    let first = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    let second = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, first, JOB_STATE_RUNNING).await;
    // max_active=1: the second job queues (no dropping, no bypass)
    assert_eq!(service.result(second).unwrap().state, JOB_STATE_QUEUED);
    gate.store(true, Ordering::SeqCst);
    wait_state(&service, first, JOB_STATE_COMPLETED).await;
    wait_state(&service, second, JOB_STATE_COMPLETED).await;
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    // list is in submission order
    let ids: Vec<u64> = service.list().iter().map(|s| s.id).collect();
    assert_eq!(ids, vec![first, second]);
}

// —— Timeout/cancel ——

#[tokio::test]
async fn timeout_is_classified_with_stable_code() {
    let gate = Arc::new(AtomicBool::new(false));
    let runs = Arc::new(AtomicU32::new(0));
    let service = ProbeService::new(
        scope(),
        limits(1, 60, 64_000),
        Arc::new(GatedExec { gate, runs }),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, id, JOB_STATE_TIMED_OUT).await;
    let snap = service.result(id).unwrap();
    assert_eq!(snap.fail_code, Some(CODE_PROBE_TIMEOUT));
    assert_eq!(snap.submitted_unix_ms, 1_760_000_000_000);
    assert!(snap.finished_unix_ms.is_some());
    assert!(
        snap.outcome.is_none(),
        "no measurement on timeout — do not fabricate data"
    );
}

#[tokio::test]
async fn cancel_queued_job_never_reaches_executor() {
    let gate = Arc::new(AtomicBool::new(false));
    let runs = Arc::new(AtomicU32::new(0));
    let service = ProbeService::new(
        scope(),
        limits(1, 10_000, 64_000),
        Arc::new(GatedExec {
            gate: gate.clone(),
            runs: runs.clone(),
        }),
        fixed_clock(),
    );
    let first = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    let second = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, first, JOB_STATE_RUNNING).await;
    // Cancel while queued: immediately terminal (returns the status itself),
    // never entering the executor
    let verdict = service.cancel(second).unwrap();
    assert_eq!(verdict, JOB_STATE_CANCELLED);
    let snap = service.result(second).unwrap();
    assert_eq!(snap.state, JOB_STATE_CANCELLED);
    assert_eq!(snap.fail_code, Some(CODE_PROBE_CANCELLED));
    assert_eq!(snap.finished_unix_ms, Some(1_760_000_000_000));
    gate.store(true, Ordering::SeqCst);
    wait_state(&service, first, JOB_STATE_COMPLETED).await;
    // The executor was entered only by the first job (the queued second one
    // ran zero times after cancellation)
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancel_running_sets_token_and_classifies_cancelled() {
    struct Cooperative;
    #[async_trait::async_trait]
    impl ProbeExecutor for Cooperative {
        async fn run(
            &self,
            _target: &ProbeTarget,
            _deadline: Instant,
            cancel: &rillane_core::probe::CancelToken,
        ) -> Result<ProbeOutcome, ProbeExecError> {
            // Cooperative checkpoint: exit as soon as the token is set
            loop {
                if cancel.is_cancelled() {
                    return Err(ProbeExecError {
                        code: CODE_PROBE_CANCELLED,
                        detail: "stopped at checkpoint".into(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
    let service = ProbeService::new(
        scope(),
        limits(1, 10_000, 64_000),
        Arc::new(Cooperative),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, id, JOB_STATE_RUNNING).await;
    // Cancel while running: set the token, return cancel_requested (the
    // terminal state is classified by the cooperative exit)
    let verdict = service.cancel(id).unwrap();
    assert_eq!(verdict, CODE_PROBE_CANCEL_REQUESTED);
    wait_state(&service, id, JOB_STATE_CANCELLED).await;
    let snap = service.result(id).unwrap();
    assert_eq!(snap.fail_code, Some(CODE_PROBE_CANCELLED));
    assert!(snap.outcome.is_none());
}

// —— Read-only surfaces have zero side effects ——

#[tokio::test]
async fn readonly_surfaces_trigger_no_probe() {
    let runs = Arc::new(AtomicU32::new(0));
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 64_000),
        Arc::new(CountingExec(runs.clone())),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, id, JOB_STATE_COMPLETED).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    // Read-only queries any number of times: no new executor calls (a probe
    // cannot be triggered implicitly by construction)
    for _ in 0..10 {
        let _ = service.result(id).unwrap();
        let _ = service.list();
    }
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    // Unknown ID is explicitly absent (stable code) and creates nothing
    let err = service.result(999).unwrap_err();
    assert_eq!(err.code, CODE_PROBE_JOB_UNKNOWN);
    let err = service.cancel(999).unwrap_err();
    assert_eq!(err.code, CODE_PROBE_JOB_UNKNOWN);
    assert_eq!(service.list().len(), 1);
}

// —— Measurement explicitness ——

#[tokio::test]
async fn measurements_are_explicit_not_fabricated() {
    // replies=0 (no response): RTT None passes through as-is — do not invent
    // a value
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 64_000),
        Arc::new(SettlingExec {
            sent: 3,
            replies: 0,
        }),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::UdpEcho {
            addr: IN_ADDR,
            payload_len: 64,
        })
        .unwrap();
    wait_state(&service, id, JOB_STATE_COMPLETED).await;
    let snap = service.result(id).unwrap();
    assert_eq!(
        snap.outcome,
        Some(ProbeOutcome::UdpEcho {
            sent: 3,
            replies: 0,
            // The stub executor reports a fixed payload_len=1 — the snapshot
            // matches the executor's report field by field (not an echo of
            // the submit target)
            payload_len: 1,
            rtt_ms: None,
        }),
        "no RTT fabricated when there is no response — measurements match the executor report field by field"
    );
    assert_eq!(snap.fail_code, None);
    assert_eq!(snap.fail_detail, None);
}

#[tokio::test]
async fn exec_failure_carries_stable_code_and_detail() {
    let service = ProbeService::new(
        scope(),
        limits(2, 1_000, 64_000),
        Arc::new(FailingExec),
        fixed_clock(),
    );
    let id = service
        .submit(ProbeTarget::Connect { addr: IN_ADDR })
        .unwrap();
    wait_state(&service, id, JOB_STATE_FAILED).await;
    let snap = service.result(id).unwrap();
    assert_eq!(snap.fail_code, Some(CODE_PROBE_EXEC_FAILED));
    assert_eq!(snap.fail_detail.as_deref(), Some("boom"));
    assert_eq!(snap.state, JOB_STATE_FAILED);
    assert_eq!(snap.outcome, None, "no measurement on failure");
}

#[tokio::test]
async fn ids_increase_monotonically_within_instance() {
    let service = ProbeService::new(
        scope(),
        limits(4, 1_000, 64_000),
        Arc::new(InstantExec),
        fixed_clock(),
    );
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(
            service
                .submit(ProbeTarget::Connect { addr: IN_ADDR })
                .unwrap(),
        );
    }
    assert_eq!(ids, vec![0, 1, 2]);
    for id in ids {
        wait_state(&service, id, JOB_STATE_COMPLETED).await;
    }
}
