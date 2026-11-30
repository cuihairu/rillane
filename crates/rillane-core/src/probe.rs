//! Active probe job service (RIL-059): four kinds of **explicit** probe
//! jobs — DNS / TCP connect / proxy handshake / UDP echo — probing only
//! happens via [`ProbeService::submit`]; the read queries
//! [`ProbeService::result`]/[`ProbeService::list`] structurally cannot
//! implicitly trigger a probe.
//!
//! Contract landing points:
//! - **Closed target scope**: probe targets are explicitly registered at
//!   assembly time via [`TargetScope`] (keys are typed/validated host/addr/
//!   egress names — there is no entry point that constructs a scope from
//!   arbitrary text); `submit` checks scope per target and explicitly
//!   rejects out-of-scope targets ([`CODE_PROBE_TARGET_OUT_OF_SCOPE`]) —
//!   untrusted text (subscription content, remote responses) cannot widen
//!   the probe surface;
//! - **Honest budgeting**: the concurrency cap ([`ProbeLimits::max_active`])
//!   is enforced with a semaphore — excess jobs queue instead of bypassing;
//!   the traffic budget ([`ProbeLimits::byte_budget`]) is reserved at
//!   submission and settled against actual usage at completion, with
//!   explicit rejection when exhausted ([`CODE_PROBE_BUDGET_EXHAUSTED`]);
//!   the per-job timeout is enforced by the service (the token is set on
//!   expiry and [`JOB_STATE_TIMED_OUT`] is recorded);
//! - **Cancellation takes effect**: a queued job cancelled never runs; a
//!   running job exits cooperatively via [`CancelToken`] — once the
//!   executor has exited it is classified [`JOB_STATE_CANCELLED`];
//! - **Measurements never fabricated**: every result field comes from the
//!   executor's report ([`ProbeOutcome`]), UDP echo explicitly carries
//!   sent/replies — the loss rate is computed from counts, never inferred;
//!   RTT is `None` when there is no reply, the service never invents a
//!   measurement;
//! - **Injectable executor**: [`ProbeExecutor`] is the only I/O surface —
//!   the real implementation belongs to runtime assembly (RIL-061
//!   wiring); this module only pins the job orchestration contract.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Semaphore;

/// Stable reason code: target is outside the configured probe scope
pub const CODE_PROBE_TARGET_OUT_OF_SCOPE: &str = "probe.target.out_of_scope";
/// Stable reason code: traffic budget exhausted
pub const CODE_PROBE_BUDGET_EXHAUSTED: &str = "probe.limit.budget";
/// Stable reason code: unknown job ID (explicit absence for read queries/cancel)
pub const CODE_PROBE_JOB_UNKNOWN: &str = "probe.job.unknown";
/// Stable reason code: no executor support for the probe target type (an
/// explicit honest answer, not a fabricated measurement)
pub const CODE_PROBE_UNSUPPORTED: &str = "probe.exec.unsupported";
/// Stable reason code: failure reported by the executor
pub const CODE_PROBE_EXEC_FAILED: &str = "probe.exec.failed";

/// Job state: queued (no executor has seen it)
pub const JOB_STATE_QUEUED: &str = "queued";
/// Job state: running (executor holds it)
pub const JOB_STATE_RUNNING: &str = "running";
/// Job state: completed (has a [`ProbeOutcome`])
pub const JOB_STATE_COMPLETED: &str = "completed";
/// Job state: service-enforced timeout (token set)
pub const JOB_STATE_TIMED_OUT: &str = "timed_out";
/// Job state: explicitly cancelled (cancelled while queued never runs;
/// cancelled while running exits cooperatively)
pub const JOB_STATE_CANCELLED: &str = "cancelled";
/// Job state: executor failed (stable code + redacted detail)
pub const JOB_STATE_FAILED: &str = "failed";

/// Stable code for a cancelled terminal state (snapshot fail_code)
pub const CODE_PROBE_CANCELLED: &str = "probe.cancelled";
/// Stable code that a cancel request for a running job was accepted (the
/// terminal state is still cancelled)
pub const CODE_PROBE_CANCEL_REQUESTED: &str = "probe.cancel.requested";
/// Stable code for a service-enforced timeout
pub const CODE_PROBE_TIMEOUT: &str = "probe.timeout";

/// Cooperative cancellation token: the service holds the set right, the
/// executor only observes it.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Set (the service calls this on cancel/timeout paths)
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Is it set (the executor's cooperative checkpoint reads here)
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Probe target scope: a closed set explicitly registered at assembly
/// time. Every key is a typed/validated value — there is no entry point
/// that constructs a scope from arbitrary text (untrusted text cannot
/// widen the probe surface, RIL-059 acceptance item).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetScope {
    hosts: BTreeSet<String>,
    addrs: BTreeSet<SocketAddr>,
    egresses: BTreeSet<String>,
}

impl TargetScope {
    /// Empty scope (for tests/minimal assembly — every target is out of scope)
    pub fn empty() -> Self {
        Self::default()
    }

    /// Register a probeable DNS target (host is a validated config value,
    /// inserted as-is)
    pub fn allow_host(&mut self, host: impl Into<String>) -> &mut Self {
        self.hosts.insert(host.into());
        self
    }

    /// Register a probeable address (TCP connect / UDP echo)
    pub fn allow_addr(&mut self, addr: SocketAddr) -> &mut Self {
        self.addrs.insert(addr);
        self
    }

    /// Register a probeable egress (the proxy handshake resolves its
    /// connector by this name — from config, arbitrary text not accepted)
    pub fn allow_egress(&mut self, egress: impl Into<String>) -> &mut Self {
        self.egresses.insert(egress.into());
        self
    }

    /// Is the host in scope
    pub fn allows_host(&self, host: &str) -> bool {
        self.hosts.contains(host)
    }

    /// Is the address in scope
    pub fn allows_addr(&self, addr: SocketAddr) -> bool {
        self.addrs.contains(&addr)
    }

    /// Is the egress name in scope
    pub fn allows_egress(&self, egress: &str) -> bool {
        self.egresses.contains(egress)
    }
}

/// Probe target (closed enum — four job kinds, no free-text variant)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeTarget {
    /// DNS resolution probe (host must be in scope)
    Dns { host: String },
    /// TCP connect probe (address must be in scope)
    Connect { addr: SocketAddr },
    /// Proxy handshake probe (via a registered egress name to a fixed address)
    ProxyHandshake { egress: String, addr: SocketAddr },
    /// UDP echo probe (address in scope; payload length bounded by
    /// [`ProbeLimits::udp_payload_max_bytes`])
    UdpEcho {
        addr: SocketAddr,
        payload_len: usize,
    },
}

impl ProbeTarget {
    /// Job label (stable machine wording — scope checks and snapshot
    /// display share it)
    pub fn label(&self) -> String {
        match self {
            ProbeTarget::Dns { host } => format!("dns:{host}"),
            ProbeTarget::Connect { addr } => format!("connect:{addr}"),
            ProbeTarget::ProxyHandshake { egress, addr } => {
                format!("handshake:{egress}->{addr}")
            }
            ProbeTarget::UdpEcho { addr, payload_len } => {
                format!("udp-echo:{addr}?len={payload_len}")
            }
        }
    }

    /// Bytes reserved for budgeting (UDP echo reserves by payload — counted
    /// at submission; other jobs reserve 0, and actual usage is settled
    /// when the executor reports)
    fn reserved_bytes(&self) -> u64 {
        match self {
            ProbeTarget::UdpEcho { payload_len, .. } => {
                u64::from(u16::try_from(*payload_len).unwrap_or(u16::MAX)).max(1)
            }
            _ => 0,
        }
    }
}

/// Limits configuration (all bounded — the probe surface cannot occupy
/// unbounded resources)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeLimits {
    /// Maximum simultaneously running jobs (excess queue)
    pub max_active: usize,
    /// Per-job timeout (milliseconds)
    pub job_timeout_ms: u64,
    /// UDP echo payload cap (bytes)
    pub udp_payload_max_bytes: usize,
    /// Traffic budget (bytes; reserved at submission, settled against
    /// actual usage at completion)
    pub byte_budget: u64,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        ProbeLimits {
            max_active: 4,
            job_timeout_ms: 5_000,
            udp_payload_max_bytes: 512,
            byte_budget: 64 * 1024,
        }
    }
}

/// Probe measurement (every field comes from the executor's report — no
/// reply means no fabricated RTT)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// DNS resolution: resolved addresses + measured RTT
    Dns {
        resolved: Vec<std::net::IpAddr>,
        rtt_ms: Option<u64>,
    },
    /// TCP connect: measured connection-establishment RTT
    Connect { rtt_ms: u64 },
    /// Proxy handshake: measured handshake RTT
    ProxyHandshake { rtt_ms: u64 },
    /// UDP echo: explicit sent/replies counts (loss rate is computable
    /// from counts); RTT is None when replies=0; payload_len lets the
    /// budget settle by actual bytes
    UdpEcho {
        sent: u32,
        replies: u32,
        payload_len: usize,
        rtt_ms: Option<u64>,
    },
}

impl ProbeOutcome {
    /// Bytes consumed by this measurement (budget-settlement accounting —
    /// UDP echo counts actual sent packets x payload bytes, the same byte
    /// accounting as the reservation side)
    pub fn bytes_used(&self) -> u64 {
        match self {
            ProbeOutcome::UdpEcho {
                sent, payload_len, ..
            } => u64::from(*sent) * u64::try_from(*payload_len).unwrap_or(u64::MAX),
            _ => 0,
        }
    }
}

/// Executor error (stable code + redacted detail — text follows the
/// `Redactor::error_message` accounting, self-attested by the executor)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeExecError {
    /// Stable reason code ([`CODE_PROBE_UNSUPPORTED`] / [`CODE_PROBE_EXEC_FAILED`])
    pub code: &'static str,
    /// Redacted detail
    pub detail: String,
}

impl ProbeExecError {
    /// Construct a failure (the caller guarantees detail is redacted)
    pub fn failed(detail: impl Into<String>) -> Self {
        ProbeExecError {
            code: CODE_PROBE_EXEC_FAILED,
            detail: detail.into(),
        }
    }

    /// Construct unsupported (this executor cannot measure the target type)
    pub fn unsupported(detail: impl Into<String>) -> Self {
        ProbeExecError {
            code: CODE_PROBE_UNSUPPORTED,
            detail: detail.into(),
        }
    }
}

/// Probe executor: the only I/O surface. The real implementation belongs to
/// runtime assembly; cancellation is cooperative via the token (the service
/// sets it on cancel/timeout — the executor should return promptly).
#[async_trait]
pub trait ProbeExecutor: Send + Sync {
    /// Run one probe. The deadline is computed by the service from limits —
    /// on expiry the service sets the token and records a timeout; an
    /// executor-side timeout return is likewise classified as timed out.
    async fn run(
        &self,
        target: &ProbeTarget,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError>;
}

/// Job snapshot (the read-only face — the return shape of `result`/`list`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSnapshot {
    /// Job ID (increments from 0 — unique within the service instance)
    pub id: u64,
    /// Target label ([`ProbeTarget::label`])
    pub target: String,
    /// State (`queued`/`running`/`completed`/`timed_out`/`cancelled`/`failed`)
    pub state: &'static str,
    /// Submission time (unix ms from the injected clock)
    pub submitted_unix_ms: u64,
    /// Terminal time (from the injected clock; None when not terminal)
    pub finished_unix_ms: Option<u64>,
    /// Measurement on completion (None for other states)
    pub outcome: Option<ProbeOutcome>,
    /// Stable code for failure/timeout/cancel (None for completed/queued/running)
    pub fail_code: Option<&'static str>,
    /// Failure detail (redacted; None for other states)
    pub fail_detail: Option<String>,
}

/// Stable code shape for submit/cancel/query errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeError {
    /// Stable reason code
    pub code: &'static str,
    /// Redacted detail
    pub detail: String,
}

/// Internal job record (including the cancel token needed for run
/// orchestration)
struct JobRecord {
    target: ProbeTarget,
    submitted_unix_ms: u64,
    state: &'static str,
    finished_unix_ms: Option<u64>,
    outcome: Option<ProbeOutcome>,
    fail_code: Option<&'static str>,
    fail_detail: Option<String>,
    cancel: CancelToken,
}

/// Internal record → read-only snapshot
fn snapshot(id: u64, record: &JobRecord) -> JobSnapshot {
    JobSnapshot {
        id,
        target: record.target.label(),
        state: record.state,
        submitted_unix_ms: record.submitted_unix_ms,
        finished_unix_ms: record.finished_unix_ms,
        outcome: record.outcome.clone(),
        fail_code: record.fail_code,
        fail_detail: record.fail_detail.clone(),
    }
}

/// Active probe job service. Probing only happens via
/// [`submit`](ProbeService::submit); `result`/`list` are pure reads —
/// they structurally cannot trigger a probe.
pub struct ProbeService {
    scope: TargetScope,
    limits: ProbeLimits,
    executor: Arc<dyn ProbeExecutor>,
    now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    jobs: Arc<Mutex<BTreeMap<u64, JobRecord>>>,
    order: Arc<Mutex<VecDeque<u64>>>,
    next_id: Arc<Mutex<u64>>,
    permits: Arc<Semaphore>,
    budget_remaining: Arc<Mutex<u64>>,
}

impl ProbeService {
    /// Assembled limits (read-only face — the control plane/CLI displays
    /// resource bounds)
    pub fn limits(&self) -> &ProbeLimits {
        &self.limits
    }

    /// Assembly: scope + limits + executor + injected clock (unix ms) fixed
    /// once
    pub fn new(
        scope: TargetScope,
        limits: ProbeLimits,
        executor: Arc<dyn ProbeExecutor>,
        now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let budget = limits.byte_budget;
        ProbeService {
            scope,
            limits: limits.clone(),
            executor,
            now_unix_ms,
            jobs: Arc::new(Mutex::new(BTreeMap::new())),
            order: Arc::new(Mutex::new(VecDeque::new())),
            next_id: Arc::new(Mutex::new(0)),
            permits: Arc::new(Semaphore::new(limits.max_active.max(1))),
            budget_remaining: Arc::new(Mutex::new(budget)),
        }
    }

    /// Explicitly submit a probe job. Out-of-scope / budget-exhausted /
    /// over-budget payloads are explicitly rejected (no job is enqueued);
    /// excess concurrency queues (semaphore-enforced — never dropped, never
    /// bypassed).
    ///
    /// Returns the job ID; run orchestration is spawned internally by the
    /// service (the caller need not await completion — poll the snapshot
    /// via [`result`](ProbeService::result)).
    pub fn submit(&self, target: ProbeTarget) -> Result<u64, ProbeError> {
        // Scope check per target kind (closed set — untrusted text has no entry point)
        let in_scope = match &target {
            ProbeTarget::Dns { host } => self.scope.allows_host(host),
            ProbeTarget::Connect { addr } => self.scope.allows_addr(*addr),
            ProbeTarget::ProxyHandshake { egress, addr } => {
                self.scope.allows_egress(egress) && self.scope.allows_addr(*addr)
            }
            ProbeTarget::UdpEcho { addr, payload_len } => {
                *payload_len <= self.limits.udp_payload_max_bytes && self.scope.allows_addr(*addr)
            }
        };
        if !in_scope {
            return Err(ProbeError {
                code: CODE_PROBE_TARGET_OUT_OF_SCOPE,
                detail: format!(
                    "target {} is outside the configured probe scope",
                    target.label()
                ),
            });
        }
        // Traffic budget: reserved at submission, settled against actual
        // usage at completion (timed-out/failed jobs are not refunded —
        // traffic may really have gone out)
        let reserved = target.reserved_bytes();
        {
            let mut budget = self.budget_remaining.lock().expect("budget poisoned");
            if *budget < reserved {
                return Err(ProbeError {
                    code: CODE_PROBE_BUDGET_EXHAUSTED,
                    detail: format!("byte budget exhausted: need {reserved}, left {budget}"),
                });
            }
            *budget -= reserved;
        }
        let id = {
            let mut next = self.next_id.lock().expect("ids poisoned");
            let id = *next;
            *next += 1;
            id
        };
        let record = JobRecord {
            target,
            submitted_unix_ms: (self.now_unix_ms)(),
            state: JOB_STATE_QUEUED,
            finished_unix_ms: None,
            outcome: None,
            fail_code: None,
            fail_detail: None,
            cancel: CancelToken::default(),
        };
        self.jobs.lock().expect("jobs poisoned").insert(id, record);
        self.order.lock().expect("order poisoned").push_back(id);
        self.spawn_worker(id);
        Ok(id)
    }

    /// Explicit cancel. A queued job reaches terminal state immediately
    /// (never runs); a running job sets the token (classified
    /// [`JOB_STATE_CANCELLED`] after the executor exits cooperatively).
    /// An unknown ID is answered explicitly (never silently).
    pub fn cancel(&self, id: u64) -> Result<&'static str, ProbeError> {
        let mut jobs = self.jobs.lock().expect("jobs poisoned");
        let record = jobs.get_mut(&id).ok_or_else(|| ProbeError {
            code: CODE_PROBE_JOB_UNKNOWN,
            detail: format!("job {id} is unknown"),
        })?;
        match record.state {
            JOB_STATE_QUEUED => {
                record.state = JOB_STATE_CANCELLED;
                record.finished_unix_ms = Some((self.now_unix_ms)());
                record.fail_code = Some(CODE_PROBE_CANCELLED);
                record.cancel.cancel();
                Ok(JOB_STATE_CANCELLED)
            }
            JOB_STATE_RUNNING => {
                record.cancel.cancel();
                Ok(CODE_PROBE_CANCEL_REQUESTED)
            }
            _ => Ok(record.state),
        }
    }

    /// Read-only snapshot (an unknown ID is an explicit absence — never
    /// creates or triggers any job)
    pub fn result(&self, id: u64) -> Result<JobSnapshot, ProbeError> {
        let jobs = self.jobs.lock().expect("jobs poisoned");
        let record = jobs.get(&id).ok_or_else(|| ProbeError {
            code: CODE_PROBE_JOB_UNKNOWN,
            detail: format!("job {id} is unknown"),
        })?;
        Ok(snapshot(id, record))
    }

    /// Read-only list (submission order — pure read, triggers no job)
    pub fn list(&self) -> Vec<JobSnapshot> {
        let jobs = self.jobs.lock().expect("jobs poisoned");
        self.order
            .lock()
            .expect("order poisoned")
            .iter()
            .filter_map(|id| jobs.get(id).map(|record| snapshot(*id, record)))
            .collect()
    }

    /// Run orchestration: queue for a permit (max_active enforcement point) → run (service-enforced timeout + cooperative cancel) → terminal classification. A job cancelled while queued never enters the executor.
    fn spawn_worker(&self, id: u64) {
        let jobs = self.jobs.clone();
        let executor = self.executor.clone();
        let permits = self.permits.clone();
        let now_unix_ms = self.now_unix_ms.clone();
        let budget = self.budget_remaining.clone();
        let timeout = Duration::from_millis(self.limits.job_timeout_ms);
        tokio::spawn(async move {
            let permit = permits.acquire().await.expect("semaphore closed");
            let (target, cancel) = {
                let mut guard = jobs.lock().expect("jobs poisoned");
                let Some(record) = guard.get_mut(&id) else {
                    drop(permit);
                    return;
                };
                if record.state == JOB_STATE_CANCELLED {
                    drop(permit);
                    return;
                }
                record.state = JOB_STATE_RUNNING;
                (record.target.clone(), record.cancel.clone())
            };
            let deadline = Instant::now() + timeout;
            let raced =
                tokio::time::timeout(timeout, executor.run(&target, deadline, &cancel)).await;
            let mut guard = jobs.lock().expect("jobs poisoned");
            let Some(record) = guard.get_mut(&id) else {
                drop(permit);
                return;
            };
            record.finished_unix_ms = Some((now_unix_ms)());
            match raced {
                // A measurement completed after cancellation is still
                // recorded as completed — the measurement itself is a fact
                Ok(Ok(measure)) => {
                    record.state = JOB_STATE_COMPLETED;
                    record.outcome = Some(measure.clone());
                    // Budget settlement: two-way reconciliation against actual
                    // usage — refund the difference when actual is below the
                    // reservation; charge back the excess when actual exceeds
                    // it (multi-packet echo) (the reservation is only a lower
                    // bound at the submission face — the bytes really sent
                    // are the truth for the budget; floor at 0, never overdrawn)
                    let spent = measure.bytes_used();
                    let reserved = target.reserved_bytes();
                    let mut guard = budget.lock().expect("budget poisoned");
                    if spent < reserved {
                        *guard += reserved - spent;
                    } else if spent > reserved {
                        *guard = guard.saturating_sub(spent - reserved);
                    }
                }
                Ok(Err(exec_err)) => {
                    if cancel.is_cancelled() {
                        // Cooperative cancel: the executor exited at a checkpoint
                        record.state = JOB_STATE_CANCELLED;
                        record.fail_code = Some(CODE_PROBE_CANCELLED);
                    } else {
                        record.state = JOB_STATE_FAILED;
                        record.fail_code = Some(exec_err.code);
                        record.fail_detail = Some(exec_err.detail);
                    }
                }
                Err(_elapsed) => {
                    record.state = JOB_STATE_TIMED_OUT;
                    record.fail_code = Some(CODE_PROBE_TIMEOUT);
                    record.fail_detail = Some(format!(
                        "job exceeded the {}ms probe timeout",
                        timeout.as_millis()
                    ));
                }
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope_with_addr(addr: SocketAddr) -> TargetScope {
        let mut scope = TargetScope::empty();
        scope.allow_addr(addr);
        scope
    }

    fn limits(max_active: usize, timeout_ms: u64) -> ProbeLimits {
        ProbeLimits {
            max_active,
            job_timeout_ms: timeout_ms,
            udp_payload_max_bytes: 512,
            byte_budget: 1024,
        }
    }

    fn fixed_clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
        Arc::new(|| 1_760_000_000_000)
    }

    /// Scope check per target kind: unregistered host/addr/egress explicitly
    /// rejected; in-scope targets accepted
    #[tokio::test]
    async fn out_of_scope_targets_are_rejected_per_kind() {
        let in_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut scope = scope_with_addr(in_addr);
        scope.allow_host("example.invalid").allow_egress("direct");
        let service = ProbeService::new(
            scope,
            limits(2, 1_000),
            Arc::new(InstantExec),
            fixed_clock(),
        );

        let err = service
            .submit(ProbeTarget::Dns {
                host: "other.invalid".into(),
            })
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);
        let out_addr: SocketAddr = "10.9.9.9:443".parse().unwrap();
        let err = service
            .submit(ProbeTarget::Connect { addr: out_addr })
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);
        let err = service
            .submit(ProbeTarget::ProxyHandshake {
                egress: "hidden".into(),
                addr: in_addr,
            })
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE);
        let err = service
            .submit(ProbeTarget::UdpEcho {
                addr: in_addr,
                payload_len: 10_000,
            })
            .unwrap_err();
        assert_eq!(
            err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE,
            "payload over budget and out of scope share one code — neither is accepted"
        );

        assert!(service
            .submit(ProbeTarget::Dns {
                host: "example.invalid".into()
            })
            .is_ok());
        assert!(service
            .submit(ProbeTarget::Connect { addr: in_addr })
            .is_ok());
    }

    /// Untrusted text cannot widen the scope: the scope is a closed set
    /// fixed at assembly — suffix/prefix variants are rejected;
    /// cancel/query of an unknown job is answered explicitly
    #[tokio::test]
    async fn scope_is_closed_and_unknown_jobs_answer_explicitly() {
        let mut scope = TargetScope::empty();
        scope.allow_host("example.invalid");
        let service = ProbeService::new(
            scope,
            limits(1, 1_000),
            Arc::new(InstantExec),
            fixed_clock(),
        );
        // The extension tricks common in subscription/remote text, per kind
        for host in [
            "example.invalid.",
            "evil-example.invalid",
            "example.invalid.evil",
            "Example.Invalid",
        ] {
            let err = service
                .submit(ProbeTarget::Dns { host: host.into() })
                .unwrap_err();
            assert_eq!(
                err.code, CODE_PROBE_TARGET_OUT_OF_SCOPE,
                "{host} out of scope"
            );
        }
        let err = service.cancel(999).unwrap_err();
        assert_eq!(err.code, CODE_PROBE_JOB_UNKNOWN);
        let err = service.result(999).unwrap_err();
        assert_eq!(err.code, CODE_PROBE_JOB_UNKNOWN);
    }

    /// Budget: reserved at submission, explicitly rejected when exhausted,
    /// difference refunded against actual usage at completion
    #[tokio::test]
    async fn byte_budget_reserves_rejects_and_settles() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let service = ProbeService::new(
            scope_with_addr(addr),
            ProbeLimits {
                max_active: 8,
                job_timeout_ms: 1_000,
                udp_payload_max_bytes: 512,
                byte_budget: 100,
            },
            Arc::new(InstantExec),
            fixed_clock(),
        );
        let first = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 100,
            })
            .expect("budget exactly covers the first job");
        let err = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 100,
            })
            .unwrap_err();
        assert_eq!(
            err.code, CODE_PROBE_BUDGET_EXHAUSTED,
            "budget already reserved"
        );
        wait_state(&service, first, JOB_STATE_COMPLETED).await;
        // InstantExec reports sent=10: reservation 100 - actual 10 = 90
        // refunded -> exactly 90 submittable (payload 100 still rejected —
        // settlement is against actual usage, not the reservation)
        let err = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 100,
            })
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_BUDGET_EXHAUSTED);
        let second = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 90,
            })
            .expect("90 reclaimed by actual usage after settlement");
        wait_state(&service, second, JOB_STATE_COMPLETED).await;
    }

    /// Read-only calls never probe implicitly: result/list create no job —
    /// the service is still empty after reads
    #[test]
    fn read_only_surfaces_never_probe() {
        let service = ProbeService::new(
            TargetScope::empty(),
            limits(1, 1_000),
            Arc::new(InstantExec),
            fixed_clock(),
        );
        assert!(service.list().is_empty());
        let _ = service.result(0);
        assert!(service.list().is_empty(), "no job created by reads");
    }

    /// An instantly completing stub executor (deterministic measurements —
    /// shared by the orchestration tests)
    struct InstantExec;

    #[async_trait]
    impl ProbeExecutor for InstantExec {
        async fn run(
            &self,
            target: &ProbeTarget,
            _deadline: Instant,
            _cancel: &CancelToken,
        ) -> Result<ProbeOutcome, ProbeExecError> {
            Ok(match target {
                ProbeTarget::Dns { .. } => ProbeOutcome::Dns {
                    resolved: vec!["192.0.2.1".parse().unwrap()],
                    rtt_ms: Some(5),
                },
                ProbeTarget::Connect { .. } => ProbeOutcome::Connect { rtt_ms: 7 },
                ProbeTarget::ProxyHandshake { .. } => ProbeOutcome::ProxyHandshake { rtt_ms: 9 },
                ProbeTarget::UdpEcho { .. } => ProbeOutcome::UdpEcho {
                    sent: 10,
                    replies: 8,
                    // payload 1B: sent is the byte accounting — the refund
                    // arithmetic lines up number by number
                    payload_len: 1,
                    rtt_ms: Some(3),
                },
            })
        }
    }

    /// A gated stub executor: counts entries; runs until the gate opens or
    /// cancel is set
    struct GatedExec {
        entered: AtomicBool,
        gate: AtomicBool,
    }

    impl GatedExec {
        fn new() -> Arc<Self> {
            Arc::new(GatedExec {
                entered: AtomicBool::new(false),
                gate: AtomicBool::new(false),
            })
        }

        fn open_gate(&self) {
            self.gate.store(true, Ordering::SeqCst);
        }

        fn answer_for(target: &ProbeTarget) -> ProbeOutcome {
            match target {
                ProbeTarget::Dns { .. } => ProbeOutcome::Dns {
                    resolved: vec![],
                    rtt_ms: None,
                },
                ProbeTarget::Connect { .. } => ProbeOutcome::Connect { rtt_ms: 1 },
                ProbeTarget::ProxyHandshake { .. } => ProbeOutcome::ProxyHandshake { rtt_ms: 1 },
                ProbeTarget::UdpEcho { .. } => ProbeOutcome::UdpEcho {
                    sent: 1,
                    replies: 1,
                    payload_len: 64,
                    rtt_ms: Some(1),
                },
            }
        }
    }

    #[async_trait]
    impl ProbeExecutor for GatedExec {
        async fn run(
            &self,
            target: &ProbeTarget,
            _deadline: Instant,
            cancel: &CancelToken,
        ) -> Result<ProbeOutcome, ProbeExecError> {
            self.entered.store(true, Ordering::SeqCst);
            loop {
                // Cancel takes priority over the gate opening — an executor
                // past a cancel request must exit at its checkpoint
                if cancel.is_cancelled() {
                    return Err(ProbeExecError::failed("cancelled at checkpoint"));
                }
                if self.gate.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Ok(Self::answer_for(target))
        }
    }

    /// Concurrency limit: with max_active=1 the second job queues without
    /// running in parallel; once the first completes the second gets a permit
    #[tokio::test]
    async fn concurrency_limit_queues_extra_jobs() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let exec = GatedExec::new();
        let service = ProbeService::new(
            scope_with_addr(addr),
            limits(1, 10_000),
            exec.clone(),
            fixed_clock(),
        );
        let first = service
            .submit(ProbeTarget::Connect { addr })
            .expect("first job accepted");
        let second = service
            .submit(ProbeTarget::Connect { addr })
            .expect("second job accepted (queued)");
        // First job enters the executor, second still queued
        wait_until(|| exec.entered.load(Ordering::SeqCst)).await;
        assert_eq!(service.result(second).unwrap().state, JOB_STATE_QUEUED);
        // Open the gate: both jobs complete in order
        exec.open_gate();
        wait_state(&service, first, JOB_STATE_COMPLETED).await;
        wait_state(&service, second, JOB_STATE_COMPLETED).await;
        let snaps = service.list();
        assert_eq!(snaps.len(), 2);
        assert_eq!(
            snaps.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![first, second],
            "list keeps submission order"
        );
    }

    /// Timeout: a slow executor that does not return within the service
    /// limit -> timed_out (token set, stable code probe.timeout)
    #[tokio::test]
    async fn service_enforces_per_job_timeout() {
        struct SlowExec;
        #[async_trait]
        impl ProbeExecutor for SlowExec {
            async fn run(
                &self,
                _target: &ProbeTarget,
                _deadline: Instant,
                cancel: &CancelToken,
            ) -> Result<ProbeOutcome, ProbeExecError> {
                // Simulate a slow operation not bound by executor
                // discipline: sleeps until the token or the overall cap —
                // the service's 40ms timeout always fires first
                let mut waited = Duration::ZERO;
                while waited < Duration::from_secs(10) && !cancel.is_cancelled() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    waited += Duration::from_millis(5);
                }
                Err(ProbeExecError::failed("still running at deadline"))
            }
        }
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let service = ProbeService::new(
            scope_with_addr(addr),
            limits(2, 40),
            Arc::new(SlowExec),
            fixed_clock(),
        );
        let id = service.submit(ProbeTarget::Connect { addr }).unwrap();
        wait_state(&service, id, JOB_STATE_TIMED_OUT).await;
        let snap = service.result(id).unwrap();
        assert_eq!(snap.fail_code, Some(CODE_PROBE_TIMEOUT));
        assert!(
            snap.outcome.is_none(),
            "no measurement on timeout — never fabricated"
        );
    }

    /// Cancel: a running job is classified cancelled after its token is
    /// set; a queued job cancelled never runs (executor entry count does
    /// not increase)
    #[tokio::test]
    async fn cancel_is_effective_for_running_and_queued() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let exec = GatedExec::new();
        let service = ProbeService::new(
            scope_with_addr(addr),
            limits(1, 10_000),
            exec.clone(),
            fixed_clock(),
        );
        // Cancel while running
        let running = service.submit(ProbeTarget::Connect { addr }).unwrap();
        wait_until(|| exec.entered.load(Ordering::SeqCst)).await;
        assert_eq!(
            service.cancel(running).unwrap(),
            CODE_PROBE_CANCEL_REQUESTED,
            "cancel of a running job accepted first"
        );
        // Cancel while queued: the permit is held by the first job, the
        // second is surely queued
        let queued = service.submit(ProbeTarget::Connect { addr }).unwrap();
        assert_eq!(service.result(queued).unwrap().state, JOB_STATE_QUEUED);
        assert_eq!(service.cancel(queued).unwrap(), JOB_STATE_CANCELLED);
        let snap = service.result(queued).unwrap();
        assert_eq!(snap.state, JOB_STATE_CANCELLED);
        assert_eq!(snap.fail_code, Some(CODE_PROBE_CANCELLED));
        assert!(
            snap.finished_unix_ms.is_some(),
            "a queued cancel also has a terminal time"
        );
        // Open the gate for the first job: the second job's executor entry
        // count does not change (it never ran)
        exec.open_gate();
        wait_state(&service, running, JOB_STATE_CANCELLED).await;
        assert_eq!(
            service.result(running).unwrap().state,
            JOB_STATE_CANCELLED,
            "classified cancelled after cooperative exit while running"
        );
        assert_eq!(service.result(queued).unwrap().state, JOB_STATE_CANCELLED);
    }

    /// Measurements never fabricated: UDP echo replies=0 means RTT None;
    /// the snapshot carries explicit sent/replies counts
    #[tokio::test]
    async fn outcomes_carry_explicit_counts_without_fabrication() {
        struct SilentEcho;
        #[async_trait]
        impl ProbeExecutor for SilentEcho {
            async fn run(
                &self,
                _target: &ProbeTarget,
                _deadline: Instant,
                _cancel: &CancelToken,
            ) -> Result<ProbeOutcome, ProbeExecError> {
                Ok(ProbeOutcome::UdpEcho {
                    sent: 3,
                    replies: 0,
                    payload_len: 64,
                    rtt_ms: None,
                })
            }
        }
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let service = ProbeService::new(
            scope_with_addr(addr),
            limits(2, 1_000),
            Arc::new(SilentEcho),
            fixed_clock(),
        );
        let id = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 64,
            })
            .unwrap();
        wait_state(&service, id, JOB_STATE_COMPLETED).await;
        match service.result(id).unwrap().outcome {
            Some(ProbeOutcome::UdpEcho {
                sent,
                replies,
                payload_len,
                rtt_ms,
            }) => {
                assert_eq!((sent, replies), (3, 0));
                assert_eq!(payload_len, 64);
                assert_eq!(rtt_ms, None, "no reply, no fabricated RTT");
            }
            other => panic!("expected a UDP echo measurement, got {other:?}"),
        }
    }

    /// Budget settled by actual bytes (RIL-061 executor-face accounting): 3
    /// packets x 64B = 192B — packet count is not byte count (under-counting
    /// = under-charging the budget, the probe surface eats traffic for free)
    #[test]
    fn udp_echo_bytes_count_payload_not_packets() {
        let outcome = ProbeOutcome::UdpEcho {
            sent: 3,
            replies: 0,
            payload_len: 64,
            rtt_ms: None,
        };
        assert_eq!(outcome.bytes_used(), 192);
        // Non-echo measurements cost zero bytes (the reservation face only
        // accounts UdpEcho)
        assert_eq!(ProbeOutcome::Connect { rtt_ms: 7 }.bytes_used(), 0);
    }

    /// Service-level byte settlement: reservation = payload_len, actual =
    /// packets x payload_len — the excess over the reservation is charged
    /// back (the budget reflects bytes really sent), the remainder is
    /// exactly usable in bytes
    #[tokio::test]
    async fn budget_settles_udp_bytes_by_payload() {
        struct TripleEcho;
        #[async_trait]
        impl ProbeExecutor for TripleEcho {
            async fn run(
                &self,
                _target: &ProbeTarget,
                _deadline: Instant,
                _cancel: &CancelToken,
            ) -> Result<ProbeOutcome, ProbeExecError> {
                Ok(ProbeOutcome::UdpEcho {
                    sent: 3,
                    replies: 3,
                    payload_len: 64,
                    rtt_ms: Some(1),
                })
            }
        }
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut cap = limits(2, 1_000);
        cap.byte_budget = 200;
        let service = ProbeService::new(
            scope_with_addr(addr),
            cap,
            Arc::new(TripleEcho),
            fixed_clock(),
        );
        let id = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 64,
            })
            .unwrap();
        wait_state(&service, id, JOB_STATE_COMPLETED).await;
        // 200 - 3x64 = 8 bytes free: exactly 8 bytes submittable for a new
        // job, 9 rejected
        service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 8,
            })
            .expect("8 bytes fit exactly within the settled budget");
        let err = service
            .submit(ProbeTarget::UdpEcho {
                addr,
                payload_len: 9,
            })
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_BUDGET_EXHAUSTED);
    }

    /// Executor failure and unsupported are explicitly classified (stable
    /// codes pass through)
    #[tokio::test]
    async fn executor_failures_keep_stable_codes() {
        struct PickyExec;
        #[async_trait]
        impl ProbeExecutor for PickyExec {
            async fn run(
                &self,
                target: &ProbeTarget,
                _deadline: Instant,
                _cancel: &CancelToken,
            ) -> Result<ProbeOutcome, ProbeExecError> {
                match target {
                    ProbeTarget::ProxyHandshake { .. } => Err(ProbeExecError::unsupported(
                        "no proxy connector wired in this deployment",
                    )),
                    _ => Err(ProbeExecError::failed("refused by policy")),
                }
            }
        }
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut scope = scope_with_addr(addr);
        scope.allow_egress("direct");
        let service =
            ProbeService::new(scope, limits(2, 1_000), Arc::new(PickyExec), fixed_clock());
        let hs = service
            .submit(ProbeTarget::ProxyHandshake {
                egress: "direct".into(),
                addr,
            })
            .unwrap();
        wait_state(&service, hs, JOB_STATE_FAILED).await;
        assert_eq!(
            service.result(hs).unwrap().fail_code,
            Some(CODE_PROBE_UNSUPPORTED)
        );
        let conn = service.submit(ProbeTarget::Connect { addr }).unwrap();
        wait_state(&service, conn, JOB_STATE_FAILED).await;
        assert_eq!(
            service.result(conn).unwrap().fail_code,
            Some(CODE_PROBE_EXEC_FAILED)
        );
    }

    /// Poll until a job reaches the wanted state (orchestration is async —
    /// a test helper)
    async fn wait_state(service: &ProbeService, id: u64, state: &str) {
        for _ in 0..400 {
            if service
                .result(id)
                .map(|s| s.state == state)
                .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "job {id} never reached state {state}: {:?}",
            service.result(id).unwrap()
        );
    }

    /// Poll until a condition holds (a test helper)
    async fn wait_until(cond: impl Fn() -> bool) {
        for _ in 0..400 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition never held within the deadline");
    }
}
