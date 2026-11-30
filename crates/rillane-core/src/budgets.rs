//! Bounded session and queue budgets (RIL-024): every resource class has an
//! explicit limit under pressure, and rejections are **explainable** (they
//! carry the resource kind, current usage, limit, and stable code); memory
//! is bounded (the budget is conserved by RAII permits — release returns
//! the permit, so there is no leak-growth path); **control requests never
//! block forwarding** (the control-plane budget pool is independent, its
//! counters only touch atomics, and it never contends with the data-plane's
//! queue-accounting lock).
//!
//! Resource surfaces:
//! - Session count (total + per-scope caps each — `admit_session(scope)`);
//! - Concurrent dials (`begin_dial` / permits);
//! - UDP NAT mapping count (`admit_udp_mapping`);
//! - Send-queue bytes (per-session cap + global total — the structural half
//!   that keeps memory from growing unboundedly);
//! - Control-plane concurrency (independent pool: control requests are still
//!   admitted when the data plane is full).
//!
//! Boundary: this module only does accounting and admission (the
//! backpressure decision point); it does not do queue/drop IO policy — the
//! caller decides to drop or delay based on the [`BudgetRejection`]
//! explanation; the runtime wires permits to the TUN/UDP session-establishment
//! point (RIL-022 executor entry) and the send loop.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Stable codes: total session cap
pub const CODE_BUDGET_SESSIONS: &str = "budget.sessions.exhausted";
/// Stable code: per-scope session cap
pub const CODE_BUDGET_SESSION_SCOPE: &str = "budget.session_scope.exhausted";
/// Stable code: concurrent-dial cap
pub const CODE_BUDGET_DIALING: &str = "budget.dialing.exhausted";
/// Stable code: UDP mapping count cap
pub const CODE_BUDGET_UDP_MAPPING: &str = "budget.udp_mapping.exhausted";
/// Stable code: per-session send-queue byte cap
pub const CODE_BUDGET_QUEUE_SESSION: &str = "budget.queue_session.exhausted";
/// Stable code: global queue-byte total cap
pub const CODE_BUDGET_QUEUE_TOTAL: &str = "budget.queue_total.exhausted";
/// Stable code: control-plane concurrency cap
pub const CODE_BUDGET_CONTROL: &str = "budget.control.exhausted";

/// Budget limits (None = unlimited; Some(0) = reject all — a legitimate gate
/// semantic)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BudgetLimits {
    /// Total session cap
    pub max_sessions_total: Option<u64>,
    /// Per-scope session cap (scope = scene name, RIL-021)
    pub max_sessions_per_scope: Option<u64>,
    /// Concurrent-dial cap
    pub max_dialing: Option<u64>,
    /// UDP NAT mapping count cap
    pub max_udp_mappings: Option<u64>,
    /// Per-session send-queue byte cap
    pub max_queue_bytes_per_session: Option<u64>,
    /// Global send-queue byte total cap (memory never grows unboundedly)
    pub max_queue_bytes_total: Option<u64>,
    /// Control-plane concurrency cap (independent pool)
    pub max_control: Option<u64>,
}

impl BudgetLimits {
    /// Cap only the session total (the rest unlimited)
    pub fn with_max_sessions_total(limit: u64) -> Self {
        Self {
            max_sessions_total: Some(limit),
            ..Default::default()
        }
    }

    /// Cap only per-session queue bytes
    pub fn with_max_queue_bytes_per_session(limit: u64) -> Self {
        Self {
            max_queue_bytes_per_session: Some(limit),
            ..Default::default()
        }
    }
}

/// The rejected resource kind (the "which half" of an explainable rejection)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetKind {
    /// Total sessions
    SessionsTotal,
    /// Per-scope session count (with scope name)
    SessionScope(String),
    /// Concurrent dials
    Dialing,
    /// UDP mapping count
    UdpMapping,
    /// Per-session queue bytes (with session identity)
    QueueSession(String),
    /// Global queue-byte total
    QueueTotal,
    /// Control-plane concurrency
    Control,
}

impl BudgetKind {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            BudgetKind::SessionsTotal => CODE_BUDGET_SESSIONS,
            BudgetKind::SessionScope(_) => CODE_BUDGET_SESSION_SCOPE,
            BudgetKind::Dialing => CODE_BUDGET_DIALING,
            BudgetKind::UdpMapping => CODE_BUDGET_UDP_MAPPING,
            BudgetKind::QueueSession(_) => CODE_BUDGET_QUEUE_SESSION,
            BudgetKind::QueueTotal => CODE_BUDGET_QUEUE_TOTAL,
            BudgetKind::Control => CODE_BUDGET_CONTROL,
        }
    }
}

impl fmt::Display for BudgetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BudgetKind::SessionsTotal => f.write_str("sessions_total"),
            BudgetKind::SessionScope(scope) => write!(f, "session_scope:{scope}"),
            BudgetKind::Dialing => f.write_str("dialing"),
            BudgetKind::UdpMapping => f.write_str("udp_mapping"),
            BudgetKind::QueueSession(id) => write!(f, "queue_session:{id}"),
            BudgetKind::QueueTotal => f.write_str("queue_total"),
            BudgetKind::Control => f.write_str("control"),
        }
    }
}

/// Budget rejection (explainable under pressure: kind + current usage + limit)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRejection {
    /// The rejected resource kind
    pub kind: BudgetKind,
    /// Usage at rejection time
    pub used: u64,
    /// The limit
    pub limit: u64,
}

impl BudgetRejection {
    /// Stable reason code (from the kind)
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for BudgetRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "budget exhausted: {} used={} limit={} ({})",
            self.kind,
            self.used,
            self.limit,
            self.code()
        )
    }
}

impl std::error::Error for BudgetRejection {}

/// Usage snapshot (observable surface)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BudgetUsage {
    /// Current session count
    pub sessions_total: u64,
    /// Current concurrent dials
    pub dialing: u64,
    /// Current UDP mapping count
    pub udp_mappings: u64,
    /// Current queue-byte total
    pub queue_bytes_total: u64,
    /// Current control-plane concurrency
    pub control: u64,
}

/// Counter state (permit conservation: CAS at admission, returned on Drop)
#[derive(Debug, Default)]
struct BudgetState {
    sessions_total: AtomicU64,
    dialing: AtomicU64,
    udp_mappings: AtomicU64,
    control: AtomicU64,
    queue_bytes_total: AtomicU64,
    sessions_by_scope: Mutex<HashMap<String, u64>>,
    queue_by_session: Mutex<HashMap<String, u64>>,
}

/// CAS admission: reject at the limit and return the usage at that moment
/// (None limit = unbounded pass-through)
fn try_inc(counter: &AtomicU64, max: Option<u64>) -> Result<u64, u64> {
    match max {
        None => Ok(counter.fetch_add(1, Ordering::Relaxed) + 1),
        Some(limit) => counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                v.checked_add(1).filter(|next| *next <= limit)
            })
            .map(|_| 0)
            .map_err(|used| used + 1),
    }
}

fn dec(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        v.checked_sub(1).or(Some(0))
    });
}

fn dec_bytes(counter: &AtomicU64, bytes: u64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(bytes))
    });
}

/// Session permit (Drop returns both the total and per-scope ledgers)
pub struct SessionPermit {
    state: Arc<BudgetState>,
    scope: Option<String>,
}

impl fmt::Debug for SessionPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPermit")
            .field("scope", &self.scope)
            .finish()
    }
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        dec(&self.state.sessions_total);
        if let Some(scope) = &self.scope {
            if let Ok(mut map) = self.state.sessions_by_scope.lock() {
                if let Some(used) = map.get_mut(scope) {
                    *used = used.saturating_sub(1);
                    if *used == 0 {
                        map.remove(scope);
                    }
                }
            }
        }
    }
}

/// Dial permit (returned on Drop)
#[derive(Debug)]
pub struct DialPermit {
    state: Arc<BudgetState>,
}

impl Drop for DialPermit {
    fn drop(&mut self) {
        dec(&self.state.dialing);
    }
}

/// UDP mapping permit (returned on Drop)
#[derive(Debug)]
pub struct MappingPermit {
    state: Arc<BudgetState>,
}

impl Drop for MappingPermit {
    fn drop(&mut self) {
        dec(&self.state.udp_mappings);
    }
}

/// Queue-byte reservation (Drop returns both per-session and global ledgers —
/// memory conservation)
pub struct QueueReservation {
    state: Arc<BudgetState>,
    session_id: String,
    bytes: u64,
}

impl fmt::Debug for QueueReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueReservation")
            .field("session_id", &self.session_id)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for QueueReservation {
    fn drop(&mut self) {
        dec_bytes(&self.state.queue_bytes_total, self.bytes);
        if let Ok(mut map) = self.state.queue_by_session.lock() {
            if let Some(used) = map.get_mut(&self.session_id) {
                *used = used.saturating_sub(self.bytes);
                if *used == 0 {
                    map.remove(&self.session_id);
                }
            }
        }
    }
}

/// Control-plane permit (independent pool — returned on Drop)
#[derive(Debug)]
pub struct ControlPermit {
    state: Arc<BudgetState>,
}

impl Drop for ControlPermit {
    fn drop(&mut self) {
        dec(&self.state.control);
    }
}

/// Budget ledger: all resource surfaces share one limits structure with
/// separate counters. Admission only does CAS plus locks on two small maps
/// (queue/scope accounting); the control-plane admission path only touches
/// atomics — it contends with no forwarding-side lock (the structural half
/// that keeps control requests from blocking forwarding).
#[derive(Debug, Clone)]
pub struct Budgets {
    limits: BudgetLimits,
    state: Arc<BudgetState>,
}

impl Budgets {
    /// Construct the ledger
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            state: Arc::new(BudgetState::default()),
        }
    }

    /// Admit a session (per-scope accounting; reject if either the total or
    /// the scope cap is exceeded)
    pub fn admit_session(
        &self,
        scope: impl Into<String>,
    ) -> Result<SessionPermit, BudgetRejection> {
        let scope = scope.into();
        match try_inc(&self.state.sessions_total, self.limits.max_sessions_total) {
            Err(used) => Err(BudgetRejection {
                kind: BudgetKind::SessionsTotal,
                used,
                limit: self
                    .limits
                    .max_sessions_total
                    .expect("rejection implies a limit"),
            }),
            Ok(_) => {
                let scope_used = {
                    let mut map = self
                        .state
                        .sessions_by_scope
                        .lock()
                        .expect("scope accounting lock");
                    let used = map.entry(scope.clone()).or_insert(0);
                    *used += 1;
                    *used
                };
                if let Some(limit) = self.limits.max_sessions_per_scope {
                    if scope_used > limit {
                        // Roll back total accounting, then reject by the scope cap
                        dec(&self.state.sessions_total);
                        if let Ok(mut map) = self.state.sessions_by_scope.lock() {
                            if let Some(used) = map.get_mut(&scope) {
                                *used -= 1;
                                if *used == 0 {
                                    map.remove(&scope);
                                }
                            }
                        }
                        return Err(BudgetRejection {
                            kind: BudgetKind::SessionScope(scope),
                            used: scope_used,
                            limit,
                        });
                    }
                }
                Ok(SessionPermit {
                    state: Arc::clone(&self.state),
                    scope: Some(scope),
                })
            }
        }
    }

    /// Admit one dial
    pub fn begin_dial(&self) -> Result<DialPermit, BudgetRejection> {
        try_inc(&self.state.dialing, self.limits.max_dialing).map_err(|used| BudgetRejection {
            kind: BudgetKind::Dialing,
            used,
            limit: self.limits.max_dialing.expect("rejection implies a limit"),
        })?;
        Ok(DialPermit {
            state: Arc::clone(&self.state),
        })
    }

    /// Admit one UDP NAT mapping
    pub fn admit_udp_mapping(&self) -> Result<MappingPermit, BudgetRejection> {
        try_inc(&self.state.udp_mappings, self.limits.max_udp_mappings).map_err(|used| {
            BudgetRejection {
                kind: BudgetKind::UdpMapping,
                used,
                limit: self
                    .limits
                    .max_udp_mappings
                    .expect("rejection implies a limit"),
            }
        })?;
        Ok(MappingPermit {
            state: Arc::clone(&self.state),
        })
    }

    /// Reserve send-queue bytes (per-session + global ledgers; reject if
    /// either cap is exceeded — the backpressure decision point: the caller
    /// drops or delays based on the explanation, the core does not queue)
    pub fn reserve_queue_bytes(
        &self,
        session_id: impl Into<String>,
        bytes: u64,
    ) -> Result<QueueReservation, BudgetRejection> {
        let session_id = session_id.into();
        if let Some(limit) = self.limits.max_queue_bytes_per_session {
            let used = self
                .state
                .queue_by_session
                .lock()
                .expect("queue accounting lock")
                .get(&session_id)
                .copied()
                .unwrap_or(0);
            if used + bytes > limit {
                return Err(BudgetRejection {
                    kind: BudgetKind::QueueSession(session_id),
                    used: used + bytes,
                    limit,
                });
            }
        }
        match try_inc_bytes(
            bytes,
            &self.state.queue_bytes_total,
            self.limits.max_queue_bytes_total,
        ) {
            Err(used) => Err(BudgetRejection {
                kind: BudgetKind::QueueTotal,
                used,
                limit: self
                    .limits
                    .max_queue_bytes_total
                    .expect("rejection implies a limit"),
            }),
            Ok(_) => {
                if bytes > 0 {
                    let mut map = self
                        .state
                        .queue_by_session
                        .lock()
                        .expect("queue accounting lock");
                    *map.entry(session_id.clone()).or_insert(0) += bytes;
                }
                Ok(QueueReservation {
                    state: Arc::clone(&self.state),
                    session_id,
                    bytes,
                })
            }
        }
    }

    /// Admit one control request (independent pool — a full data plane does
    /// not affect control-plane admission)
    pub fn admit_control(&self) -> Result<ControlPermit, BudgetRejection> {
        try_inc(&self.state.control, self.limits.max_control).map_err(|used| BudgetRejection {
            kind: BudgetKind::Control,
            used,
            limit: self.limits.max_control.expect("rejection implies a limit"),
        })?;
        Ok(ControlPermit {
            state: Arc::clone(&self.state),
        })
    }

    /// Usage snapshot (observable)
    pub fn usage(&self) -> BudgetUsage {
        BudgetUsage {
            sessions_total: self.state.sessions_total.load(Ordering::Relaxed),
            dialing: self.state.dialing.load(Ordering::Relaxed),
            udp_mappings: self.state.udp_mappings.load(Ordering::Relaxed),
            queue_bytes_total: self.state.queue_bytes_total.load(Ordering::Relaxed),
            control: self.state.control.load(Ordering::Relaxed),
        }
    }

    /// Limits reference (diagnostic reconciliation)
    pub fn limits(&self) -> &BudgetLimits {
        &self.limits
    }
}

/// Byte-count CAS admission (same conservation semantics as counters)
fn try_inc_bytes(bytes: u64, counter: &AtomicU64, max: Option<u64>) -> Result<(), u64> {
    match max {
        None => {
            counter.fetch_add(bytes, Ordering::Relaxed);
            Ok(())
        }
        Some(limit) => counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                v.checked_add(bytes).filter(|next| *next <= limit)
            })
            .map(|_| ())
            .map_err(|used| used + bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two gates for session count: the scope cap is explainable (names the
    /// scope); other scopes are unaffected; the total gate acts independently
    #[test]
    fn session_caps_per_scope_and_total() {
        let budgets = Budgets::new(BudgetLimits {
            max_sessions_per_scope: Some(2),
            ..Default::default()
        });

        let _a1 = budgets.admit_session("game").expect("game 1");
        let _a2 = budgets.admit_session("game").expect("game 2");
        let err = budgets
            .admit_session("game")
            .expect_err("game 3 should be rejected");
        assert_eq!(err.code(), CODE_BUDGET_SESSION_SCOPE);
        assert_eq!(err.kind, BudgetKind::SessionScope("game".to_string()));
        assert_eq!(err.used, 3);
        assert_eq!(err.limit, 2);

        // Other scopes are unaffected
        let _w1 = budgets
            .admit_session("web")
            .expect("web is independently tracked");
        assert_eq!(budgets.usage().sessions_total, 3);

        // The total gate acts independently
        drop(_a1);
        drop(_a2);
        drop(_w1);
        assert_eq!(budgets.usage().sessions_total, 0, "Drop returns accounting");
        let budgets = Budgets::new(BudgetLimits {
            max_sessions_total: Some(1),
            ..Default::default()
        });
        let _only = budgets.admit_session("game").expect("1st");
        let err = budgets.admit_session("web").expect_err("total cap full");
        assert_eq!(err.code(), CODE_BUDGET_SESSIONS);
        assert_eq!(err.kind, BudgetKind::SessionsTotal);
    }

    /// Dial cap: reject at limit, release on completion (Drop)
    #[test]
    fn dial_cap_and_completion_releases() {
        let budgets = Budgets::new(BudgetLimits {
            max_dialing: Some(2),
            ..Default::default()
        });
        let d1 = budgets.begin_dial().expect("dial 1");
        let d2 = budgets.begin_dial().expect("dial 2");
        let err = budgets.begin_dial().expect_err("3rd should be rejected");
        assert_eq!(err.code(), CODE_BUDGET_DIALING);
        assert_eq!(err.used, 3);
        drop(d1);
        let _d3 = budgets.begin_dial().expect("another dial after release");
        drop(d2);
        assert_eq!(budgets.usage().dialing, 1);
    }

    /// UDP mapping cap
    #[test]
    fn udp_mapping_cap() {
        let budgets = Budgets::new(BudgetLimits {
            max_udp_mappings: Some(1),
            ..Default::default()
        });
        let _m = budgets.admit_udp_mapping().expect("mapping 1");
        let err = budgets
            .admit_udp_mapping()
            .expect_err("2nd should be rejected");
        assert_eq!(err.code(), CODE_BUDGET_UDP_MAPPING);
        assert_eq!(err.kind, BudgetKind::UdpMapping);
    }

    /// Per-session queue-byte cap: over-limit rejection is explainable (names
    /// the session and the byte count)
    #[test]
    fn queue_bytes_per_session_cap() {
        let budgets = Budgets::new(BudgetLimits::with_max_queue_bytes_per_session(1000));
        let _r1 = budgets
            .reserve_queue_bytes("flow-1", 600)
            .expect("600B reservable");
        let err = budgets
            .reserve_queue_bytes("flow-1", 500)
            .expect_err("cumulative 1100B should be rejected");
        assert_eq!(err.code(), CODE_BUDGET_QUEUE_SESSION);
        assert_eq!(err.kind, BudgetKind::QueueSession("flow-1".to_string()));
        assert_eq!(err.used, 1100);
        assert_eq!(err.limit, 1000);

        // Other sessions are unaffected by the per-session gate
        let _r2 = budgets
            .reserve_queue_bytes("flow-2", 500)
            .expect("flow-2 is independently tracked");
    }

    /// Global queue-byte total cap: scattered reservations accumulate to the
    /// cap and then reject; after release, reservation is possible again
    /// (memory never grows unboundedly)
    #[test]
    fn queue_bytes_total_cap_and_release() {
        let budgets = Budgets::new(BudgetLimits {
            max_queue_bytes_total: Some(1000),
            ..Default::default()
        });
        let r1 = budgets.reserve_queue_bytes("flow-1", 400).expect("400B");
        let _r2 = budgets.reserve_queue_bytes("flow-2", 600).expect("600B");
        let err = budgets
            .reserve_queue_bytes("flow-3", 1)
            .expect_err("total cap reached should be rejected");
        assert_eq!(err.code(), CODE_BUDGET_QUEUE_TOTAL);
        assert_eq!(err.used, 1001);
        assert_eq!(err.limit, 1000);
        assert_eq!(budgets.usage().queue_bytes_total, 1000);

        // Release returns the bytes
        drop(r1);
        assert_eq!(budgets.usage().queue_bytes_total, 600);
        let _r3 = budgets
            .reserve_queue_bytes("flow-3", 400)
            .expect("reservable after release");
    }

    /// Independent control-plane pool: control requests are still admitted
    /// when the data plane (sessions + queue) is full; the control plane's own
    /// cap acts independently
    #[test]
    fn control_plane_never_blocked_by_data_plane() {
        let budgets = Budgets::new(BudgetLimits {
            max_sessions_total: Some(1),
            max_queue_bytes_total: Some(1),
            max_control: Some(2),
            ..Default::default()
        });
        let _s = budgets.admit_session("game").expect("fill sessions");
        let _q = budgets
            .reserve_queue_bytes("flow-1", 1)
            .expect("fill queue");

        // Data plane full: control plane admits as usual (independent pool, no blocking)
        let c1 = budgets.admit_control().expect("control request 1");
        let _c2 = budgets.admit_control().expect("control request 2");
        let err = budgets
            .admit_control()
            .expect_err("control-plane own cap takes effect");
        assert_eq!(err.code(), CODE_BUDGET_CONTROL);
        assert_eq!(err.kind, BudgetKind::Control);
        assert_eq!(err.used, 3);
        drop(c1);
        assert_eq!(
            budgets.usage().control,
            1,
            "Drop returns control-plane accounting"
        );
    }

    /// Rejection explanation is complete: the (kind, usage, limit, stable code)
    /// quadruple is present (spot-checked by named kind)
    #[test]
    fn rejection_is_explained() {
        let budgets = Budgets::new(BudgetLimits {
            max_dialing: Some(0),
            max_udp_mappings: Some(0),
            max_control: Some(0),
            max_sessions_total: Some(0),
            ..Default::default()
        });
        // Some(0) = gate fully closed: every rejection carries used/limit and
        // a stable code
        let cases = [
            budgets.admit_session("game").expect_err("session rejected"),
            budgets.begin_dial().expect_err("dial rejected"),
            budgets.admit_udp_mapping().expect_err("mapping rejected"),
            budgets.admit_control().expect_err("control rejected"),
        ];
        for r in &cases {
            assert!(r.limit == 0, "limit included in rejection: {r:?}");
            assert!(r.used >= 1, "usage included in rejection: {r:?}");
            assert!(!r.to_string().is_empty());
        }
        assert_eq!(cases[0].code(), CODE_BUDGET_SESSIONS);
        assert_eq!(cases[1].code(), CODE_BUDGET_DIALING);
        assert_eq!(cases[2].code(), CODE_BUDGET_UDP_MAPPING);
        assert_eq!(cases[3].code(), CODE_BUDGET_CONTROL);

        // Zero-byte reservation is always allowed (no bytes, no occupancy)
        let budgets = Budgets::new(BudgetLimits {
            max_queue_bytes_total: Some(0),
            ..Default::default()
        });
        let _zero = budgets
            .reserve_queue_bytes("flow-1", 0)
            .expect("zero bytes always reservable");
        assert_eq!(budgets.usage().queue_bytes_total, 0);
    }

    /// After a scope permit's Drop, scope accounting returns to zero (the
    /// scope map keeps no dead entries)
    #[test]
    fn scope_ledger_garbage_free_after_release() {
        let budgets = Budgets::new(BudgetLimits {
            max_sessions_per_scope: Some(1),
            ..Default::default()
        });
        let p = budgets.admit_session("game").expect("game 1");
        let err = budgets.admit_session("game").expect_err("scope full");
        assert_eq!(err.code(), CODE_BUDGET_SESSION_SCOPE);
        drop(p);
        // After release, the same scope can be admitted again (accounting zeroed)
        let _p2 = budgets
            .admit_session("game")
            .expect("readmittable after release");
    }
}
