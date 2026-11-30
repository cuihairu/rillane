//! TrafficMeter authoritative business accounting (RIL-101 /
//! io-and-accounting.md §5).
//!
//! Business bytes have a single authoritative counter at the **boundary of
//! the semantically equivalent business channel**: session totals are
//! defined as **client→target / target→client** ([`TrafficDirection`]) —
//! there is no socket read/write direction in the API, and counts do not
//! flip with read/write. Ingress/egress are **attribution views** of the
//! same business traffic (their sum is not the total usage); underlying
//! encryption/handshake overhead is recorded separately (not folded into
//! business); after A fails to connect and falls back to B, A records the
//! failed attempt and its real underlay overhead while business is
//! attributed to B, with the **session total counted only once**;
//! probe/prewarm traffic is classified at construction ([`TrafficOrigin`])
//! and aggregated apart from user traffic; the common overhead of shared
//! multiplexed resources is charged to the shared face and **explicitly
//! marked as not precisely attributable** (no per-stream precision is
//! fabricated). Accounting semantics are explicit: partial writes add only
//! the actual bytes, retries are an attempt-level matter (the business
//! total is not double-counted), and a zero-length UDP datagram still
//! counts as one message ([`SessionMeter::record_datagram`]); **a successful
//! send does not prove the peer received it** (this face has no "remote
//! received" field).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::resources::ResourceError;

/// Bounded attempt-tracking cap (the fallback loop is bounded by RoutePlan —
/// beyond the cap only aggregates are counted, never unbounded memory)
pub const MAX_TRACKED_ATTEMPTS: usize = 64;

/// Stable reason code: invalid (empty) session identity
pub const CODE_METER_SESSION: &str = "meter.session.invalid";
/// Stable reason code: carrier already settled (A failed, B carried — a
/// second attribution is rejected)
pub const CODE_METER_CARRIER: &str = "meter.carrier.settled";
/// Stable reason code: attribution to an unknown attempt (a real
/// observation of that attempt must come first)
pub const CODE_METER_ATTEMPT: &str = "meter.attempt.unknown";

/// Business direction (semantic accounting): uniformly defined as
/// client->target / target->client. **There is no socket read/write
/// direction** — whether an operation reads or writes does not enter the
/// type surface, and counts do not flip with read/write direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficDirection {
    /// Client -> target (uplink)
    ClientToTarget,
    /// Target -> client (downlink)
    TargetToClient,
}

impl TrafficDirection {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficDirection::ClientToTarget => "client_to_target",
            TrafficDirection::TargetToClient => "target_to_client",
        }
    }
}

/// Traffic origin classification: probe/prewarm and user business are
/// aggregated apart, neither booked into the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficOrigin {
    /// User business (default)
    User,
    /// System-initiated probe
    Probe,
    /// Connection prewarm
    Prewarm,
}

impl TrafficOrigin {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficOrigin::User => "user",
            TrafficOrigin::Probe => "probe",
            TrafficOrigin::Prewarm => "prewarm",
        }
    }
}

/// Attribution view: ingress/egress are two attribution angles on **the
/// same business traffic** — their sum is not the total usage (total usage
/// looks only at the authoritative session total).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttributionView {
    /// Ingress attribution (business came in through the inbound)
    Inbound,
    /// Egress attribution (business went out through the outbound)
    Outbound,
}

impl AttributionView {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            AttributionView::Inbound => "inbound",
            AttributionView::Outbound => "outbound",
        }
    }
}

/// Authoritative session totals snapshot (immutable view). Business volume
/// is authoritative only here; underlay overhead, shared overhead and drops
/// are **separate fields** and no aggregation may fold them into business.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTotals {
    /// Session identity
    pub session_id: String,
    /// Traffic origin classification
    pub origin: TrafficOrigin,
    /// Client->target business bytes
    pub client_to_target_bytes: u64,
    /// Client->target datagrams (zero-length datagrams count too)
    pub client_to_target_datagrams: u64,
    /// Target->client business bytes
    pub target_to_client_bytes: u64,
    /// Target->client datagrams (zero-length datagrams count too)
    pub target_to_client_datagrams: u64,
    /// Underlay overhead bytes (dial/handshake/encryption wrapping —
    /// recorded separately, not folded into business; includes the real
    /// overhead of failed attempts)
    pub underlay_bytes: u64,
    /// Shared-resource common overhead (multiplexing, etc. — **not
    /// precisely attributable**, explicitly kept separate, no fabricated
    /// per-stream precision)
    pub shared_overhead_bytes: u64,
    /// Explicitly dropped datagrams (drops are kept distinct from writes,
    /// never passed off as business volume)
    pub dropped_datagrams: u64,
    /// The attempt actually carrying business (A failed, B carried — only B
    /// is recorded)
    pub carrier_attempt: Option<u32>,
    /// Failed attempts (the real face is recorded as-is)
    pub failed_attempts: Vec<u32>,
    /// Per-attempt underlay detail (bounded by [`MAX_TRACKED_ATTEMPTS`] —
    /// the real overhead of failed A can be reconciled in the detail)
    pub attempt_underlay: Vec<(u32, u64)>,
    /// Attempts beyond the tracking cap (their overhead still enters
    /// [`Self::underlay_bytes`] as an aggregate, the detail is not expanded
    /// — honestly visible)
    pub attempt_overflow: u64,
}

impl SessionTotals {
    /// Business total (sum of bytes in both directions) — **the only
    /// authoritative business volume for the session**; adding the
    /// ingress/egress attribution views must not be treated as total usage.
    pub fn business_bytes(&self) -> u64 {
        self.client_to_target_bytes + self.target_to_client_bytes
    }

    /// Business datagram total (zero-length datagrams count)
    pub fn business_datagrams(&self) -> u64 {
        self.client_to_target_datagrams + self.target_to_client_datagrams
    }

    /// Attribution view: ingress/egress see **the same** authoritative
    /// business volume (a view = projection by attribution; adding the two
    /// = double counting — there is no such thing as "total = in + out")
    pub fn attribution(&self, view: AttributionView) -> u64 {
        match view {
            AttributionView::Inbound | AttributionView::Outbound => self.business_bytes(),
        }
    }
}

/// Attempt-dimension ledger (bounded: beyond [`MAX_TRACKED_ATTEMPTS`] only
/// aggregates are counted and the detail is not expanded — the overflow
/// count stays honestly visible).
#[derive(Debug, Default)]
struct AttemptLedger {
    /// Observed attempts (registration is enough for attribution; the
    /// detail is bounded)
    known: Vec<u32>,
    /// Per-attempt underlay detail (only attempts within `known`)
    underlay: BTreeMap<u32, u64>,
    failed: Vec<u32>,
    /// Over-cap attempts (their overhead goes only into the aggregate
    /// atomic, not the detail)
    overflow: u64,
    carrier: Option<u32>,
}

impl AttemptLedger {
    /// Register an attempt (bounded: beyond the cap only overflow is
    /// counted, the detail does not grow)
    fn note_attempt(&mut self, attempt_id: u32) {
        if self.known.contains(&attempt_id) {
            return;
        }
        if self.known.len() >= MAX_TRACKED_ATTEMPTS {
            self.overflow += 1;
            return;
        }
        self.known.push(attempt_id);
    }
}

/// Session meter: the **only authoritative counter** at the business-channel
/// boundary (bounded dimensions — only the four fixed dimensions of
/// session/attempt/direction/origin, no high-cardinality data like domains
/// or paths). Thread-safe (sessions travel across tasks); see
/// [`Self::totals`] for the snapshot accounting.
#[derive(Debug)]
pub struct SessionMeter {
    session_id: String,
    origin: TrafficOrigin,
    c2t_bytes: AtomicU64,
    c2t_datagrams: AtomicU64,
    t2c_bytes: AtomicU64,
    t2c_datagrams: AtomicU64,
    underlay_bytes: AtomicU64,
    shared_overhead_bytes: AtomicU64,
    dropped_datagrams: AtomicU64,
    attempts: Mutex<AttemptLedger>,
}

impl SessionMeter {
    /// Construct (non-empty session identity — an empty identity returns
    /// `None`, the [`CODE_METER_SESSION`] face; the origin is classified at
    /// construction and immutable afterwards — probe/prewarm can never
    /// mix into the user account mid-session)
    pub fn new(session_id: impl Into<String>, origin: TrafficOrigin) -> Option<Self> {
        let session_id = session_id.into();
        if session_id.is_empty() {
            return None;
        }
        Some(Self {
            session_id,
            origin,
            c2t_bytes: AtomicU64::new(0),
            c2t_datagrams: AtomicU64::new(0),
            t2c_bytes: AtomicU64::new(0),
            t2c_datagrams: AtomicU64::new(0),
            underlay_bytes: AtomicU64::new(0),
            shared_overhead_bytes: AtomicU64::new(0),
            dropped_datagrams: AtomicU64::new(0),
            attempts: Mutex::new(AttemptLedger::default()),
        })
    }

    /// Session identity
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Traffic origin (classified at construction, immutable)
    pub fn origin(&self) -> TrafficOrigin {
        self.origin
    }

    /// Record business bytes (business-channel boundary — **the only
    /// authoritative entry point**, stream semantics).
    ///
    /// - `bytes` is the **actually booked byte count**: a partial write
    ///   adds only the actual value (write 3, record 3, the caller supplies
    ///   the true figure), not the nominal buffer length;
    /// - retries are an attempt-level matter — business volume is booked
    ///   once at this boundary, never double-counted because of fallback;
    /// - semantics = a successful local write/read; **a successful send
    ///   does not prove the peer received it** — this face has no "remote
    ///   received" field, no implementation may record Written as Acked.
    pub fn record_business(&self, direction: TrafficDirection, bytes: u64) {
        match direction {
            TrafficDirection::ClientToTarget => {
                self.c2t_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficDirection::TargetToClient => {
                self.t2c_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Record one datagram (message semantics): a zero-length datagram
    /// **still counts as one** — zero bytes does not swallow the message
    /// count; bytes are added as-is (zero means zero).
    pub fn record_datagram(&self, direction: TrafficDirection, bytes: u64) {
        match direction {
            TrafficDirection::ClientToTarget => {
                self.c2t_bytes.fetch_add(bytes, Ordering::Relaxed);
                self.c2t_datagrams.fetch_add(1, Ordering::Relaxed);
            }
            TrafficDirection::TargetToClient => {
                self.t2c_bytes.fetch_add(bytes, Ordering::Relaxed);
                self.t2c_datagrams.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record explicitly dropped datagrams (drops are kept separate from
    /// writes — never passed off as business volume in any direction)
    pub fn record_drop(&self, datagrams: u64) {
        self.dropped_datagrams
            .fetch_add(datagrams.max(1), Ordering::Relaxed);
    }

    /// Record the real underlay overhead of one attempt (dial/handshake/
    /// encryption wrapping bytes — recorded separately, never folded into
    /// business volume; failed attempts also record their real overhead
    /// as-is)
    pub fn record_underlay(&self, attempt_id: u32, bytes: u64) {
        self.underlay_bytes.fetch_add(bytes, Ordering::Relaxed);
        let mut ledger = self.attempts.lock().expect("meter ledger lock");
        ledger.note_attempt(attempt_id);
        if ledger.known.contains(&attempt_id) {
            *ledger.underlay.entry(attempt_id).or_insert(0) += bytes;
        }
        // Overflow attempts: overhead is already in the aggregate atomic,
        // the detail is not expanded (honest accounting)
    }

    /// Mark an attempt failed (A failed — the real underlay overhead has
    /// been recorded as-is by [`Self::record_underlay`], business volume is
    /// unaffected)
    pub fn mark_attempt_failed(&self, attempt_id: u32) {
        let mut ledger = self.attempts.lock().expect("meter ledger lock");
        ledger.note_attempt(attempt_id);
        if ledger.known.contains(&attempt_id) && !ledger.failed.contains(&attempt_id) {
            ledger.failed.push(attempt_id);
        }
    }

    /// Attribute the attempt actually carrying business (A fails, then B
    /// carries — business is attributed to B, recorded only once). A
    /// second attribution is rejected ([`CODE_METER_CARRIER`]); attribution
    /// to an attempt with no real observation is rejected
    /// ([`CODE_METER_ATTEMPT`] — no fabricated carrier).
    pub fn attribute_carrier(&self, attempt_id: u32) -> Result<(), ResourceError> {
        let mut ledger = self.attempts.lock().expect("meter ledger lock");
        if let Some(held) = ledger.carrier {
            return Err(ResourceError::new(
                CODE_METER_CARRIER,
                format!("carrier already attributed to attempt {held}"),
            ));
        }
        if !ledger.known.contains(&attempt_id) {
            return Err(ResourceError::new(
                CODE_METER_ATTEMPT,
                "carrier must be a previously observed attempt",
            ));
        }
        ledger.carrier = Some(attempt_id);
        Ok(())
    }

    /// Record shared-resource common overhead (common wrapping of a
    /// multiplexed connection, etc. — **not precisely attributable**:
    /// charged to the shared face and explicitly marked, not apportioned,
    /// no fabricated per-stream precision)
    pub fn record_shared_overhead(&self, bytes: u64) {
        self.shared_overhead_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Authoritative totals snapshot (each atomic is read independently —
    /// the snapshot is an approximately consistent view, the accounting
    /// face never blocks forwarding)
    pub fn totals(&self) -> SessionTotals {
        let ledger = self.attempts.lock().expect("meter ledger lock");
        SessionTotals {
            session_id: self.session_id.clone(),
            origin: self.origin,
            client_to_target_bytes: self.c2t_bytes.load(Ordering::Relaxed),
            client_to_target_datagrams: self.c2t_datagrams.load(Ordering::Relaxed),
            target_to_client_bytes: self.t2c_bytes.load(Ordering::Relaxed),
            target_to_client_datagrams: self.t2c_datagrams.load(Ordering::Relaxed),
            underlay_bytes: self.underlay_bytes.load(Ordering::Relaxed),
            shared_overhead_bytes: self.shared_overhead_bytes.load(Ordering::Relaxed),
            dropped_datagrams: self.dropped_datagrams.load(Ordering::Relaxed),
            carrier_attempt: ledger.carrier,
            failed_attempts: ledger.failed.clone(),
            attempt_underlay: ledger.underlay.iter().map(|(k, v)| (*k, *v)).collect(),
            attempt_overflow: ledger.overflow,
        }
    }
}

/// Origin ledger: aggregates session snapshots by [`TrafficOrigin`] —
/// probe/prewarm and user business are **shown in separate buckets**, and
/// no bucket absorbs another.
#[derive(Debug, Default)]
pub struct OriginLedger {
    buckets: Mutex<BTreeMap<&'static str, (u64, u64, u64)>>,
}

impl OriginLedger {
    /// Absorb one session snapshot (business bytes / underlay overhead /
    /// shared overhead go into separate entries of the bucket)
    pub fn absorb(&self, totals: &SessionTotals) {
        let mut buckets = self.buckets.lock().expect("origin ledger lock");
        let entry = buckets.entry(totals.origin.as_str()).or_insert((0, 0, 0));
        entry.0 += totals.business_bytes();
        entry.1 += totals.underlay_bytes;
        entry.2 += totals.shared_overhead_bytes;
    }

    /// Business total for an origin (bytes in the probe bucket never show
    /// up in the user bucket)
    pub fn business_of(&self, origin: TrafficOrigin) -> u64 {
        self.buckets
            .lock()
            .expect("origin ledger lock")
            .get(origin.as_str())
            .map(|b| b.0)
            .unwrap_or(0)
    }

    /// Underlay overhead total for an origin
    pub fn underlay_of(&self, origin: TrafficOrigin) -> u64 {
        self.buckets
            .lock()
            .expect("origin ledger lock")
            .get(origin.as_str())
            .map(|b| b.1)
            .unwrap_or(0)
    }

    /// Shared overhead total for an origin
    pub fn shared_of(&self, origin: TrafficOrigin) -> u64 {
        self.buckets
            .lock()
            .expect("origin ledger lock")
            .get(origin.as_str())
            .map(|b| b.2)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Non-empty session identity; direction/origin/attribution-view machine
    /// wording is constant
    #[test]
    fn meter_basics_and_vocab() {
        assert!(
            SessionMeter::new("", TrafficOrigin::User).is_none(),
            "empty identity rejected"
        );
        let m = SessionMeter::new("s-1", TrafficOrigin::User).expect("valid");
        assert_eq!(m.session_id(), "s-1");
        assert_eq!(m.origin(), TrafficOrigin::User);
        assert_eq!(
            TrafficDirection::ClientToTarget.as_str(),
            "client_to_target"
        );
        assert_eq!(TrafficOrigin::Probe.as_str(), "probe");
        assert_eq!(AttributionView::Inbound.as_str(), "inbound");
    }

    /// Partial writes add only actual bytes; zero-length UDP counts as a
    /// datagram; drops are separate from writes
    #[test]
    fn partial_writes_zero_datagrams_and_drops() {
        let m = SessionMeter::new("s-2", TrafficOrigin::User).expect("valid");
        // Partial write: write 3, record 3 (the caller books the actual
        // figure, not the nominal length)
        m.record_business(TrafficDirection::ClientToTarget, 3);
        m.record_business(TrafficDirection::ClientToTarget, 5);
        let t = m.totals();
        assert_eq!(t.client_to_target_bytes, 8);
        assert_eq!(
            t.client_to_target_datagrams, 0,
            "stream semantics produce no datagram count"
        );
        // Zero-length UDP is still one datagram
        m.record_datagram(TrafficDirection::TargetToClient, 0);
        let t = m.totals();
        assert_eq!(t.target_to_client_bytes, 0);
        assert_eq!(
            t.target_to_client_datagrams, 1,
            "zero-length datagram count not swallowed"
        );
        // Datagram bytes are added as-is
        m.record_datagram(TrafficDirection::TargetToClient, 140);
        let t = m.totals();
        assert_eq!(t.target_to_client_bytes, 140);
        assert_eq!(t.target_to_client_datagrams, 2);
        // Drops are separate: never passed off as business volume (a zero
        // drop still counts at least one — conservative face)
        m.record_drop(2);
        m.record_drop(0);
        let t = m.totals();
        assert_eq!(t.dropped_datagrams, 3, "2 + zero counts at least 1");
        assert_eq!(
            t.business_bytes(),
            148,
            "drops do not enter business volume"
        );
    }

    /// A fails, B carries: attempt failure and real underlay overhead are
    /// recorded as-is; business volume counted once (not doubled by retry);
    /// second/unknown attributions are rejected; per-attempt detail can be
    /// reconciled
    #[test]
    fn failover_counts_business_once() {
        let m = SessionMeter::new("s-3", TrafficOrigin::User).expect("valid");
        // Attempt A: real underlay overhead + failure
        m.record_underlay(0, 120);
        m.mark_attempt_failed(0);
        // Attempt B: real underlay overhead + carrier
        m.record_underlay(1, 90);
        m.attribute_carrier(1).expect("attribute to B");
        // Business bytes booked once (business-channel boundary — not once
        // per attempt)
        m.record_business(TrafficDirection::ClientToTarget, 512);
        let t = m.totals();
        assert_eq!(t.business_bytes(), 512, "business total counted only once");
        assert_eq!(t.carrier_attempt, Some(1), "business attributed to B");
        assert_eq!(t.failed_attempts, vec![0], "A's failure recorded as-is");
        assert_eq!(
            t.underlay_bytes, 210,
            "A+B real underlay recorded separately"
        );
        assert_eq!(
            t.client_to_target_bytes, 512,
            "business and underlay kept apart"
        );
        assert_eq!(
            t.attempt_underlay,
            vec![(0, 120), (1, 90)],
            "per-attempt detail can be reconciled (A's failed overhead traceable)"
        );
        assert_eq!(t.attempt_overflow, 0);

        // Second attribution rejected
        let err = m.attribute_carrier(0).unwrap_err();
        assert_eq!(err.code, CODE_METER_CARRIER);
        // Attribution to an unknown attempt rejected (no fabricated carrier)
        let m2 = SessionMeter::new("s-4", TrafficOrigin::User).expect("valid");
        let err = m2.attribute_carrier(9).unwrap_err();
        assert_eq!(err.code, CODE_METER_ATTEMPT);
    }

    /// Attribution views: ingress/egress are projections of the same
    /// business volume — adding them doubles it, it is not the total
    #[test]
    fn attribution_views_are_not_additive() {
        let m = SessionMeter::new("s-5", TrafficOrigin::User).expect("valid");
        m.record_business(TrafficDirection::ClientToTarget, 100);
        m.record_business(TrafficDirection::TargetToClient, 40);
        let t = m.totals();
        let inbound = t.attribution(AttributionView::Inbound);
        let outbound = t.attribution(AttributionView::Outbound);
        assert_eq!(
            inbound, 140,
            "inbound view = the same authoritative business volume"
        );
        assert_eq!(
            outbound, 140,
            "outbound view = the same authoritative business volume"
        );
        assert_ne!(
            inbound + outbound,
            t.business_bytes(),
            "the two ends added together are not the total usage"
        );
        assert_eq!(t.business_bytes(), 140);
    }

    /// Shared overhead stays explicitly separate: not apportioned into
    /// business, no fabricated per-stream precision
    #[test]
    fn shared_overhead_stays_separate() {
        let m = SessionMeter::new("s-6", TrafficOrigin::User).expect("valid");
        m.record_business(TrafficDirection::ClientToTarget, 200);
        m.record_shared_overhead(37);
        let t = m.totals();
        assert_eq!(
            t.business_bytes(),
            200,
            "shared overhead not folded into business"
        );
        assert_eq!(
            t.shared_overhead_bytes, 37,
            "shared overhead explicitly separate"
        );
    }

    /// Attempt tracking is bounded: beyond the cap only aggregates are
    /// counted without failure; the overflow count is honestly visible;
    /// aggregate totals remain complete
    #[test]
    fn attempt_ledger_is_bounded() {
        let m = SessionMeter::new("s-7", TrafficOrigin::User).expect("valid");
        let extra = 10u32;
        for i in 0..(MAX_TRACKED_ATTEMPTS as u32 + extra) {
            m.record_underlay(i, 1);
        }
        let t = m.totals();
        assert_eq!(
            t.underlay_bytes,
            MAX_TRACKED_ATTEMPTS as u64 + u64::from(extra),
            "aggregate total complete (including the overflow part)"
        );
        assert_eq!(
            t.attempt_underlay.len(),
            MAX_TRACKED_ATTEMPTS,
            "detail is bounded"
        );
        assert_eq!(t.attempt_overflow, u64::from(extra), "overflow visible");
        // Overflow attempts cannot be attributed (no detail observation face)
        let overflow_id = MAX_TRACKED_ATTEMPTS as u32 + 1;
        assert_eq!(
            m.attribute_carrier(overflow_id).unwrap_err().code,
            CODE_METER_ATTEMPT,
            "overflow attempt has no detail — attribution rejected"
        );
    }

    /// Origin buckets: probe/prewarm and user business are aggregated
    /// apart, no bucket absorbs another
    #[test]
    fn origins_are_aggregated_apart() {
        let ledger = OriginLedger::default();
        let user = SessionMeter::new("u-1", TrafficOrigin::User).expect("valid");
        user.record_business(TrafficDirection::ClientToTarget, 1000);
        let probe = SessionMeter::new("p-1", TrafficOrigin::Probe).expect("valid");
        probe.record_business(TrafficDirection::ClientToTarget, 64);
        probe.record_underlay(0, 8);
        let warm = SessionMeter::new("w-1", TrafficOrigin::Prewarm).expect("valid");
        warm.record_shared_overhead(12);
        ledger.absorb(&user.totals());
        ledger.absorb(&probe.totals());
        ledger.absorb(&warm.totals());
        assert_eq!(ledger.business_of(TrafficOrigin::User), 1000);
        assert_eq!(ledger.business_of(TrafficOrigin::Probe), 64, "probe bucket");
        assert_eq!(
            ledger.business_of(TrafficOrigin::Prewarm),
            0,
            "prewarm has no business bytes"
        );
        assert_eq!(ledger.underlay_of(TrafficOrigin::Probe), 8);
        assert_eq!(ledger.shared_of(TrafficOrigin::Prewarm), 12);
        assert_eq!(ledger.underlay_of(TrafficOrigin::User), 0);
    }
}
