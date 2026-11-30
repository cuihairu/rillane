//! Parallel load-fair scheduling (RIL-025): deterministic scheduling rules for
//! latency-sensitive game packets (small, latency-critical) and bulk web
//! traffic (throughput) —
//!
//! - **Latency first, budget-capped**: each round serves latency-class work
//!   first, but the byte count is capped at `latency_budget_bytes` (default
//!   magnitude = a few MTU-sized packets); once the budget is spent, the
//!   round stops pulling. While a sustained download is in flight, game packets
//!   **necessarily** get served at the head of each round — tail latency is
//!   bounded and per-grant measurable (`Grant.wait_ms` = served time - enqueue
//!   time);
//! - **Throughput never starved**: the per-round budget `round_bytes` hands at
//!   most `latency_budget_bytes` to the latency class; the remainder is
//!   **guaranteed** for the throughput class (work-conserving: with no
//!   latency-class traffic, throughput takes the whole round); a single
//!   request exceeding its cap queues at the tail of the round (the remainder
//!   keeps its original enqueue time, so waiting stays measurable for the
//!   remainder);
//! - **Reports only touch the locally controllable bottleneck**: quality
//!   reports (RIL-026 samples) can adjust only the latency budget via
//!   [`FairScheduler::adapt_latency_budget`], and are always clamped within the
//!   declared bounds `[min, max]`; other shape parameters (e.g.
//!   `round_bytes`) cannot be touched by reports — cross-module resources
//!   (RIL-024 budget pool, RIL-023 drain) expose no report entry at all,
//!   structurally ruling out report overreach).
//!
//! Boundary: this module is a deterministic scheduling decision maker (pure
//! byte accounting, no clock, no IO); the runtime side wires each pull of the
//! egress send loop to `serve_round`, and feeds the RIL-026 rtt_p95 samples to
//! `adapt_latency_budget`.

use std::collections::VecDeque;
use std::fmt;

/// Stable reason code: invalid scheduling shape (budget exceeds round
/// capacity / inverted bounds / initial value out of range)
pub const CODE_SHAPE_INVALID: &str = "sched.shape.invalid";
/// Stable reason code: zero-byte request (nothing to schedule)
pub const CODE_EMPTY_REQUEST: &str = "sched.empty_request";

/// Traffic class (the two halves of the scheduling rule: latency-sensitive
/// small packets vs bulk throughput)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficClass {
    /// Latency-sensitive (game packets / interactive traffic)
    Latency,
    /// Throughput (web / download bulk)
    Throughput,
}

impl TrafficClass {
    /// Machine-readable form
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficClass::Latency => "latency",
            TrafficClass::Throughput => "throughput",
        }
    }
}

/// Scheduling shape (all values in bytes; validated at construction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleShape {
    /// Total byte budget per round (one round = one pull window of the send
    /// loop)
    pub round_bytes: u64,
    /// Latency-class budget per round (initial value; adaptable by reports,
    /// but always clamped within min/max)
    pub latency_budget_bytes: u64,
    /// Lower bound on the latency budget (reports cannot push below it —
    /// minimum guarantee for game packets)
    pub latency_budget_min: u64,
    /// Upper bound on the latency budget (reports cannot push past it —
    /// minimum web throughput guarantee = round - max)
    pub latency_budget_max: u64,
}

impl ScheduleShape {
    /// Validate the shape: latency budget fits within round capacity, bounds are
    /// not inverted, initial value in range
    pub fn validate(&self) -> Result<(), ScheduleError> {
        if self.latency_budget_max > self.round_bytes
            || self.latency_budget_min > self.latency_budget_max
            || self.latency_budget_bytes < self.latency_budget_min
            || self.latency_budget_bytes > self.latency_budget_max
            || self.round_bytes == 0
        {
            return Err(ScheduleError::ShapeInvalid);
        }
        Ok(())
    }
}

/// Scheduling error
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleError {
    /// Invalid shape (`sched.shape.invalid`)
    ShapeInvalid,
    /// Zero-byte request (`sched.empty_request`)
    EmptyRequest,
}

impl ScheduleError {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            ScheduleError::ShapeInvalid => CODE_SHAPE_INVALID,
            ScheduleError::EmptyRequest => CODE_EMPTY_REQUEST,
        }
    }
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScheduleError::ShapeInvalid => {
                f.write_str("schedule shape invalid: latency budget must fit round and bounds")
            }
            ScheduleError::EmptyRequest => f.write_str("zero-byte request has nothing to schedule"),
        }
    }
}

impl std::error::Error for ScheduleError {}

/// Queued request (enqueue time supplied by the caller — the kernel has no
/// clock)
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRequest {
    /// Request identity (returned by `push`, so grants are traceable —
    /// including partial-grant remainders)
    request_id: u64,
    /// Class
    class: TrafficClass,
    /// Remaining bytes (decremented on partial grants)
    bytes: u64,
    /// Enqueue time (milliseconds; the remainder keeps the original value, so
    /// tail latency stays measurable for it)
    enqueued_ms: u64,
}

/// A grant (the measurable output of the scheduling rule: who, how many
/// bytes, how long they waited)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Request identity
    pub request_id: u64,
    /// Class
    pub class: TrafficClass,
    /// Bytes granted this round (may be less than requested — partial grant,
    /// remainder stays queued)
    pub bytes: u64,
    /// Wait duration (served time - enqueue time, milliseconds) — the vehicle
    /// for measurable tail latency
    pub wait_ms: u64,
}

/// Fair scheduler: latency class at the head with a budget cap, throughput
/// class guaranteed the remainder.
#[derive(Debug, Clone)]
pub struct FairScheduler {
    shape: ScheduleShape,
    /// Current latency budget (within [min, max]; the only mutable knob that
    /// reports can adapt)
    latency_budget: u64,
    queues: [VecDeque<PendingRequest>; 2],
    next_request_id: u64,
}

impl FairScheduler {
    /// Construct a scheduler (rejects invalid shapes — scheduling rules must
    /// be explainable to run)
    pub fn new(shape: ScheduleShape) -> Result<Self, ScheduleError> {
        shape.validate()?;
        let latency_budget = shape.latency_budget_bytes;
        Ok(Self {
            shape,
            latency_budget,
            queues: [VecDeque::new(), VecDeque::new()],
            next_request_id: 1,
        })
    }

    /// Enqueue a request, returning its identity (zero-byte requests rejected)
    pub fn push(
        &mut self,
        class: TrafficClass,
        bytes: u64,
        enqueued_ms: u64,
    ) -> Result<u64, ScheduleError> {
        if bytes == 0 {
            return Err(ScheduleError::EmptyRequest);
        }
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.queues[class as usize].push_back(PendingRequest {
            request_id,
            class,
            bytes,
            enqueued_ms,
        });
        Ok(request_id)
    }

    /// Serve one round: latency class first (capped at the current budget),
    /// throughput class takes the remainder. Each grant carries wait_ms; a
    /// request exceeding its cap is partially granted with the remainder left
    /// queued (original enqueue time kept). An empty round returns nothing
    /// (work-conserving, no phantom grants).
    pub fn serve_round(&mut self, now_ms: u64) -> Vec<Grant> {
        let mut grants = Vec::new();
        let mut capacity = self.shape.round_bytes;
        for class in [TrafficClass::Latency, TrafficClass::Throughput] {
            // Latency class capped at its own budget (not exceeding round
            // capacity); throughput class takes all remaining capacity
            let mut class_cap = match class {
                TrafficClass::Latency => self.latency_budget.min(capacity),
                TrafficClass::Throughput => capacity,
            };
            let queue = &mut self.queues[class as usize];
            while class_cap > 0 {
                let Some(front) = queue.front() else {
                    break;
                };
                let take = front.bytes.min(class_cap);
                let wait_ms = now_ms.saturating_sub(front.enqueued_ms);
                let request_id = front.request_id;
                grants.push(Grant {
                    request_id,
                    class,
                    bytes: take,
                    wait_ms,
                });
                class_cap -= take;
                capacity -= take;
                if take == front.bytes {
                    queue.pop_front();
                } else {
                    // Partial grant: the remainder keeps its original enqueue
                    // time (waiting keeps accumulating)
                    let front = queue.front_mut().expect("front was checked");
                    front.bytes -= take;
                }
                if capacity == 0 {
                    break;
                }
            }
        }
        grants
    }

    /// Current latency budget (observable)
    pub fn latency_budget(&self) -> u64 {
        self.latency_budget
    }

    /// Scheduling shape (read-only — reports cannot touch it)
    pub fn shape(&self) -> &ScheduleShape {
        &self.shape
    }

    /// Report adaptation (the single entry point that satisfies "reports only
    /// affect the locally controllable bottleneck"): rtt p95 above target →
    /// step the budget up; below half the target → step it down; always
    /// clamped within the declared bounds. Returns the signed step actually
    /// applied (auditable: sum of applied steps = final budget - initial).
    /// This entry point touches no other shape parameters and exposes no
    /// cross-module resources (RIL-024 budget pool / RIL-023 drain have no
    /// report entry).
    pub fn adapt_latency_budget(&mut self, rtt_p95_ms: u64, target_ms: u64, step: u64) -> i64 {
        let desired = if target_ms > 0 && rtt_p95_ms > target_ms {
            self.latency_budget.saturating_add(step)
        } else if target_ms > 0 && rtt_p95_ms * 2 < target_ms {
            self.latency_budget.saturating_sub(step)
        } else {
            self.latency_budget
        };
        let clamped = desired.clamp(self.shape.latency_budget_min, self.shape.latency_budget_max);
        let applied = clamped as i64 - self.latency_budget as i64;
        self.latency_budget = clamped;
        applied
    }

    /// Total queued bytes for one class (observable)
    pub fn pending(&self, class: TrafficClass) -> u64 {
        self.queues[class as usize]
            .iter()
            .map(|req| req.bytes)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape: round 64KB, latency budget 3KB (a couple of MTUs), bounds
    /// [1KB, 16KB]
    fn shape() -> ScheduleShape {
        ScheduleShape {
            round_bytes: 64 * 1024,
            latency_budget_bytes: 3 * 1024,
            latency_budget_min: 1024,
            latency_budget_max: 16 * 1024,
        }
    }

    /// Acceptance 1: with a sustained download in flight, game packets are
    /// served at the head of the round and tail latency is per-grant measurable.
    #[test]
    fn game_tail_latency_measurable_under_sustained_download() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");

        // Sustained bulk web download: three 64KB requests fill the queue
        let dl1 = sched
            .push(TrafficClass::Throughput, 64 * 1024, 0)
            .expect("enqueued");
        let _dl2 = sched
            .push(TrafficClass::Throughput, 64 * 1024, 0)
            .expect("enqueued");
        let _dl3 = sched
            .push(TrafficClass::Throughput, 64 * 1024, 0)
            .expect("enqueued");

        // A 100B game packet is enqueued 5s into the download
        let game = sched
            .push(TrafficClass::Latency, 100, 5_000)
            .expect("enqueued");
        let grants = sched.serve_round(5_000);

        // Head of the round = game packet (latency first), waited 0ms
        assert_eq!(grants[0].request_id, game);
        assert_eq!(grants[0].class, TrafficClass::Latency);
        assert_eq!(grants[0].bytes, 100);
        assert_eq!(
            grants[0].wait_ms, 0,
            "latency-class packet served at head; tail latency measurable and bounded"
        );

        // All remaining grants are throughput (download blocks), each with its
        // own recorded wait
        assert!(grants.len() >= 2);
        assert!(grants[1..]
            .iter()
            .all(|g| g.class == TrafficClass::Throughput));
        assert_eq!(grants[1].request_id, dl1);
        assert_eq!(
            grants[1].wait_ms, 5_000,
            "download block wait is measurable too"
        );
    }

    /// Acceptance 2: throughput is not starved under a latency flood — each
    /// round caps the latency class at its budget and throughput gets its
    /// guaranteed remainder.
    #[test]
    fn web_not_starved_under_latency_flood() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");

        // Flood: 100 100B game packets (10KB) plus one 64KB download
        for _ in 0..100 {
            sched.push(TrafficClass::Latency, 100, 0).expect("enqueued");
        }
        let dl = sched
            .push(TrafficClass::Throughput, 64 * 1024, 0)
            .expect("enqueued");

        let grants = sched.serve_round(10);
        let latency_bytes: u64 = grants
            .iter()
            .filter(|g| g.class == TrafficClass::Latency)
            .map(|g| g.bytes)
            .sum();
        let throughput_bytes: u64 = grants
            .iter()
            .filter(|g| g.class == TrafficClass::Throughput)
            .map(|g| g.bytes)
            .sum();

        assert!(
            latency_bytes <= 3 * 1024,
            "latency class capped at budget this round: {latency_bytes}"
        );
        assert!(
            throughput_bytes >= 64 * 1024 - 3 * 1024,
            "throughput class got its guaranteed remainder: {throughput_bytes}"
        );
        assert!(
            grants.iter().any(|g| g.request_id == dl),
            "throughput class must not starve this round"
        );
        // Latency remainders stay queued (this round's budget is spent)
        assert!(sched.pending(TrafficClass::Latency) > 0);
    }

    /// No latency traffic: throughput takes the whole round (work-conserving)
    #[test]
    fn full_round_to_throughput_when_no_latency_traffic() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        let dl = sched
            .push(TrafficClass::Throughput, 64 * 1024, 0)
            .expect("enqueued");
        let grants = sched.serve_round(0);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].request_id, dl);
        assert_eq!(
            grants[0].bytes,
            64 * 1024,
            "throughput takes full round without latency traffic"
        );
        assert_eq!(sched.pending(TrafficClass::Throughput), 0);
    }

    /// Partial grant: remainder stays queued keeping its original enqueue time
    /// (tail latency keeps accumulating for the remainder)
    #[test]
    fn partial_grant_preserves_enqueue_time() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        // 100KB block: takes 64KB this round, 36KB remains
        let big = sched
            .push(TrafficClass::Throughput, 100 * 1024, 1_000)
            .expect("enqueued");
        let grants1 = sched.serve_round(1_000);
        assert_eq!(grants1.len(), 1);
        assert_eq!(grants1[0].bytes, 64 * 1024);
        assert_eq!(sched.pending(TrafficClass::Throughput), 36 * 1024);

        // Remainder served in the second round; wait accumulated from the
        // original enqueue time (2000-1000)
        let grants2 = sched.serve_round(2_000);
        assert_eq!(grants2.len(), 1);
        assert_eq!(
            grants2[0].request_id, big,
            "remainder keeps request identity"
        );
        assert_eq!(grants2[0].bytes, 36 * 1024);
        assert_eq!(
            grants2[0].wait_ms, 1_000,
            "remainder wait uses original enqueue time"
        );
    }

    /// Acceptance 3: report adaptation moves only the latency budget knob and
    /// clamps within declared bounds — repeated pushes stop at max, pulls stop
    /// at min, other shape parameters untouched.
    #[test]
    fn report_adaptation_clamps_within_local_bounds() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        let shape_before = sched.shape().clone();

        // High-latency report pushes repeatedly: stops at max (16KB), never
        // past it
        let mut applied = 0i64;
        for _ in 0..10 {
            applied += sched.adapt_latency_budget(500, 50, 4 * 1024);
        }
        assert_eq!(sched.latency_budget(), 16 * 1024);
        assert_eq!(
            applied,
            16 * 1024i64 - 3 * 1024i64,
            "sum of applied steps = final - initial (auditable)"
        );

        // Low-latency report pulls repeatedly: stops at min (1KB)
        let mut applied_down = 0i64;
        for _ in 0..10 {
            applied_down += sched.adapt_latency_budget(5, 50, 4 * 1024);
        }
        assert_eq!(sched.latency_budget(), 1024);
        assert_eq!(applied_down, 1024i64 - 16 * 1024i64);

        // In-target band (rtt in target/2..target): no change
        assert_eq!(sched.adapt_latency_budget(30, 50, 1024), 0);
        assert_eq!(sched.latency_budget(), 1024);

        // Local-control boundary: other shape parameters (round_bytes etc.)
        // cannot be touched by reports
        assert_eq!(
            sched.shape(),
            &shape_before,
            "reports only move the latency budget knob"
        );
    }

    /// Adaptation has a behavioral effect: after raising the budget the
    /// latency class passes more bytes in one round (the knob really controls
    /// scheduling, not a placebo)
    #[test]
    fn adaptation_changes_scheduling_behavior() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        for _ in 0..50 {
            sched.push(TrafficClass::Latency, 100, 0).expect("enqueued");
        }
        // Initial budget 3KB → exactly 3072B in one round (30 whole packets +
        // 1 72B partial grant)
        let grants = sched.serve_round(0);
        let served_initial: u64 = grants
            .iter()
            .filter(|g| g.class == TrafficClass::Latency)
            .map(|g| g.bytes)
            .sum();
        assert_eq!(served_initial, 3 * 1024);
        assert_eq!(sched.pending(TrafficClass::Latency), 5_000 - 3_072);

        // Push 80 more packets (8000B), then raise the budget to max 16KB:
        // the whole queue drains in one round
        for _ in 0..80 {
            sched.push(TrafficClass::Latency, 100, 0).expect("enqueued");
        }
        sched.adapt_latency_budget(500, 50, 13 * 1024);
        assert_eq!(sched.latency_budget(), 16 * 1024);
        let grants = sched.serve_round(0);
        let served_raised: u64 = grants
            .iter()
            .filter(|g| g.class == TrafficClass::Latency)
            .map(|g| g.bytes)
            .sum();
        assert_eq!(
            served_raised,
            1928 + 8_000,
            "after raising, one round serves the remainder plus all new packets (3+ rounds at 3072B)"
        );
        assert_eq!(
            sched.pending(TrafficClass::Latency),
            0,
            "drained in one round"
        );
    }

    /// Invalid shapes (budget over round / inverted bounds / initial out of
    /// range / zero round) and zero-byte requests are rejected
    #[test]
    fn invalid_shape_and_empty_request_rejected() {
        let over = ScheduleShape {
            round_bytes: 1024,
            latency_budget_bytes: 512,
            latency_budget_min: 256,
            latency_budget_max: 2048, // max > round
        };
        assert_eq!(
            FairScheduler::new(over).expect_err("budget over round must be rejected"),
            ScheduleError::ShapeInvalid
        );

        let crossed = ScheduleShape {
            round_bytes: 4096,
            latency_budget_bytes: 512,
            latency_budget_min: 1024, // min > initial
            latency_budget_max: 2048,
        };
        assert_eq!(
            FairScheduler::new(crossed).expect_err("initial out of range must be rejected"),
            ScheduleError::ShapeInvalid
        );

        let zero_round = ScheduleShape {
            round_bytes: 0,
            latency_budget_bytes: 0,
            latency_budget_min: 0,
            latency_budget_max: 0,
        };
        assert_eq!(
            FairScheduler::new(zero_round).expect_err("zero round must be rejected"),
            ScheduleError::ShapeInvalid
        );

        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        let err = sched
            .push(TrafficClass::Latency, 0, 0)
            .expect_err("zero-byte request must be rejected");
        assert_eq!(err.code(), CODE_EMPTY_REQUEST);
        assert!(err.to_string().contains("zero-byte"));
    }

    /// Empty rounds grant nothing (work-conserving); intra-class FIFO and
    /// request identity stay traceable
    #[test]
    fn empty_round_grants_nothing_and_fifo_order_holds() {
        let mut sched = FairScheduler::new(shape()).expect("valid shape");
        assert!(
            sched.serve_round(0).is_empty(),
            "empty round grants nothing"
        );

        let first = sched.push(TrafficClass::Latency, 100, 0).expect("enqueued");
        let second = sched.push(TrafficClass::Latency, 100, 5).expect("enqueued");
        let grants = sched.serve_round(10);
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].request_id, first, "FIFO within a class");
        assert_eq!(grants[1].request_id, second);
        assert_eq!(grants[0].wait_ms, 10);
        assert_eq!(grants[1].wait_ms, 5);
    }
}
