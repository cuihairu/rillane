//! Authoritative business accounting contract (RIL-101): a single authoritative
//! counter at the business-channel boundary; direction is defined by client→target
//! / target→client semantics (not flipped by socket reads/writes); partial
//! writes accumulate only actual bytes, retries do not double-count business
//! totals; zero-length UDP still counts as a packet; A fails and B carries
//! without double-counting business volume; probe/prewarm traffic is billed
//! separately from user traffic; shared overhead is explicitly separated
//! (marked clearly when exact attribution is impossible, no fabricated
//! per-flow precision); inbound/outbound views summed are not total usage;
//! a successful send does not prove the peer received it.

use rillane_core::{
    AttributionView, OriginLedger, SessionMeter, SessionTotals, TrafficDirection, TrafficOrigin,
    CODE_METER_ATTEMPT, CODE_METER_CARRIER, CODE_METER_SESSION,
};

/// Simulated egress write side: each write consumes at most `cap` bytes
/// (realistic partial writes) — returns the actual count written, and the
/// caller posts the accounts by that actual count.
struct EgressSink {
    cap: usize,
}

impl EgressSink {
    /// Returns the number of bytes actually written (≤ requested)
    fn write(&mut self, data: &[u8]) -> usize {
        data.len().min(self.cap)
    }
}

/// Pump-loop skeleton (accounting projection of the RIL-098 pump semantics):
/// read side takes a chunk → egress writes → post the accounts by the actual
/// count written. The direction argument is the **semantic direction**
/// (client→target), independent of "whether this step is a read or a write" —
/// uplink chunks written to the egress and downlink chunks read from the
/// egress each go to their own place.
fn pump_uplink(meter: &SessionMeter, chunks: &[usize], sink: &mut EgressSink) -> u64 {
    let mut pushed = 0u64;
    for want in chunks {
        let data = vec![0u8; *want];
        let actual = sink.write(&data);
        meter.record_business(TrafficDirection::ClientToTarget, actual as u64);
        pushed += actual as u64;
    }
    pushed
}

/// Full stream-session reconciliation: partial writes accumulate only actual
/// bytes; inbound/outbound views = the same authoritative quantity; underlay
/// and shared overhead are separated; "in + out" is not total usage.
#[test]
fn stream_session_reconciles_actual_bytes_only() {
    let meter = SessionMeter::new("sess-stream-1", TrafficOrigin::User).expect("valid identity");
    let mut sink = EgressSink { cap: 10 };

    // Uplink: three chunks 10/16/4, egress consumes at most 10 each — actual
    // posting 10+10+4
    let uplink = pump_uplink(&meter, &[10, 16, 4], &mut sink);
    assert_eq!(uplink, 24, "partial writes accumulate only actual bytes");
    // Downlink: egress → client 25 bytes (read from egress — semantic
    // direction unchanged)
    meter.record_business(TrafficDirection::TargetToClient, 25);

    let t = meter.totals();
    assert_eq!(t.client_to_target_bytes, 24);
    assert_eq!(t.target_to_client_bytes, 25);
    assert_eq!(t.business_bytes(), 49);

    // Inbound/outbound views: attribution projections of the same
    // authoritative quantity — summing them is not total usage
    let inbound = t.attribution(AttributionView::Inbound);
    let outbound = t.attribution(AttributionView::Outbound);
    assert_eq!(inbound, 49);
    assert_eq!(outbound, 49);
    assert_ne!(inbound + outbound, t.business_bytes());

    // Underlay and shared overhead separated — business volume not polluted
    meter.record_underlay(0, 90);
    meter.record_shared_overhead(44);
    let t = meter.totals();
    assert_eq!(
        t.business_bytes(),
        49,
        "overhead is not folded into business"
    );
    assert_eq!(t.underlay_bytes, 90);
    assert_eq!(
        t.shared_overhead_bytes, 44,
        "shared surface explicitly separated"
    );
}

/// Establish-time failover reconciliation (A fails, B carries): A's real
/// underlay overhead and failure are recorded as-is; business volume counted
/// only once; carrier attribution happens exactly once (second attribution /
/// unknown attribution rejected); accounting agrees with forwarding reports
/// (RIL-098 client_to_egress projection).
#[test]
fn failover_session_counts_business_once_and_reports_agree() {
    let meter = SessionMeter::new("sess-failover-1", TrafficOrigin::User).expect("valid identity");

    // Attempt A: real dial+handshake overhead, failed
    meter.record_underlay(0, 150);
    meter.mark_attempt_failed(0);
    // Attempt B: real overhead, carrying
    meter.record_underlay(1, 80);
    meter.attribute_carrier(1).expect("attribute B");

    // On the carrier channel: retry sequence for the same chunk (write 8,
    // push 3, then push the remaining 5) — business total = exactly 8 once,
    // not doubled by the retry
    let mut sink = EgressSink { cap: 3 };
    let pushed = pump_uplink(&meter, &[8], &mut sink);
    assert_eq!(pushed, 3, "first partial write");
    let mut sink = EgressSink { cap: 64 };
    let pushed = pump_uplink(&meter, &[5], &mut sink);
    assert_eq!(
        pushed, 5,
        "second segment completes the same business chunk"
    );
    meter.record_business(TrafficDirection::TargetToClient, 300);

    let t = meter.totals();
    assert_eq!(
        t.business_bytes(),
        308,
        "retries do not double the business total"
    );
    assert_eq!(t.carrier_attempt, Some(1), "business attributed to B");
    assert_eq!(t.failed_attempts, vec![0], "A's failure recorded as-is");
    assert_eq!(t.underlay_bytes, 230, "A+B real overhead separated");
    assert_eq!(
        t.attempt_underlay,
        vec![(0, 150), (1, 80)],
        "per-attempt detail is reconcilable"
    );

    // Reconcile with the forwarding report semantics (RIL-098 field projection)
    let report_up = t.client_to_target_bytes;
    let report_down = t.target_to_client_bytes;
    assert_eq!(report_up, 8, "client_to_egress = authoritative uplink");
    assert_eq!(
        report_down, 300,
        "egress_to_client = authoritative downlink"
    );

    // Attribution discipline: second attribution / unknown attempt attribution
    assert_eq!(
        meter.attribute_carrier(0).unwrap_err().code,
        CODE_METER_CARRIER
    );
    let fresh = SessionMeter::new("sess-failover-2", TrafficOrigin::User).expect("valid");
    assert_eq!(
        fresh.attribute_carrier(7).unwrap_err().code,
        CODE_METER_ATTEMPT
    );
}

/// Datagram session: a zero-length packet still counts as one packet; zero
/// bytes recorded as-is; explicit rejects (over-limit / target mismatch) go to
/// the drop surface — not masquerading as business volume; consistent with
/// the DatagramForwardReport projection.
#[test]
fn datagram_session_counts_packets_and_drops_apart() {
    let meter = SessionMeter::new("sess-udp-1", TrafficOrigin::User).expect("valid identity");
    // Zero-length packet: still counts as one packet
    meter.record_datagram(TrafficDirection::ClientToTarget, 0);
    // Normal packets
    meter.record_datagram(TrafficDirection::ClientToTarget, 120);
    meter.record_datagram(TrafficDirection::TargetToClient, 90);
    // Explicit rejects (2 over-limit + 1 target mismatch) — drop surface
    meter.record_drop(2);
    meter.record_drop(1);

    let t = meter.totals();
    assert_eq!(
        t.client_to_target_bytes, 120,
        "zero-length packet bytes are 0 as-is"
    );
    assert_eq!(
        t.client_to_target_datagrams, 2,
        "a zero-length packet still counts as one — packet count is not swallowed"
    );
    assert_eq!(t.target_to_client_datagrams, 1);
    assert_eq!(t.dropped_datagrams, 3, "rejects go to the drop surface");
    assert_eq!(
        t.business_bytes(),
        210,
        "drops do not masquerade as business volume"
    );

    // Report projection (authoritative source for DatagramForwardReport)
    assert_eq!(t.client_to_target_datagrams, 2 /* client_to_egress */);
    assert_eq!(t.target_to_client_datagrams, 1 /* egress_to_client */);
}

/// Origin-based billing: probe/prewarm session volumes are bucketed
/// separately from user business — no bucket absorbs another; invalid session
/// identities are explicitly rejected.
#[test]
fn probe_and_prewarm_stay_out_of_user_bucket() {
    assert!(
        SessionMeter::new("", TrafficOrigin::User).is_none(),
        "empty identity = meter.session.invalid surface"
    );
    assert_eq!(CODE_METER_SESSION, "meter.session.invalid");

    let ledger = OriginLedger::default();
    let user = SessionMeter::new("u", TrafficOrigin::User).expect("valid");
    user.record_business(TrafficDirection::ClientToTarget, 4000);
    user.record_business(TrafficDirection::TargetToClient, 6000);
    user.record_underlay(0, 500);
    user.record_shared_overhead(120);

    let probe = SessionMeter::new("p", TrafficOrigin::Probe).expect("valid");
    probe.record_business(TrafficDirection::ClientToTarget, 32);
    probe.record_underlay(0, 300);

    let warm = SessionMeter::new("w", TrafficOrigin::Prewarm).expect("valid");
    warm.record_shared_overhead(64);

    ledger.absorb(&user.totals());
    ledger.absorb(&probe.totals());
    ledger.absorb(&warm.totals());

    assert_eq!(ledger.business_of(TrafficOrigin::User), 10_000);
    assert_eq!(ledger.underlay_of(TrafficOrigin::User), 500);
    assert_eq!(ledger.shared_of(TrafficOrigin::User), 120);
    assert_eq!(ledger.business_of(TrafficOrigin::Probe), 32, "probe bucket");
    assert_eq!(ledger.underlay_of(TrafficOrigin::Probe), 300);
    assert_eq!(
        ledger.business_of(TrafficOrigin::Prewarm),
        0,
        "prewarm has no business bytes"
    );
    assert_eq!(ledger.shared_of(TrafficOrigin::Prewarm), 64);
    // probe/prewarm volume never entered the user bucket
    assert_ne!(ledger.business_of(TrafficOrigin::User), 10_032 + 64);
}

/// Immutable terminal session snapshots (audit evidence): totals returns an
/// independent clone — subsequent accounting does not rewrite an already
/// issued snapshot; high-cardinality identities (domain/path) do not enter the
/// accounting dimension surface.
#[test]
fn snapshots_are_immutable_and_dimensions_bounded() {
    let meter = SessionMeter::new("sess-audit-1", TrafficOrigin::User).expect("valid");
    meter.record_business(TrafficDirection::ClientToTarget, 10);
    let before: SessionTotals = meter.totals();
    meter.record_business(TrafficDirection::ClientToTarget, 10);
    let after = meter.totals();
    assert_eq!(
        before.business_bytes(),
        10,
        "issued snapshots are not rewritten by later accounting"
    );
    assert_eq!(after.business_bytes(), 20);
    assert_eq!(
        before.session_id, after.session_id,
        "snapshot identity is stable"
    );
    // Bounded dimensions: the snapshot only has session/direction/origin/
    // attempt — no domain/path fields
    let debug = format!("{before:?}");
    assert!(
        !debug.contains("domain") && !debug.contains("path"),
        "accounting surface has no high-cardinality labels"
    );
}
