//! RIL-064 diagnostics overhead comparison (collector + per-connection query
//! surface — honest scope before the wiring lands): the three tiers
//! (off/sample/full) are measured item by item at the same load and printed;
//! the numbers go into `docs/diagnostics-overhead.md`; the tests only pin
//! conservative upper bounds to catch regressions (capture-side quadratic
//! degradation), not tiny machine-to-machine differences.

use rillane_core::collector::CollectorConfig;
use rillane_core::collector::FlowCollector;
use rillane_core::outbound::EvidenceKind;
use rillane_core::query::FlowQueryService;
use rillane_core::trace::{FlowOrigin, TraceFlowId, TraceStage};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Number of new flows admitted per tier
const FLOWS: usize = 8_000;
/// Sample count for query-hit measurements
const LOOKUPS: usize = 2_000;
/// Number of rounds for query latency (median of per-round p99, tolerates
/// single-sample scheduler spikes on parallel CI)
const LOOKUP_ROUNDS: usize = 5;

/// Resident memory (KiB; Linux /proc/self/statm, 0 = not measured on other platforms)
fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map(|pages| pages * 4096 / 1024)
        .unwrap_or(0)
}

/// Daemon default tier (same shape as Runtime assembly: capacity 1024 / active
/// cap 256 / per-flow 256 / TTL 1h); only the trace switch and sampling
/// denominator vary — all other comparison variables stay fixed
fn config_for(sample: u32, enabled: bool) -> CollectorConfig {
    CollectorConfig::new(1024, 256, 256, 3_600_000, sample, enabled).unwrap()
}

fn percentile(mut xs: Vec<u64>, p: f64) -> u64 {
    xs.sort_unstable();
    let idx = ((xs.len() as f64 - 1.0) * p).round() as usize;
    xs.get(idx).copied().unwrap_or(0)
}

/// Admission overhead comparison across the three tiers + query surface
/// latency. Asserts conservative upper bounds (off tier: pure boolean check,
/// sub-microsecond; full tier: bounded ring admission, microseconds; query:
/// linear scan, tens of microseconds) — exceeding them means the collector
/// has degraded quadratically, an order-of-magnitude gap no machine
/// difference can account for.
#[test]
fn overhead_modes_measured_and_within_conservative_bounds() {
    let rss0 = rss_kb();

    // Off tier: overall no-op (the data path pays only one boolean check)
    let mut off = FlowCollector::new(config_for(1, false));
    let t = Instant::now();
    for i in 0..FLOWS {
        let _ = off.admit(
            TraceFlowId::new(format!("off-{i}")).unwrap(),
            FlowOrigin::Stream,
            "gen",
            TraceStage::Takeover,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            1_000 + i as u64,
            "",
        );
    }
    let off_admit_us = t.elapsed().as_secs_f64() * 1e6 / FLOWS as f64;

    // Sample tier: sample=10 (about 1 in 10 traces built; the rest go through
    // the sampling-eviction counter)
    let mut sampled = FlowCollector::new(config_for(10, true));
    let t = Instant::now();
    for i in 0..FLOWS {
        let _ = sampled.admit(
            TraceFlowId::new(format!("samp-{i}")).unwrap(),
            FlowOrigin::Stream,
            "gen",
            TraceStage::Takeover,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            1_000 + i as u64,
            "",
        );
    }
    let sampled_admit_us = t.elapsed().as_secs_f64() * 1e6 / FLOWS as f64;
    let sampled_admitted = sampled.stats().traces_admitted;

    // Full tier: sample=1 (every trace built; the ring capacity evicts as backstop)
    let mut full = FlowCollector::new(config_for(1, true));
    let mut per_admit_ns = Vec::with_capacity(FLOWS);
    for i in 0..FLOWS {
        let t0 = Instant::now();
        let _ = full.admit(
            TraceFlowId::new(format!("full-{i}")).unwrap(),
            FlowOrigin::Stream,
            "gen",
            TraceStage::Takeover,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            1_000 + i as u64,
            "",
        );
        per_admit_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let full_admit_us = per_admit_ns.iter().sum::<u64>() as f64 / FLOWS as f64 / 1e3;
    let rss1 = rss_kb();

    // Query-hit latency (linear scan over capacity 1024 — look for the
    // "oldest" hit to measure the worst tier).
    // Multi-round sampling: a single round's p99 can be blown out by an OS
    // scheduler spike in a parallel full-workspace run (measured 2.08 ms on
    // 2026-11-26, while isolated was 5/5 green) — take the median of the
    // per-round p99s to tolerate one-off scheduling jitter; the
    // order-of-magnitude gap of quadratic degradation is still covered.
    let svc = FlowQueryService::new(Arc::new(Mutex::new(full)));
    let mut round_p99s = Vec::with_capacity(LOOKUP_ROUNDS);
    let mut last_round = Vec::with_capacity(LOOKUPS);
    for _ in 0..LOOKUP_ROUNDS {
        let mut per_lookup_us = Vec::with_capacity(LOOKUPS);
        for i in 0..LOOKUPS {
            // Strided sampled hits (oldest hits in the ring — worst segment
            // for the linear scan)
            let idx = i * (FLOWS / LOOKUPS);
            let id = TraceFlowId::new(format!("full-{idx}")).unwrap();
            let t0 = Instant::now();
            let _ = svc.flow(&id);
            per_lookup_us.push(t0.elapsed().as_micros() as u64);
        }
        round_p99s.push(percentile(per_lookup_us.clone(), 0.99));
        last_round = per_lookup_us;
    }
    let p50 = percentile(last_round.clone(), 0.50);
    let p95 = percentile(last_round.clone(), 0.95);
    let p99 = percentile(round_p99s.clone(), 0.50);

    println!("---- RIL-064 diagnostics overhead (debug build, this machine) ----");
    println!("mode        flows   admit-avg(us)   admitted   rss-delta-kb");
    println!(
        "off         {FLOWS}   {off_admit_us:>10.3}       0          {}",
        rss1.saturating_sub(rss0)
    );
    println!("sample=10   {FLOWS}   {sampled_admit_us:>10.3}       {sampled_admitted}          -");
    println!(
        "full        {FLOWS}   {full_admit_us:>10.3}       {}          -",
        FLOWS
    );
    println!("lookup-hit  n={LOOKUPS}  p50={p50}us p95={p95}us p99={p99}us");

    // Conservative upper bounds (debug build; if the collector degrades to
    // quadratic, an order-of-magnitude gap like this cannot be explained by
    // machine differences)
    assert!(
        off_admit_us < 1.0,
        "off-tier admit should be pure-boolean-check scale (measured {off_admit_us}µs)"
    );
    let full_p99_ns = percentile(per_admit_ns, 0.99);
    assert!(
        full_p99_ns < 50_000,
        "full-tier admit p99 should be microsecond scale (bounded ring), measured {full_p99_ns}ns"
    );
    assert!(
        p99 < 2_000,
        "query-hit median p99 should be tens-of-microseconds scale (1024-trace linear scan; median of {LOOKUP_ROUNDS} rounds), measured {p99}µs"
    );
}
