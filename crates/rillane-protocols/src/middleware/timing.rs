//! Timing policy engine and middleware (obfuscation-timing-shaping.md §2-D1/D3/D4)
//!
//! Same pipeline shape as padding: the policy side writes the `rillane.obfs.timing`
//! annotation; the execution side is a one-shot sleep inside this middleware's
//! `handle` (the delay signature is obvious, with zero IO wrapping).
//! Determinism comes from the same source: `decide_timing` is a pure function,
//! uniform roll = hash(flow_id,0).

use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use rillane_core::{Flow, FlowId, FlowMiddleware, TimingMode, TimingSpec};

use super::{ANN_ROUTE_EGRESS, ANN_ROUTE_KIND};

/// Annotation key: `rillane.obfs.timing` = the injected startup jitter in milliseconds (observability).
pub const ANN_OBFS_TIMING: &str = "rillane.obfs.timing";

/// Timing policy selector (same shape as PadSelector: `rillane.route.kind`/`egress`).
pub type TimingSelector = Box<dyn Fn(&str, Option<&str>) -> bool + Send + Sync>;

/// Timing policy middleware (direct sleep inside handle, no IO wrapping).
pub struct TimingMiddleware {
    spec: TimingSpec,
    selector: TimingSelector,
}

impl TimingMiddleware {
    pub fn new(spec: TimingSpec, selector: TimingSelector) -> Self {
        Self { spec, selector }
    }
}

/// Pure decision function: fixed → fixed_ms; uniform → min + hash(flow_id,0) % (max-min+1);
/// both are capped at the max_delay_ms gate (§2-D4: increasing a tier is not an error,
/// capping is the graceful degradation).
pub fn decide_timing(spec: &TimingSpec, flow_id: &FlowId) -> u64 {
    let raw = match spec.mode {
        TimingMode::Fixed => spec.fixed_ms,
        TimingMode::Uniform => {
            let span = (spec.max_ms - spec.min_ms + 1).max(1);
            spec.min_ms + (range_hash(flow_id, 0) % span)
        }
    };
    raw.min(spec.max_delay_ms)
}

/// Deterministic randomness source (same family as padding §2.2: FNV-1a 64 + splitmix64 finalizer).
fn range_hash(flow_id: &FlowId, frame_seq: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in flow_id.as_uuid().as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= frame_seq;
    let mut z = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[async_trait]
impl FlowMiddleware for TimingMiddleware {
    fn name(&self) -> &'static str {
        "timing"
    }

    async fn handle(&self, mut flow: Flow) -> Result<Flow> {
        let selected = {
            let ann = &flow.metadata.annotations;
            let kind = ann.get(ANN_ROUTE_KIND).map(String::as_str).unwrap_or("");
            let egress = ann.get(ANN_ROUTE_EGRESS).map(String::as_str);
            (self.selector)(kind, egress)
        };
        if selected {
            let delay = decide_timing(&self.spec, &flow.id);
            flow.metadata
                .annotations
                .insert(ANN_OBFS_TIMING.to_string(), delay.to_string());
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
        Ok(flow)
    }
}

#[cfg(test)]
mod tests {
    use rillane_core::{Flow, FlowId, FlowTarget, TargetProto};

    use super::*;

    fn spec(mode: TimingMode, mutate: impl FnOnce(&mut TimingSpec)) -> TimingSpec {
        let mut s = TimingSpec {
            mode,
            fixed_ms: 0,
            min_ms: 0,
            max_ms: 0,
            max_delay_ms: u64::MAX,
        };
        mutate(&mut s);
        s
    }

    fn flow() -> Flow {
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(tokio::io::duplex(64).0),
            metadata: Default::default(),
        }
    }

    /// §7-3: fixed passes through; uniform range + deterministic per flow_id; gate capping.
    #[test]
    fn decide_timing_range_deterministic_and_capped() {
        let id = FlowId::new();
        let fixed = spec(TimingMode::Fixed, |s| s.fixed_ms = 15);
        assert_eq!(decide_timing(&fixed, &id), 15);

        let uniform = spec(TimingMode::Uniform, |s| {
            s.min_ms = 5;
            s.max_ms = 20;
        });
        let d1 = decide_timing(&uniform, &id);
        let d2 = decide_timing(&uniform, &id);
        assert_eq!(d1, d2, "same flow_id always yields the same value");
        assert!((5..=20).contains(&d1), "range [min, max]: {d1}");

        // Gate: the whole range exceeds max_delay_ms → cap (D-4)
        let capped = spec(TimingMode::Uniform, |s| {
            s.min_ms = 90;
            s.max_ms = 100;
            s.max_delay_ms = 50;
        });
        assert!(decide_timing(&capped, &id) <= 50, "gate caps the value");
        let fixed_capped = spec(TimingMode::Fixed, |s| {
            s.fixed_ms = 80;
            s.max_delay_ms = 30;
        });
        assert_eq!(decide_timing(&fixed_capped, &id), 30);
    }

    /// §7-3: middleware handle writes the annotation + real sleep (small value
    /// still observable); when the selector does not match, neither annotation
    /// nor sleep occurs.
    #[tokio::test]
    async fn middleware_annotates_and_sleeps() {
        let mw = TimingMiddleware::new(
            spec(TimingMode::Fixed, |s| s.fixed_ms = 30),
            Box::new(|_, _| true),
        );
        let t0 = std::time::Instant::now();
        let f = mw.handle(flow()).await.unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(25),
            "should actually sleep: {elapsed:?}"
        );
        assert_eq!(
            f.metadata
                .annotations
                .get(ANN_OBFS_TIMING)
                .map(String::as_str),
            Some("30")
        );

        let mw_off = TimingMiddleware::new(
            spec(TimingMode::Fixed, |s| s.fixed_ms = 30),
            Box::new(|_, _| false),
        );
        let t0 = std::time::Instant::now();
        let f2 = mw_off.handle(flow()).await.unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(10),
            "no sleep on selector miss"
        );
        assert!(!f2.metadata.annotations.contains_key(ANN_OBFS_TIMING));
    }
}
