//! Padding policy engine and middleware (obfuscation-middleware.md §2)
//!
//! Policy/execution separation (§2.1 ruling): `PaddingMiddleware` only produces the
//! `rillane.obfs.padding` annotation (§1.4 contract) and never touches `io` — padding is
//! applied by the frame-execution side (M3, MeshEnvelope pad/strip). Engine is a pure
//! deterministic function (§2.2): range random source = hash(flow_id, frame_seq), no RNG —
//! tests are reproducible without a seed config option.

use anyhow::Result;
use async_trait::async_trait;
use rillane_core::{Flow, FlowId, FlowMiddleware, PaddingMode, PaddingSpec};

/// Annotation keys (§1.4 contract): carrier writes routing context, middleware reads only;
/// `rillane.obfs.padding` is written by this middleware and read by the frame-execution side.
pub const ANN_ROUTE_KIND: &str = "rillane.route.kind";
pub const ANN_ROUTE_EGRESS: &str = "rillane.route.egress";
pub const ANN_OBFS_PADDING: &str = "rillane.obfs.padding";

/// Skip reasons (engine subset of §5 skipped_total closed tags): OverheadCap = E10
/// (len' exceeds the §2.6 cap, policy layer gives up); TooLarge covers both fixed len>target
/// and bucket beyond the largest bucket — the target shape cannot fit the current frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PadSkipReason {
    OverheadCap,
    TooLarge,
}

/// Padding decision (§7.1 policy engine output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PadDecision {
    /// Pad pad_len (>0) bytes up to padded_len
    Pad { padded_len: usize, pad_len: usize },
    /// No padding needed (exactly on a bucket / exactly target / range roll ≤ len) — not counted
    InPlace,
    /// Give up padding + reason (counted in skipped_total)
    Skip { reason: PadSkipReason },
}

/// Policy engine (§2.2 table + §2.6 cap): given a spec and frame length, produce the padding decision.
/// Pure function — the same (spec, len, flow_id, frame_seq) always yields the same result; the
/// overhead cap is judged at the policy layer (§2.6); the execution side just follows the decision
/// without re-judging.
pub fn decide_padding(
    spec: &PaddingSpec,
    len: usize,
    flow_id: &FlowId,
    frame_seq: u64,
) -> PadDecision {
    let candidate = match spec.mode {
        PaddingMode::Fixed => {
            if len > spec.target {
                return PadDecision::Skip {
                    reason: PadSkipReason::TooLarge,
                };
            }
            if len == spec.target {
                return PadDecision::InPlace;
            }
            spec.target
        }
        PaddingMode::Bucket => match spec.buckets.iter().find(|&&b| b >= len) {
            // Strictly ascending buckets is guaranteed by config validate (§3.3-4)
            None => {
                return PadDecision::Skip {
                    reason: PadSkipReason::TooLarge,
                }
            }
            Some(&b) if b == len => return PadDecision::InPlace,
            Some(&b) => b,
        },
        PaddingMode::Range => {
            // min ≤ max guaranteed by config validate; but to defend against validation bypass /
            // future paths with `max < min` (underflow + `% 0` panic), harden first: span at least 1,
            // deterministic roll (§2.2). If max < min, fall back to fixed min (no over-cap padding).
            let (lo, hi) = if spec.max >= spec.min {
                (spec.min, spec.max)
            } else {
                (spec.min, spec.min)
            };
            let span = (hi - lo + 1).max(1) as u64;
            let roll = lo + (range_hash(flow_id, frame_seq) % span) as usize;
            roll.max(len)
        }
    };
    // §2.6: if len' > max(len*(1+ratio), min), do not pad (E10) — min enters the lower bound,
    // range padding up to min never violates; at r=0 all give up except a roll exactly equal to min
    let cap = f64::max(
        len as f64 * (1.0 + spec.max_overhead_ratio as f64),
        spec.min as f64,
    );
    if candidate as f64 > cap {
        return PadDecision::Skip {
            reason: PadSkipReason::OverheadCap,
        };
    }
    if candidate == len {
        // Only reachable in range mode (roll ≤ len: result is the original length)
        return PadDecision::InPlace;
    }
    PadDecision::Pad {
        padded_len: candidate,
        pad_len: candidate - len,
    }
}

/// Deterministic random source (§2.2): FNV-1a 64 over flow_id bytes, mixed with frame_seq and
/// finished with splitmix64 — different frames of the same flow take different values, RNG-free
/// throughout, cross-platform deterministic.
fn range_hash(flow_id: &FlowId, frame_seq: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a offset basis
    for byte in flow_id.as_uuid().as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3); // FNV-1a prime
    }
    h ^= frame_seq;
    // splitmix64 finalizer: decorrelate outputs of adjacent inputs (increasing seq)
    let mut z = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Padding policy middleware (§2.1 policy side): judges via the solidified selector closure whether
/// this flow is padded; on hit, serializes the spec into the `rillane.obfs.padding` annotation
/// (§1.4), never touching io. The selector closure is solidified and passed in from the runtime
/// side from `ApplyTo` (§3.2 table row 2 — this crate does not depend on rillane-config/runtime;
/// match inputs are §1.4 annotation value string forms).
pub type PadSelector = Box<dyn Fn(&str, Option<&str>) -> bool + Send + Sync>;

pub struct PaddingMiddleware {
    spec: PaddingSpec,
    selector: PadSelector,
}

impl PaddingMiddleware {
    pub fn new(spec: PaddingSpec, selector: PadSelector) -> Self {
        Self { spec, selector }
    }
}

#[async_trait]
impl FlowMiddleware for PaddingMiddleware {
    fn name(&self) -> &'static str {
        "padding"
    }

    async fn handle(&self, mut flow: Flow) -> Result<Flow> {
        // Read-only carrier annotations (§1.4 one-way: never touch rillane.route.* keys)
        let selected = {
            let ann = &flow.metadata.annotations;
            let kind = ann.get(ANN_ROUTE_KIND).map(String::as_str).unwrap_or("");
            let egress = ann.get(ANN_ROUTE_EGRESS).map(String::as_str);
            (self.selector)(kind, egress)
        };
        if selected {
            let json = serde_json::to_string(&self.spec)?;
            flow.metadata
                .annotations
                .insert(ANN_OBFS_PADDING.to_string(), json);
        }
        Ok(flow)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rillane_core::{FlowId, FlowTarget, PaddingMode, PaddingSpec, TargetProto};

    use super::*;

    fn spec(mode: PaddingMode, mutate: impl FnOnce(&mut PaddingSpec)) -> PaddingSpec {
        let mut s = PaddingSpec {
            mode,
            target: 512,
            buckets: vec![256, 512, 1024],
            min: 512,
            max: 1400,
            max_overhead_ratio: 0.5,
        };
        mutate(&mut s);
        s
    }

    /// §2.2 fixed row: len<target pads to target; len>target not padded (too_large);
    /// len==target needs no padding. (min=0 aligns with config default — the cap formula's min term is inert)
    #[test]
    fn fixed_mode_three_way() {
        let s = spec(PaddingMode::Fixed, |s| s.min = 0);
        let id = FlowId::new();
        // len=400: cap = max(400*1.5, 0) = 600 ≥ 512 → Pad
        assert_eq!(
            decide_padding(&s, 400, &id, 0),
            PadDecision::Pad {
                padded_len: 512,
                pad_len: 112
            }
        );
        assert_eq!(
            decide_padding(&s, 600, &id, 0),
            PadDecision::Skip {
                reason: PadSkipReason::TooLarge
            }
        );
        assert_eq!(decide_padding(&s, 512, &id, 0), PadDecision::InPlace);
    }

    /// §2.2 bucket row: exactly on a bucket → no padding; in a bucket gap → nearest upper bound;
    /// beyond the largest bucket → no padding.
    #[test]
    fn bucket_mode_alignment() {
        let s = spec(PaddingMode::Bucket, |s| {
            s.min = 0;
            s.max_overhead_ratio = 1.0;
        });
        let id = FlowId::new();
        assert_eq!(decide_padding(&s, 256, &id, 0), PadDecision::InPlace);
        // len=300 → nearest upper-bound bucket 512 (cap = 300*2 = 600 ≥ 512)
        assert_eq!(
            decide_padding(&s, 300, &id, 0),
            PadDecision::Pad {
                padded_len: 512,
                pad_len: 212
            }
        );
        // len=700 → 1024 (cap = 700*2 = 1400 ≥ 1024)
        assert_eq!(
            decide_padding(&s, 700, &id, 0),
            PadDecision::Pad {
                padded_len: 1024,
                pad_len: 324
            }
        );
        assert_eq!(
            decide_padding(&s, 1025, &id, 0),
            PadDecision::Skip {
                reason: PadSkipReason::TooLarge
            }
        );
    }

    /// §2.2 range row: result lands in [max(len,min), max]; reproducible for the same (flow,seq);
    /// different frame seqs take different values (diverse under a wide span).
    #[test]
    fn range_mode_deterministic_and_bounded() {
        let s = spec(PaddingMode::Range, |s| s.max_overhead_ratio = 100.0);
        let id = FlowId::new();
        for seq in 0..50u64 {
            match decide_padding(&s, 60, &id, seq) {
                PadDecision::Pad { padded_len, .. } => {
                    assert!(
                        (512..=1400).contains(&padded_len),
                        "roll out of bounds: {padded_len}"
                    );
                }
                other => panic!("r=100 should not give up: seq={seq} → {other:?}"),
            }
        }
        // Determinism: same (flow, seq) called twice yields the same result
        assert_eq!(
            decide_padding(&s, 60, &id, 7),
            decide_padding(&s, 60, &id, 7)
        );
        // Frame seq effective: 50 frames produce at least 10 distinct lengths (constant length is a signature, §2.2)
        let distinct: std::collections::HashSet<usize> = (0..50u64)
            .map(|seq| match decide_padding(&s, 60, &id, seq) {
                PadDecision::Pad { padded_len, .. } => padded_len,
                other => panic!("r=100 should not give up: {other:?}"),
            })
            .collect();
        assert!(
            distinct.len() >= 10,
            "rolls lack diversity: {} kinds",
            distinct.len()
        );

        // Roll ≤ len: result is the original length (InPlace, not counted) — min < len scenario
        let low = spec(PaddingMode::Range, |s| {
            s.min = 100;
            s.max = 200;
        });
        let big_len = 300;
        let mut outcomes = std::collections::HashSet::new();
        for seq in 0..50u64 {
            outcomes.insert(decide_padding(&low, big_len, &id, seq));
        }
        assert_eq!(
            outcomes,
            std::collections::HashSet::from([PadDecision::InPlace]),
            "when len > max the roll is always < len → InPlace"
        );
    }

    /// P2 deep-review regression (2026-11-03): range mode `max < min` (bypassing config validate
    /// or a future path) must not underflow the span (`% 0` panic). After hardening it falls back
    /// to fixed min; the deterministic roll does not panic.
    #[test]
    fn range_mode_max_below_min_does_not_panic() {
        let s = spec(PaddingMode::Range, |s| {
            s.min = 1400;
            s.max = 512; // max < min (invalid input)
            s.max_overhead_ratio = 100.0;
        });
        let id = FlowId::new();
        for seq in 0..20u64 {
            // No panic; fallback to fixed min → roll ≥ min=1400.
            match decide_padding(&s, 60, &id, seq) {
                PadDecision::Pad { padded_len, .. } => {
                    assert!(padded_len >= 1400, "fallback should be ≥ min: {padded_len}");
                }
                other => panic!("r=100 should not give up: seq={seq} → {other:?}"),
            }
        }
        // Determinism preserved
        assert_eq!(
            decide_padding(&s, 60, &id, 5),
            decide_padding(&s, 60, &id, 5)
        );
    }

    /// §2.6 overhead cap: small packet aligned to a large bucket gives up (E10) + at ratio=0 all
    /// give up except a roll exactly equal to min (the point of min in the cap formula).
    #[test]
    fn overhead_cap_guards_small_packets() {
        // 60B aligned to the 256 bucket, r=0.5 min=0 → cap = 90 < 256 → give up
        let s = spec(PaddingMode::Bucket, |s| s.min = 0);
        let id = FlowId::new();
        assert_eq!(
            decide_padding(&s, 60, &id, 0),
            PadDecision::Skip {
                reason: PadSkipReason::OverheadCap
            }
        );
        // fixed likewise: 511 → 512, r=0 min=0 → cap = 511 < 512 → give up
        let s = spec(PaddingMode::Fixed, |s| {
            s.min = 0;
            s.max_overhead_ratio = 0.0;
        });
        assert_eq!(
            decide_padding(&s, 511, &id, 0),
            PadDecision::Skip {
                reason: PadSkipReason::OverheadCap
            }
        );
        // range: min=512 max=1400 r=0.3, len=1000 → cap = max(1300, 512) = 1300;
        // rolls ∈ (1000,1300] pad, >1300 give up, ≤1000 result is the original length (InPlace) —
        // both pad and give-up sides must appear within 200 frames (probabilistic argument under
        // roll determinism: see §2.2)
        let s = spec(PaddingMode::Range, |s| s.max_overhead_ratio = 0.3);
        let mut saw_pad = false;
        let mut saw_skip = false;
        for seq in 0..200u64 {
            match decide_padding(&s, 1000, &id, seq) {
                PadDecision::Pad { padded_len, .. } => {
                    assert!(padded_len <= 1300, "padding over cap: {padded_len}");
                    saw_pad = true;
                }
                PadDecision::Skip {
                    reason: PadSkipReason::OverheadCap,
                } => saw_skip = true,
                // In range mode candidate = roll.max(len) ≥ len, never TooLarge
                // (TooLarge only reachable in fixed/bucket when len exceeds the target shape)
                PadDecision::Skip {
                    reason: PadSkipReason::TooLarge,
                } => panic!("range mode must not produce TooLarge"),
                PadDecision::InPlace => {}
            }
        }
        assert!(
            saw_pad && saw_skip,
            "both sides of the cap boundary should appear (pad={saw_pad} skip={saw_skip})"
        );
    }

    /// §2.1/§1.4: selector hit → writes the `rillane.obfs.padding` annotation (JSON-restorable),
    /// carrier keys and tags untouched; no hit → annotation absent (zero side effects).
    #[tokio::test]
    async fn middleware_writes_annotation_on_selector_hit() {
        let spec = spec(PaddingMode::Fixed, |_| {});
        let mw = PaddingMiddleware::new(
            spec.clone(),
            Box::new(|kind, egress| kind == "chain" && egress == Some("hk-1")),
        );

        let flow = |kind: Option<&str>, egress: Option<&str>| Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(tokio::io::duplex(64).1),
            metadata: rillane_core::FlowMetadata {
                tags: vec!["t".to_string()],
                annotations: BTreeMap::from([
                    ("rillane.chain.path".to_string(), "[\"hk-1\"]".to_string()),
                    (
                        ANN_ROUTE_KIND.to_string(),
                        kind.unwrap_or_default().to_string(),
                    ),
                    (
                        ANN_ROUTE_EGRESS.to_string(),
                        egress.unwrap_or_default().to_string(),
                    ),
                ]),
            },
        };

        // Hit: annotation written and JSON round-trips == spec; carrier key untouched
        let out = mw
            .handle(flow(Some("chain"), Some("hk-1")))
            .await
            .expect("handle should succeed");
        let json = out
            .metadata
            .annotations
            .get(ANN_OBFS_PADDING)
            .expect("hit should write rillane.obfs.padding");
        assert_eq!(serde_json::from_str::<PaddingSpec>(json).unwrap(), spec);
        assert_eq!(
            out.metadata
                .annotations
                .get("rillane.chain.path")
                .map(String::as_str),
            Some("[\"hk-1\"]"),
            "must not touch the carrier key"
        );
        assert_eq!(out.metadata.tags, ["t".to_string()]);

        // No hit (egress mismatch): annotation absent
        let out = mw
            .handle(flow(Some("chain"), Some("jp-1")))
            .await
            .expect("handle should succeed");
        assert!(!out.metadata.annotations.contains_key(ANN_OBFS_PADDING));

        // Annotation missing (carrier not injected, the pre-M1 reality): empty kind string does not match → absent
        let out = mw
            .handle(flow(None, None))
            .await
            .expect("handle should succeed");
        assert!(!out.metadata.annotations.contains_key(ANN_OBFS_PADDING));
    }
}
