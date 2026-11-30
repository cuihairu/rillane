//! Scenario scoring and hysteresis (RIL-027): consumes RIL-026 typed quality samples, weights them
//! per scenario objective into a score, and gives a deterministic answer to "should we switch
//! egress" with hysteresis and cooldown.
//!
//! Rule boundary (acceptance criteria):
//! - **Different objective weights**: gaming (rtt/loss heavily weighted, throughput zero) and web
//!   (throughput heavily weighted) each declare their `ObjectiveWeights` — the same samples can
//!   rank differently under different objectives;
//! - **Sample freshness**: expired/unknown samples are **explicitly excluded and visible** (the
//!   report records exclusion counts), never included as zeros (same discipline as RIL-026);
//! - **No fabrication on insufficient samples**: a metric's sample count <
//!   `min_samples_per_metric` -> that metric contributes no score and its SLO verdict is `Unknown`
//!   (no fake numbers in the type system: `score: Option<f64>`, all metrics insufficient -> `None`);
//!   SLO is only met when "fresh + enough samples + within bound" all hold;
//! - **Switch threshold and cooldown**: a candidate's score must **exceed** the incumbent's by
//!   `switch_threshold` before switching is considered (hysteresis against flapping); no switch
//!   within `cooldown_ms` of the last switch (cooldown against repetition); when neither holds,
//!   `Stay` carries an explainable reason;
//! - **No effect on bound flows**: the scorer is a pure function (`&self`, no mutable state) and
//!   its decisions are for **new flows** only (bindings live in the RIL-022 `SessionPin`/ledger,
//!   which the scorer cannot reach at all — structurally excluding modification of existing
//!   flows by scoring);
//! - **Replayable rationale from the input snapshot**: the report freezes the weights and
//!   normalization reference snapshot plus per-metric contributions (which samples were used /
//!   excluded / raw values / normalized values / weights), so replaying the same snapshot yields
//!   the same report.
//!
//! Wiring boundary: the runtime assembles `ScoreInputs` from probe/dial samples per candidate and
//! applies decisions to the new-flow routing surface; RIL-021 scenario declarations
//! (game/web/general) are assembled into `ScenarioProfile` by the config layer (the kernel does
//! not depend on the config crate).

use std::fmt;

use crate::quality::{QualityMetric, QualitySample, SampleStatus, SampleValue};

/// Stable reason code: weights all zero (weighted scoring impossible)
pub const CODE_WEIGHTS_INVALID: &str = "scoring.weights.invalid";
/// Stable reason code: invalid profile parameters (negative threshold, etc.)
pub const CODE_PROFILE_INVALID: &str = "scoring.profile.invalid";

/// Objective weights (declared per scenario objective; all-zero is invalid)
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectiveWeights {
    /// Round-trip latency weight
    pub rtt_ms: f64,
    /// Real packet-loss weight
    pub packet_loss: f64,
    /// Connection-failure weight
    pub connection_failure: f64,
    /// Throughput weight
    pub throughput: f64,
}

impl ObjectiveWeights {
    /// Gaming objective: small-packet low latency first, throughput zero-weighted
    pub fn gaming() -> Self {
        Self {
            rtt_ms: 0.6,
            packet_loss: 0.3,
            connection_failure: 0.1,
            throughput: 0.0,
        }
    }

    /// Web objective: throughput first, latency second
    pub fn web() -> Self {
        Self {
            rtt_ms: 0.3,
            packet_loss: 0.0,
            connection_failure: 0.1,
            throughput: 0.6,
        }
    }

    /// Sum of weights
    pub fn total(&self) -> f64 {
        self.rtt_ms + self.packet_loss + self.connection_failure + self.throughput
    }
}

/// Normalization references (frozen into the report — half of the replay credentials)
#[derive(Debug, Clone, PartialEq)]
pub struct MetricRefs {
    /// rtt reference: rtt = ref -> normalized 1.0, 2x ref -> 0.5
    pub rtt_ref_ms: f64,
    /// Throughput reference: throughput = ref -> normalized 1.0
    pub throughput_ref_mbps: f64,
    /// Ratio reference: ratio = ref -> normalized 0.0 (higher stays 0)
    pub ratio_ref: f64,
}

impl Default for MetricRefs {
    fn default() -> Self {
        Self {
            rtt_ref_ms: 50.0,
            throughput_ref_mbps: 100.0,
            ratio_ref: 0.01,
        }
    }
}

/// SLO bounds (None = no SLO verdict for that metric)
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SloSpec {
    /// rtt p95 upper bound (milliseconds)
    pub rtt_p95_max_ms: Option<u32>,
    /// Packet-loss ratio upper bound (0..1)
    pub loss_max_ratio: Option<f64>,
    /// Connection-failure ratio upper bound (0..1)
    pub failure_max_ratio: Option<f64>,
}

/// Scenario profile (scoring and switching rules per objective; the evaluation half of the
/// RIL-021 scenario surface)
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioProfile {
    /// Scenario name (same semantics as RIL-021 ScenarioRule.name)
    pub name: String,
    /// Objective weights
    pub weights: ObjectiveWeights,
    /// Minimum samples per metric (insufficient -> no fabrication)
    pub min_samples_per_metric: u32,
    /// Normalization references
    pub refs: MetricRefs,
    /// SLO bounds
    pub slo: SloSpec,
    /// Switch threshold (candidate must exceed by this much before switching — hysteresis)
    pub switch_threshold: f64,
    /// Switch cooldown (how long after the last switch before switching again — anti-flapping)
    pub cooldown_ms: u64,
}

impl ScenarioProfile {
    /// Gaming profile (default threshold 0.05, cooldown 30s, rtt SLO 80ms)
    pub fn gaming(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            weights: ObjectiveWeights::gaming(),
            min_samples_per_metric: 3,
            refs: MetricRefs::default(),
            slo: SloSpec {
                rtt_p95_max_ms: Some(80),
                ..Default::default()
            },
            switch_threshold: 0.05,
            cooldown_ms: 30_000,
        }
    }

    /// Web profile (default threshold 0.05, cooldown 30s, no SLO bounds)
    pub fn web(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            weights: ObjectiveWeights::web(),
            min_samples_per_metric: 3,
            refs: MetricRefs::default(),
            slo: SloSpec::default(),
            switch_threshold: 0.05,
            cooldown_ms: 30_000,
        }
    }

    /// Validate the profile: weights not all zero, threshold non-negative
    pub fn validate(&self) -> Result<(), ScoreError> {
        if self.weights.total() <= 0.0 {
            return Err(ScoreError::WeightsInvalid);
        }
        if self.switch_threshold < 0.0 {
            return Err(ScoreError::ProfileInvalid);
        }
        Ok(())
    }
}

/// Scoring errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScoreError {
    /// Weights all zero (`scoring.weights.invalid`)
    WeightsInvalid,
    /// Invalid profile parameters (`scoring.profile.invalid`)
    ProfileInvalid,
}

impl ScoreError {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            ScoreError::WeightsInvalid => CODE_WEIGHTS_INVALID,
            ScoreError::ProfileInvalid => CODE_PROFILE_INVALID,
        }
    }
}

impl fmt::Display for ScoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScoreError::WeightsInvalid => f.write_str("objective weights sum to zero"),
            ScoreError::ProfileInvalid => {
                f.write_str("scenario profile invalid (negative threshold)")
            }
        }
    }
}

impl std::error::Error for ScoreError {}

/// A candidate's input snapshot (replayable material: candidate identity + sample set)
#[derive(Debug, Clone)]
pub struct ScoreInputs {
    /// Candidate identity (node name)
    pub candidate: String,
    /// The candidate's quality sample set (RIL-026 typed samples)
    pub samples: Vec<QualitySample>,
}

impl ScoreInputs {
    /// Construct an input snapshot
    pub fn new(candidate: impl Into<String>, samples: Vec<QualitySample>) -> Self {
        Self {
            candidate: candidate.into(),
            samples,
        }
    }
}

/// Per-metric contribution (the smallest unit of a replayable rationale)
#[derive(Debug, Clone, PartialEq)]
pub struct MetricContribution {
    /// Metric
    pub metric: QualityMetric,
    /// Number of samples entering the computation
    pub used_samples: u32,
    /// Explicitly excluded expired count (visible, never treated as zero)
    pub skipped_expired: u32,
    /// Explicitly excluded unknown count (ratio denominator 0, etc.)
    pub skipped_unknown: u32,
    /// Aggregated raw value (rtt p95 mean / ratio / mbps mean)
    pub raw: f64,
    /// Normalized quality [0,1]
    pub quality: f64,
    /// Weight snapshot
    pub weight: f64,
    /// Weighted contribution (quality x weight)
    pub weighted: f64,
}

/// SLO verdict
#[derive(Debug, Clone, PartialEq)]
pub enum SloVerdict {
    /// Met (fresh + enough samples + within bound, all three)
    Met {
        /// Metric
        metric: QualityMetric,
    },
    /// Violated (observed value + bound)
    Violated {
        /// Metric
        metric: QualityMetric,
        /// Observed value
        observed: f64,
        /// Bound
        bound: f64,
    },
    /// Unknown — insufficient samples never fabricate a met verdict (no fake "met" in the type
    /// system)
    Unknown {
        /// Metric
        metric: QualityMetric,
        /// Reason for unknown
        reason: SloUnknownReason,
    },
}

/// Reason an SLO verdict is unknown
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SloUnknownReason {
    /// Insufficient samples (have < need)
    InsufficientSamples {
        /// Have
        have: u32,
        /// Need
        need: u32,
    },
    /// All samples expired
    Expired,
    /// No valid measurement (denominator 0)
    NoMeasurement,
}

/// Scoring report (freezes the entire input criteria — replaying the same snapshot yields the same
/// report)
#[derive(Debug, Clone, PartialEq)]
pub struct ScoreReport {
    /// Candidate identity
    pub candidate: String,
    /// Composite score [0,1]; None = all weighted metrics insufficient — never fabricate a number
    pub score: Option<f64>,
    /// Per-metric contributions
    pub contributions: Vec<MetricContribution>,
    /// Weighted metrics with insufficient samples (contribute no score, listed explicitly)
    pub insufficient: Vec<QualityMetric>,
    /// Weight snapshot (replay credentials)
    pub weights: ObjectiveWeights,
    /// Normalization reference snapshot (replay credentials)
    pub refs: MetricRefs,
    /// SLO verdicts
    pub slo: Vec<SloVerdict>,
}

/// Stay reason (hysteresis / cooldown / unknown — all explainable)
#[derive(Debug, Clone, PartialEq)]
pub enum StayReason {
    /// In cooldown (milliseconds remaining before switching is allowed)
    Cooldown { remaining_ms: u64 },
    /// Gain below threshold (incumbent/candidate scores and threshold — hysteresis against
    /// flapping)
    BelowThreshold {
        current: f64,
        candidate: f64,
        threshold: f64,
    },
    /// Incumbent score unknown (insufficient samples — no blind switching while data is missing)
    CurrentScoreUnknown,
    /// All candidate scores unknown
    CandidateScoreUnknown,
    /// No candidates
    NoCandidates,
}

/// Switch decision (for new-flow selection only — bound flows live in the RIL-022 ledger,
/// unreachable by the scorer)
#[derive(Debug, Clone, PartialEq)]
pub enum SwitchDecision {
    /// Stay
    Stay { reason: StayReason },
    /// Switch (carries the new candidate's report — replay credentials)
    Switch {
        from: String,
        to: String,
        gain: f64,
        report: ScoreReport,
    },
}

/// Scenario scorer: a pure function (`&self`), no mutable state — decisions never affect bound
/// flows (structural boundary).
#[derive(Debug, Clone)]
pub struct ScenarioScorer {
    profile: ScenarioProfile,
}

impl ScenarioScorer {
    /// Construct the scorer (invalid profile rejected)
    pub fn new(profile: ScenarioProfile) -> Result<Self, ScoreError> {
        profile.validate()?;
        Ok(Self { profile })
    }

    /// Profile (read-only)
    pub fn profile(&self) -> &ScenarioProfile {
        &self.profile
    }

    /// Score (input snapshot -> replayable report)
    pub fn score(&self, input: &ScoreInputs, now_ms: u64) -> ScoreReport {
        let mut contributions = Vec::new();
        let mut insufficient = Vec::new();
        let mut weighted_sum = 0.0;
        let mut weight_sum = 0.0;

        let mut eval = |metric: QualityMetric, weight: f64| {
            if weight <= 0.0 {
                return;
            }
            let mut used = Vec::new();
            let (mut expired, mut unknown) = (0u32, 0u32);
            for sample in &input.samples {
                if sample.metric() != metric {
                    continue;
                }
                match sample.status(now_ms) {
                    SampleStatus::Current => used.push(sample),
                    SampleStatus::Expired { .. } => expired += 1,
                    SampleStatus::Unknown => unknown += 1,
                }
            }
            if (used.len() as u32) < self.profile.min_samples_per_metric {
                insufficient.push(metric);
                return;
            }
            let raw = aggregate(metric, &used);
            let quality = normalize(metric, raw, &self.profile.refs);
            weighted_sum += quality * weight;
            weight_sum += weight;
            contributions.push(MetricContribution {
                metric,
                used_samples: used.len() as u32,
                skipped_expired: expired,
                skipped_unknown: unknown,
                raw,
                quality,
                weight,
                weighted: quality * weight,
            });
        };

        let w = &self.profile.weights;
        eval(QualityMetric::RttMs, w.rtt_ms);
        eval(QualityMetric::PacketLossRatio, w.packet_loss);
        eval(QualityMetric::ConnectionFailureRatio, w.connection_failure);
        eval(QualityMetric::ThroughputMbps, w.throughput);

        let score = if weight_sum > 0.0 {
            Some(weighted_sum / weight_sum)
        } else {
            None
        };

        ScoreReport {
            candidate: input.candidate.clone(),
            score,
            contributions,
            insufficient,
            weights: self.profile.weights.clone(),
            refs: self.profile.refs.clone(),
            slo: self.slo_verdicts(input, now_ms),
        }
    }

    /// SLO verdicts: met only when "fresh + enough samples + within bound" all hold;
    /// insufficient / all-expired / no-measurement are explicit Unknown (no fabricated met
    /// verdicts)
    fn slo_verdicts(&self, input: &ScoreInputs, now_ms: u64) -> Vec<SloVerdict> {
        let mut verdicts = Vec::new();
        let slo = &self.profile.slo;
        let need = self.profile.min_samples_per_metric;
        let judge = |metric: QualityMetric, bound: f64, verdicts: &mut Vec<SloVerdict>| {
            let mut used = Vec::new();
            let (mut expired, mut unknown) = (0u32, 0u32);
            for sample in &input.samples {
                if sample.metric() != metric {
                    continue;
                }
                match sample.status(now_ms) {
                    SampleStatus::Current => used.push(sample),
                    SampleStatus::Expired { .. } => expired += 1,
                    SampleStatus::Unknown => unknown += 1,
                }
            }
            if (used.len() as u32) < need {
                let reason = if expired > 0 && used.is_empty() {
                    SloUnknownReason::Expired
                } else if unknown > 0 && used.is_empty() {
                    SloUnknownReason::NoMeasurement
                } else {
                    SloUnknownReason::InsufficientSamples {
                        have: used.len() as u32,
                        need,
                    }
                };
                verdicts.push(SloVerdict::Unknown { metric, reason });
                return;
            }
            let observed = aggregate(metric, &used);
            if observed <= bound {
                verdicts.push(SloVerdict::Met { metric });
            } else {
                verdicts.push(SloVerdict::Violated {
                    metric,
                    observed,
                    bound,
                });
            }
        };
        if let Some(max) = slo.rtt_p95_max_ms {
            judge(QualityMetric::RttMs, max as f64, &mut verdicts);
        }
        if let Some(max) = slo.loss_max_ratio {
            judge(QualityMetric::PacketLossRatio, max, &mut verdicts);
        }
        if let Some(max) = slo.failure_max_ratio {
            judge(QualityMetric::ConnectionFailureRatio, max, &mut verdicts);
        }
        verdicts
    }

    /// Switch decision: switch only when the candidate score exceeds the incumbent by the
    /// threshold (hysteresis) and cooldown has elapsed; an unknown score or no candidates always
    /// stays with a reason. Pure function — no bound flow appears among the inputs (structural
    /// boundary: only new-flow selection is affected).
    pub fn prefer(
        &self,
        current: &str,
        current_input: &ScoreInputs,
        candidates: &[ScoreInputs],
        last_switch_ms: Option<u64>,
        now_ms: u64,
    ) -> SwitchDecision {
        let current_report = self.score(current_input, now_ms);
        let Some(current_score) = current_report.score else {
            return SwitchDecision::Stay {
                reason: StayReason::CurrentScoreUnknown,
            };
        };
        if candidates.is_empty() {
            return SwitchDecision::Stay {
                reason: StayReason::NoCandidates,
            };
        }

        // Pick the best candidate by score (unknown-score candidates excluded — no blind switching)
        let mut best: Option<(&ScoreInputs, ScoreReport)> = None;
        for candidate in candidates {
            if candidate.candidate == current {
                continue;
            }
            let report = self.score(candidate, now_ms);
            let Some(score) = report.score else {
                continue;
            };
            if best
                .as_ref()
                .map(|(_, r)| r.score.expect("verified Some") < score)
                .unwrap_or(true)
            {
                best = Some((candidate, report));
            }
        }
        let Some((candidate, report)) = best else {
            return SwitchDecision::Stay {
                reason: StayReason::CandidateScoreUnknown,
            };
        };

        let gain = report.score.expect("verified Some") - current_score;
        if gain < self.profile.switch_threshold {
            return SwitchDecision::Stay {
                reason: StayReason::BelowThreshold {
                    current: current_score,
                    candidate: report.score.expect("verified Some"),
                    threshold: self.profile.switch_threshold,
                },
            };
        }
        if let Some(last) = last_switch_ms {
            if now_ms >= last {
                let elapsed = now_ms - last;
                if elapsed < self.profile.cooldown_ms {
                    return SwitchDecision::Stay {
                        reason: StayReason::Cooldown {
                            remaining_ms: self.profile.cooldown_ms - elapsed,
                        },
                    };
                }
            }
        }
        SwitchDecision::Switch {
            from: current.to_string(),
            to: candidate.candidate.clone(),
            gain,
            report,
        }
    }
}

/// Metric aggregate raw value: latency takes the p95 mean; ratios merge numerators and
/// denominators (a correct aggregation basis — no mean-over-small-samples distortion); throughput
/// takes the mean
fn aggregate(metric: QualityMetric, samples: &[&QualitySample]) -> f64 {
    match metric {
        QualityMetric::RttMs | QualityMetric::HandshakeMs => {
            let sum: u64 = samples
                .iter()
                .filter_map(|s| match s.value() {
                    SampleValue::Latency { p95_ms, .. } => Some(*p95_ms as u64),
                    _ => None,
                })
                .sum();
            sum as f64 / samples.len() as f64
        }
        QualityMetric::PacketLossRatio | QualityMetric::ConnectionFailureRatio => {
            let mut num = 0u64;
            let mut den = 0u64;
            for s in samples {
                if let SampleValue::Ratio {
                    numerator,
                    denominator,
                } = s.value()
                {
                    num += *numerator as u64;
                    den += *denominator as u64;
                }
            }
            if den == 0 {
                0.0
            } else {
                num as f64 / den as f64
            }
        }
        QualityMetric::ThroughputMbps => {
            let sum: u64 = samples
                .iter()
                .filter_map(|s| match s.value() {
                    SampleValue::Throughput { mbps } => Some(*mbps as u64),
                    _ => None,
                })
                .sum();
            sum as f64 / samples.len() as f64
        }
    }
}

/// Normalize to [0,1]: latency ref/raw (lower is better); throughput raw/ref; ratios 1-raw/ref
fn normalize(metric: QualityMetric, raw: f64, refs: &MetricRefs) -> f64 {
    match metric {
        QualityMetric::RttMs | QualityMetric::HandshakeMs => {
            if raw <= 0.0 {
                1.0
            } else {
                (refs.rtt_ref_ms / raw).clamp(0.0, 1.0)
            }
        }
        QualityMetric::ThroughputMbps => {
            if refs.throughput_ref_mbps <= 0.0 {
                0.0
            } else {
                (raw / refs.throughput_ref_mbps).clamp(0.0, 1.0)
            }
        }
        QualityMetric::PacketLossRatio | QualityMetric::ConnectionFailureRatio => {
            if refs.ratio_ref <= 0.0 {
                0.0
            } else {
                (1.0 - raw / refs.ratio_ref).clamp(0.0, 1.0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality::SampleSource;

    const T0: u64 = 1_000_000;
    const LIFE: u64 = 30_000;

    fn rtt_sample(target: &str, p95: u32, observed: u64) -> QualitySample {
        QualitySample::latency(
            QualityMetric::RttMs,
            SampleSource::Probe,
            target,
            p95 / 2,
            p95,
            5,
            observed,
            LIFE,
        )
    }

    fn throughput_sample(target: &str, mbps: u32, observed: u64) -> QualitySample {
        QualitySample::throughput(SampleSource::Probe, target, mbps, 3, observed, LIFE)
    }

    /// Different objective weights: with the same sample set, gaming and web profiles rank in
    /// opposite order
    #[test]
    fn different_objectives_rank_same_inputs_differently() {
        let scorer = |profile| ScenarioScorer::new(profile).expect("valid profile");
        let gaming = scorer(ScenarioProfile::gaming("game"));
        let web = scorer(ScenarioProfile::web("web"));

        // A: low latency, low throughput (gaming-friendly); B: high latency, high throughput
        // (web-friendly)
        let a = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 40, T0),
                rtt_sample("node-a", 40, T0),
                rtt_sample("node-a", 40, T0),
                throughput_sample("node-a", 20, T0),
                throughput_sample("node-a", 20, T0),
                throughput_sample("node-a", 20, T0),
            ],
        );
        let b = ScoreInputs::new(
            "node-b",
            vec![
                rtt_sample("node-b", 120, T0),
                rtt_sample("node-b", 120, T0),
                rtt_sample("node-b", 120, T0),
                throughput_sample("node-b", 200, T0),
                throughput_sample("node-b", 200, T0),
                throughput_sample("node-b", 200, T0),
            ],
        );

        let ra = gaming.score(&a, T0);
        let rb = gaming.score(&b, T0);
        let (sa, sb) = (ra.score.expect("A scorable"), rb.score.expect("B scorable"));
        assert!(
            sa > sb,
            "under gaming, A({sa}) should beat B({sb}) — low latency weighted heavily"
        );

        let ra = web.score(&a, T0);
        let rb = web.score(&b, T0);
        let (sa, sb) = (ra.score.expect("A scorable"), rb.score.expect("B scorable"));
        assert!(
            sb > sa,
            "under web, B({sb}) should beat A({sa}) — throughput weighted heavily"
        );
    }

    /// Replayable from input snapshot: two scorings of the same snapshot yield field-for-field
    /// identical reports (weights/references frozen)
    #[test]
    fn report_is_replayable_from_snapshot() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        let input = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 40, T0),
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 50, T0),
            ],
        );
        let r1 = scorer.score(&input, T0);
        let r2 = scorer.score(&input, T0);
        assert_eq!(
            r1, r2,
            "replaying the same snapshot must yield the same report"
        );
        assert_eq!(
            r1.weights,
            ObjectiveWeights::gaming(),
            "weights frozen into report"
        );
        assert_eq!(
            r1.refs,
            MetricRefs::default(),
            "references frozen into report"
        );
        // Contributions are individually checkable: rtt p95 mean 50 -> normalized 50/50=1.0
        let c = &r1.contributions[0];
        assert_eq!(c.metric, QualityMetric::RttMs);
        assert_eq!(c.used_samples, 3);
        assert_eq!(c.raw, 50.0);
        assert_eq!(c.quality, 1.0);
        assert_eq!(r1.score, Some(1.0));
    }

    /// Sample freshness: expired samples are explicitly excluded and visible (skipped_expired),
    /// never treated as zero
    #[test]
    fn expired_samples_excluded_and_visible() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        let input = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 40, T0),
                rtt_sample("node-a", 40, T0),
                rtt_sample("node-a", 40, T0),
                // Expired sample (observed 31000ms ago, lifetime 30000ms)
                rtt_sample("node-a", 999_999, T0 - LIFE - 1000),
            ],
        );
        let report = scorer.score(&input, T0);
        let c = &report.contributions[0];
        assert_eq!(c.used_samples, 3);
        assert_eq!(c.skipped_expired, 1, "expired exclusion visible");
        assert_eq!(c.skipped_unknown, 0);
        assert_eq!(
            c.raw, 40.0,
            "expired samples must not skew the mean (neither zero nor bad)"
        );
    }

    /// No fabrication on insufficient samples: all weighted metrics insufficient -> score None (no
    /// fake numbers); metrics listed in insufficient; SLO Unknown{InsufficientSamples}
    #[test]
    fn insufficient_samples_never_fabricate_score_or_slo() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        let input = ScoreInputs::new(
            "node-a",
            vec![rtt_sample("node-a", 40, T0), rtt_sample("node-a", 40, T0)],
        );
        let report = scorer.score(&input, T0);
        assert_eq!(
            report.score, None,
            "insufficient data must not fabricate a score"
        );
        // Gaming weights give loss/failure non-zero values, and they have no samples either -> also
        // listed as insufficient
        assert_eq!(
            report.insufficient,
            vec![
                QualityMetric::RttMs,
                QualityMetric::PacketLossRatio,
                QualityMetric::ConnectionFailureRatio
            ]
        );
        assert!(report.contributions.is_empty());
        assert_eq!(
            report.slo,
            vec![SloVerdict::Unknown {
                metric: QualityMetric::RttMs,
                reason: SloUnknownReason::InsufficientSamples { have: 2, need: 3 },
            }],
            "insufficient samples must not fabricate an SLO met verdict"
        );
    }

    /// Explicit three-state SLO: enough fresh samples within bound -> Met; beyond bound ->
    /// Violated with the observed value; all expired -> Unknown{Expired}; denominator 0 ->
    /// Unknown{NoMeasurement}
    #[test]
    fn slo_verdicts_are_explicit() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");

        let met = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 70, T0),
                rtt_sample("node-a", 80, T0),
            ],
        );
        assert_eq!(
            scorer.score(&met, T0).slo,
            vec![SloVerdict::Met {
                metric: QualityMetric::RttMs
            }]
        );

        let violated = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 100, T0),
                rtt_sample("node-a", 100, T0),
                rtt_sample("node-a", 100, T0),
            ],
        );
        assert_eq!(
            scorer.score(&violated, T0).slo,
            vec![SloVerdict::Violated {
                metric: QualityMetric::RttMs,
                observed: 100.0,
                bound: 80.0,
            }]
        );

        let expired = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 40, T0 - LIFE * 2),
                rtt_sample("node-a", 40, T0 - LIFE * 2),
                rtt_sample("node-a", 40, T0 - LIFE * 2),
            ],
        );
        assert_eq!(
            scorer.score(&expired, T0).slo,
            vec![SloVerdict::Unknown {
                metric: QualityMetric::RttMs,
                reason: SloUnknownReason::Expired,
            }]
        );

        // Three failure-ratio samples with denominator 0 (count sufficient but no valid
        // measurement -> Unknown status)
        let zero_den = || {
            QualitySample::connection_failures(SampleSource::DialOutcome, "node-a", 1, 0, T0, LIFE)
        };
        let input = ScoreInputs::new("node-a", vec![zero_den(), zero_den(), zero_den()]);
        // Denominator 0 -> all Unknown status -> NoMeasurement (the web profile has no SLO bounds
        // by default; only a failure bound is declared -> this is the only verdict)
        let mut profile = ScenarioProfile::web("probe");
        profile.slo.failure_max_ratio = Some(0.01);
        let scorer = ScenarioScorer::new(profile).expect("valid profile");
        assert_eq!(
            scorer.score(&input, T0).slo,
            vec![SloVerdict::Unknown {
                metric: QualityMetric::ConnectionFailureRatio,
                reason: SloUnknownReason::NoMeasurement,
            }]
        );
    }

    /// Hysteresis: candidate gain below threshold -> Stay{BelowThreshold}; above threshold and
    /// cooldown elapsed -> Switch
    #[test]
    fn switch_requires_threshold_hysteresis() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        // Incumbent p95 60 -> normalized 50/60 ~= 0.833
        let strong = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 60, T0),
            ],
        );
        // Nearby candidate: p95 58 -> 50/58 ~= 0.862, gain 0.029 < 0.05 (within hysteresis band)
        let near = ScoreInputs::new(
            "node-b",
            vec![
                rtt_sample("node-b", 58, T0),
                rtt_sample("node-b", 58, T0),
                rtt_sample("node-b", 58, T0),
            ],
        );
        // Far better candidate: p95 20 -> normalized 1.0, gain ~= 0.167 > 0.05
        let far = ScoreInputs::new(
            "node-c",
            vec![
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
            ],
        );

        match scorer.prefer("node-a", &strong, &[near], None, T0) {
            SwitchDecision::Stay {
                reason: StayReason::BelowThreshold { threshold, .. },
            } => assert_eq!(threshold, 0.05),
            other => panic!("nearby candidate should stay: {other:?}"),
        }
        match scorer.prefer("node-a", &strong, std::slice::from_ref(&far), None, T0) {
            SwitchDecision::Switch { from, to, gain, .. } => {
                assert_eq!(from, "node-a");
                assert_eq!(to, "node-c");
                assert!(gain >= 0.05);
            }
            other => panic!("far better candidate should switch: {other:?}"),
        }
    }

    /// Cooldown: above threshold but within cooldown -> Stay{Cooldown} (anti-flapping); after
    /// cooldown -> Switch
    #[test]
    fn cooldown_blocks_flapping() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        // Incumbent p95 60 (normalized ~=0.833); candidate p95 20 (normalized 1.0, gain ~=0.167
        // above threshold)
        let strong = ScoreInputs::new(
            "node-a",
            vec![
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 60, T0),
                rtt_sample("node-a", 60, T0),
            ],
        );
        let far = ScoreInputs::new(
            "node-c",
            vec![
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
            ],
        );
        let last_switch = T0 - 1_000; // switched 1s ago (cooldown 30s)

        match scorer.prefer("node-a", &strong, &[far], Some(last_switch), T0) {
            SwitchDecision::Stay {
                reason: StayReason::Cooldown { remaining_ms },
            } => assert_eq!(remaining_ms, 29_000),
            other => panic!("within cooldown should stay: {other:?}"),
        }

        // After cooldown: same inputs -> Switch
        let far = ScoreInputs::new(
            "node-c",
            vec![
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
                rtt_sample("node-c", 20, T0),
            ],
        );
        match scorer.prefer("node-a", &strong, &[far], Some(last_switch), T0 + 29_000) {
            SwitchDecision::Switch { to, .. } => assert_eq!(to, "node-c"),
            other => panic!("after cooldown should switch: {other:?}"),
        }
    }

    /// Unknown scores never switch blindly: incumbent unknown / all candidates unknown -> Stay; no
    /// bound flow appears among the inputs (structural boundary: decisions are for new flows
    /// only), and the pure function returns identical results across calls
    #[test]
    fn unknown_scores_stay_and_decision_is_pure() {
        let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
        let thin = ScoreInputs::new(
            "node-a",
            vec![rtt_sample("node-a", 40, T0), rtt_sample("node-a", 40, T0)],
        );
        let rich = ScoreInputs::new(
            "node-b",
            vec![
                rtt_sample("node-b", 20, T0),
                rtt_sample("node-b", 20, T0),
                rtt_sample("node-b", 20, T0),
            ],
        );

        match scorer.prefer("node-a", &thin, std::slice::from_ref(&rich), None, T0) {
            SwitchDecision::Stay {
                reason: StayReason::CurrentScoreUnknown,
            } => {}
            other => panic!("unknown incumbent should stay: {other:?}"),
        }
        match scorer.prefer("node-a", &rich, &[thin], None, T0) {
            SwitchDecision::Stay {
                reason: StayReason::CandidateScoreUnknown,
            } => {}
            other => panic!("all candidates unknown should stay: {other:?}"),
        }
        match scorer.prefer("node-a", &rich, &[], None, T0) {
            SwitchDecision::Stay {
                reason: StayReason::NoCandidates,
            } => {}
            other => panic!("no candidates should stay: {other:?}"),
        }

        // Pure function: same inputs give the same decision twice (no mutable state — no bound
        // surface is affected)
        let d1 = scorer.prefer("node-a", &rich, std::slice::from_ref(&rich), None, T0);
        let d2 = scorer.prefer(
            "node-a",
            &rich.clone(),
            std::slice::from_ref(&rich),
            None,
            T0,
        );
        assert_eq!(d1, d2);
    }

    /// Invalid profiles rejected: all-zero weights / negative threshold (stable codes)
    #[test]
    fn invalid_profile_rejected() {
        let zero = ScenarioProfile {
            name: "bad".into(),
            weights: ObjectiveWeights {
                rtt_ms: 0.0,
                packet_loss: 0.0,
                connection_failure: 0.0,
                throughput: 0.0,
            },
            ..ScenarioProfile::gaming("bad")
        };
        let err = ScenarioScorer::new(zero).expect_err("all-zero weights must be rejected");
        assert_eq!(err.code(), CODE_WEIGHTS_INVALID);

        let negative = ScenarioProfile {
            switch_threshold: -0.1,
            ..ScenarioProfile::gaming("bad")
        };
        let err = ScenarioScorer::new(negative).expect_err("negative threshold must be rejected");
        assert_eq!(err.code(), CODE_PROFILE_INVALID);
    }
}
