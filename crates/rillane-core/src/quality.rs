//! Typed quality samples (RIL-026 / C25): typed samples with fields for
//! metric/source/target/count/time/validity — handshake duration, round-trip
//! time, connection failure rate, real packet loss, and throughput are
//! **distinct quantities** and no longer share one raw f32.
//!
//! Three acceptance semantics:
//! 1. **Connection failure rate is no longer named packet loss** —
//!    `ConnectionFailureRatio` is its own metric; legacy sources that recorded
//!    dial failure rate on the `packet_loss` field (e.g. mesh
//!    `LinkState::packet_loss_rate` dial-sourced data) are renamed/migrated by
//!    measurement source via [`QualitySample::migrate_legacy_loss`].
//! 2. **Unknown/expired is not zero** — a ratio sample with denominator 0 is
//!    "unknown" (stable reason code `quality.unknown`); past its validity
//!    window is "expired" (`quality.expired`); the value interface reports
//!    these explicitly and never silently returns 0.0. This type implements no
//!    `Default` — "no measurement = 0.0 = perfect" is exactly the anti-pattern
//!    being eliminated.
//! 3. **Real packet loss names the measured peer** — `PacketLossRatio` samples
//!    must carry the measured peer (`quality.peer.missing` rejects a missing
//!    one), saying which link and against whom the loss was measured.
//!
//! Wiring boundary: rillane-mesh does not depend on this crate — legacy field
//! migration happens on the consumer side (RIL-027 scenario scoring) via this
//! module's constructor/migration entry points; this module carries only the
//! contract and semantics.

/// Stable reason code: sample past its validity window (expired is not zero).
pub const CODE_QUALITY_EXPIRED: &str = "quality.expired";
/// Stable reason code: no measurement / zero denominator (unknown is not zero).
pub const CODE_QUALITY_UNKNOWN: &str = "quality.unknown";
/// Stable reason code: packet-loss sample missing a measured-peer statement.
pub const CODE_QUALITY_PEER_MISSING: &str = "quality.peer.missing";

/// Quality metric type (RIL-026). `as_str()` is the machine code, constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualityMetric {
    /// Handshake duration (milliseconds)
    HandshakeMs,
    /// Round-trip time (milliseconds)
    RttMs,
    /// Connection failure rate: dial/handshake failures / attempts — **not a
    /// packet loss rate**
    ConnectionFailureRatio,
    /// Real packet loss rate: must name the measured peer ([`QualitySample::measured_peer`])
    PacketLossRatio,
    /// Throughput (Mbps)
    ThroughputMbps,
}

impl QualityMetric {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            QualityMetric::HandshakeMs => "handshake_ms",
            QualityMetric::RttMs => "rtt_ms",
            QualityMetric::ConnectionFailureRatio => "connection_failure_ratio",
            QualityMetric::PacketLossRatio => "packet_loss_ratio",
            QualityMetric::ThroughputMbps => "throughput_mbps",
        }
    }
}

/// Sample source (RIL-026): states how a measurement was taken — semantics of
/// a same-named field vary by source (a "failure rate" sourced from dials is
/// not packet loss). `as_str()` is the machine code, constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleSource {
    /// Active probing (url-test and explicit probes)
    Probe,
    /// Dial outcome (success/failure of real connections)
    DialOutcome,
    /// Mesh link measurement (peer-cooperative basis)
    MeshLink,
    /// Explicit user/config value
    Manual,
}

impl SampleSource {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            SampleSource::Probe => "probe",
            SampleSource::DialOutcome => "dial_outcome",
            SampleSource::MeshLink => "mesh_link",
            SampleSource::Manual => "manual",
        }
    }
}

/// Sample value (RIL-026): type follows the metric; ratios carry explicit
/// numerator/denominator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleValue {
    /// Latency samples (p50/p95 millisecond aggregation)
    Latency {
        /// Median latency
        p50_ms: u32,
        /// 95th percentile latency
        p95_ms: u32,
    },
    /// Ratio samples (explicit numerator/denominator — denominator 0 = unknown,
    /// not zero)
    Ratio {
        /// Numerator (e.g. failure count / lost packet count)
        numerator: u32,
        /// Denominator (e.g. attempt count / total sent; 0 means no
        /// measurement)
        denominator: u32,
    },
    /// Throughput samples (Mbps; 0 is an explicitly measured zero throughput,
    /// not missing)
    Throughput {
        /// Throughput value
        mbps: u32,
    },
}

impl SampleValue {
    /// Ratio value: returns None for non-ratio samples or denominator 0 (no
    /// measurement) — the caller must treat None as "unknown", not zero
    pub fn ratio(&self) -> Option<f64> {
        match self {
            SampleValue::Ratio {
                numerator,
                denominator,
            } if *denominator > 0 => Some(*numerator as f64 / *denominator as f64),
            _ => None,
        }
    }
}

/// Sample status (RIL-026 acceptance "unknown/expired is not zero"): the status
/// must be checked before reading a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleStatus {
    /// Within the validity window, safe to use
    Current,
    /// Past the validity window — explicitly expired, not zero
    Expired {
        /// Milliseconds past expiry
        age_ms: u64,
    },
    /// No valid measurement (zero denominator or the sample itself is not
    /// valid) — explicitly unknown, not zero
    Unknown,
}

/// Quality sample error (RIL-026): message text may evolve, `code()` is
/// constant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QualitySampleError {
    /// Sample past its validity window
    #[error("{CODE_QUALITY_EXPIRED}: sample expired {age_ms}ms, must not be used as zero")]
    Expired {
        /// Milliseconds past expiry
        age_ms: u64,
    },
    /// No valid measurement (denominator 0 / non-ratio value read)
    #[error("{CODE_QUALITY_UNKNOWN}: sample has no valid measurement, must not be used as zero")]
    Unknown,
    /// Packet-loss sample missing a measured-peer statement
    #[error("{CODE_QUALITY_PEER_MISSING}: a packet-loss sample must state the measured peer")]
    MissingPeer,
}

impl QualitySampleError {
    /// Stable reason code (machine basis)
    pub fn code(&self) -> &'static str {
        match self {
            QualitySampleError::Expired { .. } => CODE_QUALITY_EXPIRED,
            QualitySampleError::Unknown => CODE_QUALITY_UNKNOWN,
            QualitySampleError::MissingPeer => CODE_QUALITY_PEER_MISSING,
        }
    }
}

/// Typed quality sample (RIL-026 / C25): all fields for
/// metric/source/target/count/time/validity. Construction entry points are
/// only [`QualitySample::latency`] / [`QualitySample::connection_failures`] /
/// [`QualitySample::packet_loss`] / [`QualitySample::throughput`] /
/// [`QualitySample::migrate_legacy_loss`] — `Default` is not implemented,
/// ruling out "unmeasured defaults to 0.0".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualitySample {
    metric: QualityMetric,
    source: SampleSource,
    target: String,
    measured_peer: Option<String>,
    count: u32,
    observed_at_unix_ms: u64,
    lifetime_ms: u64,
    value: SampleValue,
}

impl QualitySample {
    /// Latency samples (handshake/RTT)
    #[allow(clippy::too_many_arguments)]
    pub fn latency(
        metric: QualityMetric,
        source: SampleSource,
        target: impl Into<String>,
        p50_ms: u32,
        p95_ms: u32,
        count: u32,
        observed_at_unix_ms: u64,
        lifetime_ms: u64,
    ) -> Self {
        debug_assert!(
            matches!(metric, QualityMetric::HandshakeMs | QualityMetric::RttMs),
            "the latency constructor only accepts latency metrics"
        );
        Self {
            metric,
            source,
            target: target.into(),
            measured_peer: None,
            count,
            observed_at_unix_ms,
            lifetime_ms,
            value: SampleValue::Latency { p50_ms, p95_ms },
        }
    }

    /// Connection failure rate samples (RIL-026 acceptance: connection failure
    /// rate is no longer named packet loss) — dial/probe failure count and
    /// attempt count carried explicitly; attempts = 0 is treated as an unknown
    /// sample.
    pub fn connection_failures(
        source: SampleSource,
        target: impl Into<String>,
        failed: u32,
        attempts: u32,
        observed_at_unix_ms: u64,
        lifetime_ms: u64,
    ) -> Self {
        Self {
            metric: QualityMetric::ConnectionFailureRatio,
            source,
            target: target.into(),
            measured_peer: None,
            count: attempts,
            observed_at_unix_ms,
            lifetime_ms,
            value: SampleValue::Ratio {
                numerator: failed,
                denominator: attempts,
            },
        }
    }

    /// Real packet loss rate samples (RIL-026 acceptance: real packet loss
    /// names the measured peer) — `measured_peer` is required (returns None
    /// when empty), saying which link against whom was measured.
    pub fn packet_loss(
        measured_peer: impl Into<String>,
        target: impl Into<String>,
        lost: u32,
        total: u32,
        observed_at_unix_ms: u64,
        lifetime_ms: u64,
    ) -> Option<Self> {
        let peer = measured_peer.into();
        if peer.is_empty() {
            return None;
        }
        Some(Self {
            metric: QualityMetric::PacketLossRatio,
            source: SampleSource::MeshLink,
            target: target.into(),
            measured_peer: Some(peer),
            count: total,
            observed_at_unix_ms,
            lifetime_ms,
            value: SampleValue::Ratio {
                numerator: lost,
                denominator: total,
            },
        })
    }

    /// Throughput samples (Mbps; 0 is an explicitly measured zero throughput)
    pub fn throughput(
        source: SampleSource,
        target: impl Into<String>,
        mbps: u32,
        count: u32,
        observed_at_unix_ms: u64,
        lifetime_ms: u64,
    ) -> Self {
        Self {
            metric: QualityMetric::ThroughputMbps,
            source,
            target: target.into(),
            measured_peer: None,
            count,
            observed_at_unix_ms,
            lifetime_ms,
            value: SampleValue::Throughput { mbps },
        }
    }

    /// Migrate the current metric (RIL-026 acceptance): the legacy bare
    /// `packet_loss_rate` f32 is renamed/migrated by measurement source —
    /// dial/probe sources are a **connection failure rate** (no longer named
    /// packet loss); mesh-link sources keep the packet loss rate but **must**
    /// state the measured peer (a missing one returns
    /// [`QualitySampleError::MissingPeer`], never guessing semantics). Ratios
    /// are made explicit in ten-thousandths (denominator = 10_000); unknown
    /// sources are rejected.
    pub fn migrate_legacy_loss(
        legacy_packet_loss_rate: f32,
        measured_by: SampleSource,
        target: impl Into<String>,
        measured_peer: Option<String>,
        observed_at_unix_ms: u64,
        lifetime_ms: u64,
    ) -> Result<Self, QualitySampleError> {
        let numerator = (legacy_packet_loss_rate.clamp(0.0, 1.0) * 10_000.0).round() as u32;
        match measured_by {
            SampleSource::DialOutcome | SampleSource::Probe => Ok(Self {
                metric: QualityMetric::ConnectionFailureRatio,
                source: measured_by,
                target: target.into(),
                measured_peer: None,
                count: 10_000,
                observed_at_unix_ms,
                lifetime_ms,
                value: SampleValue::Ratio {
                    numerator,
                    denominator: 10_000,
                },
            }),
            SampleSource::MeshLink => {
                let peer = measured_peer
                    .filter(|p| !p.is_empty())
                    .ok_or(QualitySampleError::MissingPeer)?;
                Ok(Self {
                    metric: QualityMetric::PacketLossRatio,
                    source: measured_by,
                    target: target.into(),
                    measured_peer: Some(peer),
                    count: 10_000,
                    observed_at_unix_ms,
                    lifetime_ms,
                    value: SampleValue::Ratio {
                        numerator,
                        denominator: 10_000,
                    },
                })
            }
            SampleSource::Manual => Err(QualitySampleError::Unknown),
        }
    }

    /// Metric type
    pub fn metric(&self) -> QualityMetric {
        self.metric
    }

    /// Measurement source
    pub fn source(&self) -> SampleSource {
        self.source
    }

    /// Measured target
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Measured peer (required for packet-loss samples; None otherwise —
    /// absence is explicit)
    pub fn measured_peer(&self) -> Option<&str> {
        self.measured_peer.as_deref()
    }

    /// Number of samples participating
    pub fn count(&self) -> u32 {
        self.count
    }

    /// Observation time (Unix milliseconds)
    pub fn observed_at_unix_ms(&self) -> u64 {
        self.observed_at_unix_ms
    }

    /// Validity window (milliseconds, from the observation instant)
    pub fn lifetime_ms(&self) -> u64 {
        self.lifetime_ms
    }

    /// Raw sample value
    pub fn value(&self) -> &SampleValue {
        &self.value
    }

    /// Status determination (RIL-026 acceptance "unknown/expired is not zero"):
    /// past the validity window is explicit expiry; a ratio denominator of 0 is
    /// explicit unknown; neither ever appears as 0.0.
    pub fn status(&self, now_unix_ms: u64) -> SampleStatus {
        if let SampleValue::Ratio { denominator: 0, .. } = self.value {
            return SampleStatus::Unknown;
        }
        let observed = self.observed_at_unix_ms;
        if now_unix_ms < observed {
            // A backwards clock is treated as still valid (samples are not
            // discarded due to clock jitter)
            return SampleStatus::Current;
        }
        let age = now_unix_ms - observed;
        if age > self.lifetime_ms {
            SampleStatus::Expired {
                age_ms: age - self.lifetime_ms,
            }
        } else {
            SampleStatus::Current
        }
    }

    /// Ratio read (RIL-026 acceptance "not zero"): expiry/unknown report
    /// explicitly; the value is returned only within the validity window with a
    /// non-zero denominator.
    pub fn ratio_value(&self, now_unix_ms: u64) -> Result<f64, QualitySampleError> {
        match self.status(now_unix_ms) {
            SampleStatus::Expired { age_ms } => Err(QualitySampleError::Expired { age_ms }),
            SampleStatus::Unknown => Err(QualitySampleError::Unknown),
            SampleStatus::Current => self.value.ratio().ok_or(QualitySampleError::Unknown),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000;
    const LIFETIME: u64 = 30_000;

    #[test]
    fn failure_ratio_is_its_own_metric_not_loss() {
        let sample = QualitySample::connection_failures(
            SampleSource::DialOutcome,
            "node-a",
            3,
            10,
            T0,
            LIFETIME,
        );
        assert_eq!(
            sample.metric().as_str(),
            "connection_failure_ratio",
            "connection failure rate is no longer named packet loss"
        );
        assert_eq!(sample.source().as_str(), "dial_outcome");
        assert_eq!(sample.target(), "node-a");
        assert_eq!(sample.count(), 10);
        assert_eq!(sample.ratio_value(T0).unwrap(), 0.3);
    }

    #[test]
    fn unknown_and_expired_not_zero() {
        // denominator 0 (no measurement) = unknown, not 0.0
        let sample =
            QualitySample::connection_failures(SampleSource::Probe, "node-a", 0, 0, T0, LIFETIME);
        assert_eq!(sample.status(T0), SampleStatus::Unknown);
        assert_eq!(
            sample.ratio_value(T0).unwrap_err().code(),
            CODE_QUALITY_UNKNOWN
        );

        // past expiry = explicit expiry, not 0.0
        let sample =
            QualitySample::connection_failures(SampleSource::Probe, "node-a", 1, 4, T0, LIFETIME);
        assert_eq!(sample.status(T0).clone(), SampleStatus::Current);
        let late = T0 + LIFETIME + 5_000;
        match sample.status(late) {
            SampleStatus::Expired { age_ms } => assert_eq!(age_ms, 5_000),
            other => panic!("expected Expired, got {other:?}"),
        }
        assert_eq!(
            sample.ratio_value(late).unwrap_err().code(),
            CODE_QUALITY_EXPIRED
        );

        // validity boundary: exactly equal to lifetime is still valid (only age
        // > lifetime expires)
        assert_eq!(sample.status(T0 + LIFETIME), SampleStatus::Current);

        // non-ratio sample read as a ratio = unknown
        let latency = QualitySample::latency(
            QualityMetric::RttMs,
            SampleSource::Probe,
            "node-a",
            42,
            80,
            9,
            T0,
            LIFETIME,
        );
        assert_eq!(
            latency.ratio_value(T0).unwrap_err().code(),
            CODE_QUALITY_UNKNOWN
        );
        assert_eq!(
            latency.value(),
            &SampleValue::Latency {
                p50_ms: 42,
                p95_ms: 80
            }
        );
    }

    #[test]
    fn real_packet_loss_states_measured_peer() {
        // missing measured peer: construction rejects outright
        assert!(QualitySample::packet_loss("", "node-a", 1, 100, T0, LIFETIME).is_none());

        // with peer: the sample names who was measured against
        let sample =
            QualitySample::packet_loss("mesh-peer-7", "node-a", 1, 100, T0, LIFETIME).unwrap();
        assert_eq!(sample.metric().as_str(), "packet_loss_ratio");
        assert_eq!(sample.measured_peer(), Some("mesh-peer-7"));
        assert_eq!(sample.ratio_value(T0).unwrap(), 0.01);
    }

    #[test]
    fn legacy_loss_migrates_by_source() {
        // legacy packet_loss_rate from a dial source → connection failure
        // rate (renamed migration)
        let migrated = QualitySample::migrate_legacy_loss(
            0.25,
            SampleSource::DialOutcome,
            "node-a",
            None,
            T0,
            LIFETIME,
        )
        .unwrap();
        assert_eq!(
            migrated.metric().as_str(),
            "connection_failure_ratio",
            "dial failure rate migrates without being named packet loss"
        );
        assert_eq!(migrated.ratio_value(T0).unwrap(), 0.25);

        // same for probe sources
        let migrated = QualitySample::migrate_legacy_loss(
            0.1,
            SampleSource::Probe,
            "node-b",
            None,
            T0,
            LIFETIME,
        )
        .unwrap();
        assert_eq!(migrated.metric().as_str(), "connection_failure_ratio");

        // mesh-link sources keep the packet loss rate but must state the
        // measured peer
        let migrated = QualitySample::migrate_legacy_loss(
            0.02,
            SampleSource::MeshLink,
            "node-c",
            None,
            T0,
            LIFETIME,
        );
        assert_eq!(
            migrated.unwrap_err().code(),
            CODE_QUALITY_PEER_MISSING,
            "real packet loss must state the measured peer"
        );
        let migrated = QualitySample::migrate_legacy_loss(
            0.02,
            SampleSource::MeshLink,
            "node-c",
            Some("mesh-peer-3".to_string()),
            T0,
            LIFETIME,
        )
        .unwrap();
        assert_eq!(migrated.metric().as_str(), "packet_loss_ratio");
        assert_eq!(migrated.measured_peer(), Some("mesh-peer-3"));

        // out-of-bounds values clamp to [0,1]
        let migrated = QualitySample::migrate_legacy_loss(
            7.5,
            SampleSource::DialOutcome,
            "node-d",
            None,
            T0,
            LIFETIME,
        )
        .unwrap();
        assert_eq!(migrated.ratio_value(T0).unwrap(), 1.0);

        // unknown sources rejected (no semantic guessing)
        assert_eq!(
            QualitySample::migrate_legacy_loss(0.1, SampleSource::Manual, "x", None, T0, LIFETIME)
                .unwrap_err()
                .code(),
            CODE_QUALITY_UNKNOWN
        );
    }

    #[test]
    fn throughput_zero_is_explicit_measurement_not_missing() {
        // throughput 0 is an explicit measurement (distinct from "unknown");
        // status still follows the validity window
        let sample = QualitySample::throughput(SampleSource::Probe, "node-a", 0, 1, T0, LIFETIME);
        assert_eq!(sample.status(T0), SampleStatus::Current);
        assert_eq!(sample.metric().as_str(), "throughput_mbps");
        assert_eq!(sample.value(), &SampleValue::Throughput { mbps: 0 });
    }
}
