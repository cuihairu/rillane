//! Streaming availability and region detection decision surface (first code
//! delivery of RIL-145): result classification, TTL caching, job quota /
//! cancellation, auto-switch hysteresis — **OS-free** (clock injectable,
//! evidence injectable), deterministically testable on the Linux verification
//! seat.
//!
//! Boundaries (honest notes, on the same chain as the named RIL-059 gap):
//! - **The egress-dial HTTP probe executor has landed**
//!   (`rillane-platform::streaming_exec`: composes a duplex stream over the
//!   assembled `FlowOutput` of the chosen egress, sends a real HTTP/1.1 GET
//!   through the existing forward path, extracts evidence, then completes
//!   [`StreamingProbeService::complete`] for classification and caching). The
//!   EgressConnector is still a pure stream-forwarding surface (no "dial and
//!   measure" form; the RIL-059 evidence names this), so the probe is a real
//!   HTTP round-trip rather than a handshake RTT;
//! - **Real-service verification belongs to a machine batch** (real endpoints
//!   such as Netflix/Disney, region/blocking evidence extraction rules pinned
//!   against real responses); this module's classification criteria (marker
//!   hits / blocking evidence) are explicitly declared by the service registry
//!   — not a single hardcoded service name; the executor's default rules
//!   invent no evidence;
//! - Control-plane endpoints and CLI belong to a later batch (this module's
//!   snapshot surface already has display fields, exposed at runtime via
//!   `Runtime::get_streaming()`).
//!
//! Acceptance semantics:
//! - **States kept distinct**: seven explicit states — untested / running /
//!   available / restricted / unknown / failed / expired ([`StreamingStatus`]),
//!   none impersonating another;
//! - **HTTP 200 ≠ playback**: 200 with no playback marker hit and no blocking
//!   evidence = [`ProbeVerdict::Unknown`] — the classifier structurally cannot
//!   say "200 means available";
//! - **No passwords collected / no certificates installed / no unlocking
//!   promised**: the service registry holds only check endpoints and criteria
//!   markers, no credential fields whatsoever (structurally incapable of
//!   carrying account evidence);
//! - **Auto-switch explicitly enabled + hysteresis**:
//!   [`AutoSwitchPolicy::enabled`] defaults to false (gate hard-off);
//!   switching requires a confirmation streak threshold and leaving requires
//!   a failure streak threshold — and the decision is advisory only (affects
//!   new streams), asserting nothing about in-flight migrations;
//! - **Probe traffic accounted separately**: each job record carries its
//!   probe byte count independently, split from business metering (shown in
//!   separate snapshot fields).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Stable reason code: service not registered (probe scope is closed —
/// nothing outside the registry can be probed)
pub const CODE_STREAMING_SERVICE_UNKNOWN: &str = "streaming.service.unknown";
/// Stable reason code: a (service, egress) job is already running (duplicate
/// submission explicitly rejected)
pub const CODE_STREAMING_PROBE_RUNNING: &str = "streaming.probe.running";
/// Stable reason code: the concurrent job quota is full
pub const CODE_STREAMING_QUOTA_EXCEEDED: &str = "streaming.limit.quota";
/// Stable reason code: unknown job ID (explicit absence on completion /
/// cancellation reports)
pub const CODE_STREAMING_JOB_UNKNOWN: &str = "streaming.job.unknown";

/// A single streaming probe verdict (classifier output; the cache treats it as
/// the source of truth)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Available: 200 with a playback marker hit and no blocking evidence;
    /// region = the region hint disclosed by the service response (None = the
    /// response did not disclose one — no guessing)
    Available { region: Option<String> },
    /// Restricted: playback-blocking evidence present (proxy/VPN verdict,
    /// DRM, region-restriction text, 403/451)
    Restricted { reason: String },
    /// Unknown: insufficient evidence (typically 200 with neither criteria
    /// markers nor blocking evidence — HTTP 200 does not mean playback)
    Unknown,
    /// Probe failed: network/timeout/5xx — not service-side availability
    /// evidence and must not be read as restricted
    Failed { code: String },
}

/// Raw evidence reported by the executor (the classifier's only input; all
/// fields come from real responses, no inferred values)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeEvidence {
    /// HTTP status code (None = connection/timeout-level failure)
    pub http_status: Option<u16>,
    /// Playback criterion markers hit in the response (a subset of the
    /// service registry's expect_markers)
    pub markers_hit: Vec<String>,
    /// Region hint disclosed by the response (extracted by the executor per
    /// service rules — real-service rules belong to the machine batch)
    pub region_hint: Option<String>,
    /// Playback-blocking evidence (proxy/VPN verdict, DRM, region-restriction
    /// text hit)
    pub block_indicators: Vec<String>,
}

/// Result classification (the structural landing for "HTTP 200 ≠ playback")
pub fn classify(evidence: &ProbeEvidence, expect_markers: &[String]) -> ProbeVerdict {
    let Some(status) = evidence.http_status else {
        return ProbeVerdict::Failed {
            code: "streaming.exec.no_response".into(),
        };
    };
    // Blocking evidence outranks criteria: 200 + marker hit + blocking =
    // restricted (must not masquerade as available)
    if !evidence.block_indicators.is_empty() {
        return ProbeVerdict::Restricted {
            reason: evidence.block_indicators.join(","),
        };
    }
    if (403 == status || 451 == status)
        && !evidence
            .markers_hit
            .iter()
            .any(|m| expect_markers.contains(m))
    {
        return ProbeVerdict::Restricted {
            reason: format!("http_{status}"),
        };
    }
    if (500..600).contains(&status) {
        return ProbeVerdict::Failed {
            code: format!("http_{status}"),
        };
    }
    let has_playback_evidence = evidence
        .markers_hit
        .iter()
        .any(|m| expect_markers.contains(m));
    if 200 == status && has_playback_evidence {
        return ProbeVerdict::Available {
            region: evidence.region_hint.clone(),
        };
    }
    // Bare 200 (no criteria, no blocking) and all other status codes:
    // insufficient evidence means unknown, no guessing
    ProbeVerdict::Unknown
}

/// The four states from the cache's perspective (acceptance: untested /
/// running / fresh / expired kept distinct)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingStatus {
    /// Untested: no cache entry and no running job
    Untested,
    /// Running: a job is in flight (any previous result is covered by the job
    /// in the display — re-probing must not present the stale value as fresh)
    Running,
    /// Fresh verdict (within TTL)
    Fresh(ProbeVerdict),
    /// Expired: a historical verdict exists but the TTL has passed (distinct
    /// from failure — not a probe failure, just evidence aging)
    Expired,
}

/// Service registry entry (closed registry — probe scope comes only from
/// operator declaration; **no credential fields**: structurally incapable of
/// carrying account/certificate evidence)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingService {
    /// Service name (registry key)
    pub name: String,
    /// Check endpoints (HTTP GET targets through the chosen egress)
    pub check_urls: Vec<String>,
    /// Playback criterion markers (presence in the response counts as
    /// playback evidence)
    pub expect_markers: Vec<String>,
}

/// Cache entry: verdict + probe time + independently accounted probe bytes
/// (probe traffic kept separate)
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheEntry {
    verdict: ProbeVerdict,
    probed_at_ms: u64,
    probe_bytes_up: u64,
    probe_bytes_down: u64,
}

/// Running job record (cancellation and snapshot observation surface)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningJob {
    pub job_id: u64,
    pub service: String,
    pub exit: String,
}

/// Streaming probe decision service: closed service registry + (service,
/// egress) cache + job quota and cancellation. A synchronous decision surface;
/// the egress-dial executor (`rillane-platform::streaming_exec`) feeds results
/// into classification and caching via [`StreamingProbeService::complete`].
pub struct StreamingProbeService {
    services: BTreeMap<String, StreamingService>,
    results: BTreeMap<(String, String), CacheEntry>,
    running: BTreeMap<u64, RunningJob>,
    /// Concurrent job quota (acceptance: cancellation + quota; the probe byte
    /// budget belongs to the underlying ProbeService byte surface — this layer
    /// only counts jobs)
    max_active: usize,
    /// Result TTL
    ttl: Duration,
    next_job_id: AtomicU64,
    now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl StreamingProbeService {
    /// Empty service set (clock defaults to the real system clock; tests
    /// inject via [`with_now`](Self::with_now))
    pub fn new(services: Vec<StreamingService>, max_active: usize, ttl: Duration) -> Self {
        Self {
            services: services.into_iter().map(|s| (s.name.clone(), s)).collect(),
            results: BTreeMap::new(),
            running: BTreeMap::new(),
            max_active,
            ttl,
            next_job_id: AtomicU64::new(1),
            now_unix_ms: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            }),
        }
    }

    /// Inject a clock (for tests)
    pub fn with_now(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_unix_ms = now;
        self
    }

    /// Check whether a service is registered (the scope-closure face of the
    /// submission entry)
    pub fn service_registered(&self, name: &str) -> bool {
        self.services.contains_key(name)
    }

    /// Service criterion markers (for classification)
    pub fn expect_markers(&self, name: &str) -> Vec<String> {
        self.services
            .get(name)
            .map(|s| s.expect_markers.clone())
            .unwrap_or_default()
    }

    /// Service check endpoints (the executor dials in order — the first to
    /// obtain an HTTP response wins)
    pub fn check_urls(&self, name: &str) -> Vec<String> {
        self.services
            .get(name)
            .map(|s| s.check_urls.clone())
            .unwrap_or_default()
    }

    /// Submit a probe job: the service must be registered, the same
    /// (service, egress) pair must not already be running, and the concurrent
    /// quota must have room. Returns the job ID.
    pub fn submit(&mut self, service: &str, exit: &str) -> Result<u64, String> {
        if !self.service_registered(service) {
            return Err(CODE_STREAMING_SERVICE_UNKNOWN.into());
        }
        if self
            .running
            .values()
            .any(|j| j.service == service && j.exit == exit)
        {
            return Err(CODE_STREAMING_PROBE_RUNNING.into());
        }
        if self.running.len() >= self.max_active {
            return Err(CODE_STREAMING_QUOTA_EXCEEDED.into());
        }
        let job_id = self.next_job_id.fetch_add(1, Ordering::SeqCst);
        self.running.insert(
            job_id,
            RunningJob {
                job_id,
                service: service.into(),
                exit: exit.into(),
            },
        );
        Ok(job_id)
    }

    /// Executor completion report: classify + insert into the cache +
    /// independently account the probe bytes. Unknown jobs are explicitly
    /// rejected (never impersonating completion).
    pub fn complete(
        &mut self,
        job_id: u64,
        evidence: &ProbeEvidence,
        probe_bytes_up: u64,
        probe_bytes_down: u64,
    ) -> Result<ProbeVerdict, String> {
        let Some(job) = self.running.remove(&job_id) else {
            return Err(CODE_STREAMING_JOB_UNKNOWN.into());
        };
        let verdict = classify(evidence, &self.expect_markers(&job.service));
        self.results.insert(
            (job.service, job.exit),
            CacheEntry {
                verdict: verdict.clone(),
                probed_at_ms: (self.now_unix_ms)(),
                probe_bytes_up,
                probe_bytes_down,
            },
        );
        Ok(verdict)
    }

    /// Cancel a running job (acceptance: "cancellation"): the job is removed
    /// and any existing cache entry is kept as-is (cancellation is not a
    /// failure — never fabricates a Failed verdict). Unknown IDs return false.
    pub fn cancel(&mut self, job_id: u64) -> bool {
        self.running.remove(&job_id).is_some()
    }

    /// Query the current state of (service, egress): untested / running /
    /// fresh / expired are explicit. After cancellation it falls back to the
    /// existing cache state (cancellation produces no verdict).
    pub fn status(&self, service: &str, exit: &str) -> StreamingStatus {
        if self
            .running
            .values()
            .any(|j| j.service == service && j.exit == exit)
        {
            return StreamingStatus::Running;
        }
        let Some(entry) = self.results.get(&(service.to_string(), exit.to_string())) else {
            return StreamingStatus::Untested;
        };
        let age_ms = (self.now_unix_ms)().saturating_sub(entry.probed_at_ms);
        if age_ms > self.ttl.as_millis() as u64 {
            StreamingStatus::Expired
        } else {
            StreamingStatus::Fresh(entry.verdict.clone())
        }
    }

    /// Snapshot of running jobs (cancellation/observation surface)
    pub fn running_jobs(&self) -> Vec<RunningJob> {
        self.running.values().cloned().collect()
    }

    /// Independent probe-traffic accounting snapshot (acceptance: probe
    /// traffic accounted separately): (service, egress) → (uplink bytes,
    /// downlink bytes); split from business metering, never merged.
    pub fn probe_bytes(&self, service: &str, exit: &str) -> Option<(u64, u64)> {
        self.results
            .get(&(service.to_string(), exit.to_string()))
            .map(|e| (e.probe_bytes_up, e.probe_bytes_down))
    }
}

/// Auto-switch hysteresis decision (acceptance: auto-switch requires explicit
/// enabling and hysteresis)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoSwitchPolicy {
    /// Explicit enable gate: when false (the default) the decision is always
    /// Stay — auto-switching is hard-off by default
    pub enabled: bool,
    /// Switch hysteresis: N consecutive "available" confirmations before a
    /// switch is suggested
    pub confirmations_needed: u32,
    /// Leave hysteresis: M consecutive "unavailable" (restricted/unknown/
    /// failed) results before a leave is suggested
    pub failures_needed: u32,
}

/// Hysteresis suggestion (**advisory only** — influences routing choices for
/// new streams, asserting nothing about in-flight migration of existing ones)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchDecision {
    /// Keep the status quo (covers: not enabled / threshold not reached)
    Stay,
    /// Suggest switching to this egress (takes effect on new streams)
    SwitchTo(String),
}

/// Hysteresis counting state (maintained independently per egress)
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AutoSwitchState {
    consecutive_available: u32,
    consecutive_unavailable: u32,
}

impl AutoSwitchPolicy {
    /// Suggestion gate (when enabled=false, the assembly should not even read
    /// the parameters — always Stay)
    pub fn decide(&self, state: &mut AutoSwitchState, verdict: &ProbeVerdict) -> SwitchDecision {
        if !self.enabled {
            return SwitchDecision::Stay;
        }
        match verdict {
            ProbeVerdict::Available { .. } => {
                state.consecutive_available += 1;
                state.consecutive_unavailable = 0;
                if state.consecutive_available >= self.confirmations_needed {
                    SwitchDecision::SwitchTo("probe-selected".into())
                } else {
                    SwitchDecision::Stay
                }
            }
            ProbeVerdict::Restricted { .. }
            | ProbeVerdict::Unknown
            | ProbeVerdict::Failed { .. } => {
                state.consecutive_unavailable += 1;
                state.consecutive_available = 0;
                if state.consecutive_unavailable >= self.failures_needed {
                    // The leave target is chosen by the routing surface by
                    // priority — this layer only expresses "should leave"
                    SwitchDecision::SwitchTo(String::new())
                } else {
                    SwitchDecision::Stay
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(name: &str, markers: &[&str]) -> StreamingService {
        StreamingService {
            name: name.into(),
            check_urls: vec![format!("https://www.example.com/{name}")],
            expect_markers: markers.iter().map(|m| m.to_string()).collect(),
        }
    }

    fn fixed_now(ms: u64) -> (Arc<dyn Fn() -> u64 + Send + Sync>, Arc<AtomicU64>) {
        let clock = Arc::new(AtomicU64::new(ms));
        let c2 = clock.clone();
        (Arc::new(move || clock.load(Ordering::SeqCst)), c2)
    }

    fn make_service() -> StreamingProbeService {
        let mut s = StreamingProbeService::new(
            vec![
                svc("svc-a", &["playable", "player-ready"]),
                svc("svc-b", &["ok-region"]),
            ],
            2,
            Duration::from_secs(3600),
        );
        let (now, _c) = fixed_now(1_000_000);
        s = s.with_now(now);
        s
    }

    // ---- Classifier: HTTP 200 does not mean playback ----

    #[test]
    fn streaming_classifier_never_treats_bare_200_as_available() {
        let markers = vec!["playable".to_string()];
        // 200 + marker hit → available (region from the disclosed hint, no
        // guessing)
        assert_eq!(
            classify(
                &ProbeEvidence {
                    http_status: Some(200),
                    markers_hit: vec!["playable".into()],
                    region_hint: Some("us-east".into()),
                    ..Default::default()
                },
                &markers
            ),
            ProbeVerdict::Available {
                region: Some("us-east".into())
            }
        );
        // Bare 200 (no criteria, no blocking) → unknown — HTTP 200 is
        // structurally not playback
        assert_eq!(
            classify(
                &ProbeEvidence {
                    http_status: Some(200),
                    ..Default::default()
                },
                &markers
            ),
            ProbeVerdict::Unknown
        );
        // 200 + marker hit + blocking evidence → restricted (blocking
        // outranks criteria, never masquerading as available)
        assert!(matches!(
            classify(
                &ProbeEvidence {
                    http_status: Some(200),
                    markers_hit: vec!["playable".into()],
                    block_indicators: vec!["proxy_detected".into()],
                    ..Default::default()
                },
                &markers
            ),
            ProbeVerdict::Restricted { .. }
        ));
        // 403/451 with no markers → restricted (region/legal blocking); 5xx
        // → failed; no response → failed
        assert!(matches!(
            classify(
                &ProbeEvidence {
                    http_status: Some(403),
                    ..Default::default()
                },
                &markers
            ),
            ProbeVerdict::Restricted { .. }
        ));
        assert!(matches!(
            classify(
                &ProbeEvidence {
                    http_status: Some(503),
                    ..Default::default()
                },
                &markers
            ),
            ProbeVerdict::Failed { .. }
        ));
        assert!(matches!(
            classify(&ProbeEvidence::default(), &markers),
            ProbeVerdict::Failed { .. }
        ));
    }

    // ---- Job lifecycle: untested / running / fresh / expired / cancelled
    // kept distinct ----

    #[test]
    fn streaming_status_lifecycle_states_are_distinct() {
        let mut s = make_service();
        // Untested
        assert_eq!(s.status("svc-a", "exit-1"), StreamingStatus::Untested);
        // Unregistered service submission rejected (scope closed)
        assert_eq!(
            s.submit("no-such", "exit-1").unwrap_err(),
            CODE_STREAMING_SERVICE_UNKNOWN
        );
        // Submit → running
        let job = s.submit("svc-a", "exit-1").unwrap();
        assert_eq!(s.status("svc-a", "exit-1"), StreamingStatus::Running);
        // Duplicate submission of the same (service, egress) rejected
        assert_eq!(
            s.submit("svc-a", "exit-1").unwrap_err(),
            CODE_STREAMING_PROBE_RUNNING
        );
        // Complete → fresh verdict + probe bytes accounted separately
        let v = s
            .complete(
                job,
                &ProbeEvidence {
                    http_status: Some(200),
                    markers_hit: vec!["player-ready".into()],
                    region_hint: None,
                    ..Default::default()
                },
                512,
                4096,
            )
            .unwrap();
        assert_eq!(v, ProbeVerdict::Available { region: None });
        assert_eq!(
            s.status("svc-a", "exit-1"),
            StreamingStatus::Fresh(ProbeVerdict::Available { region: None })
        );
        assert_eq!(s.probe_bytes("svc-a", "exit-1"), Some((512, 4096)));
        // Unknown job report explicitly rejected
        assert_eq!(
            s.complete(job, &ProbeEvidence::default(), 0, 0)
                .unwrap_err(),
            CODE_STREAMING_JOB_UNKNOWN
        );
    }

    #[test]
    fn streaming_ttl_expiry_distinct_from_failure_and_cancel_keeps_old_result() {
        let mut s = make_service();
        let job = s.submit("svc-b", "exit-2").unwrap();
        s.complete(
            job,
            &ProbeEvidence {
                http_status: Some(200),
                markers_hit: vec!["ok-region".into()],
                region_hint: Some("jp".into()),
                ..Default::default()
            },
            100,
            800,
        )
        .unwrap();
        assert!(matches!(
            s.status("svc-b", "exit-2"),
            StreamingStatus::Fresh(_)
        ));

        // Past TTL → expired (not failure — evidence aging is its own state):
        // install a fresh injected clock and push beyond the TTL
        let (now, c) = fixed_now(1_000_000);
        s = s.with_now(now);
        c.store(1_000_000 + 3_600_000 + 1, Ordering::SeqCst);
        assert_eq!(s.status("svc-b", "exit-2"), StreamingStatus::Expired);

        // Cancellation: the job disappears, the old cache stays intact
        // (cancellation is not failure)
        let job2 = s.submit("svc-b", "exit-2").unwrap();
        assert!(s.cancel(job2));
        assert!(
            !s.cancel(job2),
            "duplicate cancellation is explicitly false"
        );
        assert_eq!(s.status("svc-b", "exit-2"), StreamingStatus::Expired);
        assert!(s.running_jobs().is_empty());
    }

    #[test]
    fn streaming_quota_gate_and_per_exit_cache_independence() {
        let mut s = make_service(); // max_active = 2
        let j1 = s.submit("svc-a", "exit-1").unwrap();
        let j2 = s.submit("svc-a", "exit-2").unwrap();
        // Quota full
        assert_eq!(
            s.submit("svc-b", "exit-3").unwrap_err(),
            CODE_STREAMING_QUOTA_EXCEEDED
        );
        // Cancellation frees quota
        assert!(s.cancel(j2));
        let j3 = s.submit("svc-b", "exit-3").unwrap();
        assert_eq!(s.running_jobs().len(), 2);

        // Same service, two egresses: caches independent (each chosen egress
        // is its own key)
        s.complete(
            j1,
            &ProbeEvidence {
                http_status: Some(200),
                markers_hit: vec!["playable".into()],
                region_hint: Some("sg".into()),
                ..Default::default()
            },
            1,
            1,
        )
        .unwrap();
        s.complete(
            j3,
            &ProbeEvidence {
                http_status: Some(403),
                ..Default::default()
            },
            1,
            1,
        )
        .unwrap();
        assert_eq!(
            s.status("svc-a", "exit-1"),
            StreamingStatus::Fresh(ProbeVerdict::Available {
                region: Some("sg".into())
            })
        );
        assert!(matches!(
            s.status("svc-b", "exit-3"),
            StreamingStatus::Fresh(ProbeVerdict::Restricted { .. })
        ));
        // Egress keys do not cross-contaminate: svc-a's exit-2 still has no
        // verdict
        assert_eq!(s.status("svc-a", "exit-2"), StreamingStatus::Untested);
    }

    // ---- Auto-switch: explicit enabling + hysteresis ----

    #[test]
    fn streaming_auto_switch_disabled_is_hard_off() {
        let mut policy = AutoSwitchPolicy {
            enabled: false,
            confirmations_needed: 1,
            failures_needed: 1,
        };
        let mut st = AutoSwitchState::default();
        // Gate hard-off: Stay no matter how good the verdict
        for _ in 0..5 {
            assert_eq!(
                policy.decide(&mut st, &ProbeVerdict::Available { region: None }),
                SwitchDecision::Stay
            );
        }
        policy.enabled = true;
        // With threshold 1 after enabling: one available suggests a switch
        assert_eq!(
            policy.decide(&mut st, &ProbeVerdict::Available { region: None }),
            SwitchDecision::SwitchTo("probe-selected".into())
        );
    }

    #[test]
    fn streaming_auto_switch_hysteresis_counts_both_directions() {
        let policy = AutoSwitchPolicy {
            enabled: true,
            confirmations_needed: 3,
            failures_needed: 2,
        };
        let mut st = AutoSwitchState::default();
        // Available ×2 is not enough (hysteresis)
        for _ in 0..2 {
            assert_eq!(
                policy.decide(&mut st, &ProbeVerdict::Available { region: None }),
                SwitchDecision::Stay
            );
        }
        // 3rd confirmation → switch suggested (effective on new streams)
        assert_eq!(
            policy.decide(&mut st, &ProbeVerdict::Available { region: None }),
            SwitchDecision::SwitchTo("probe-selected".into())
        );
        // One failure resets the confirmation streak; two more failures
        // (threshold 2) → leave suggested
        assert_eq!(
            policy.decide(&mut st, &ProbeVerdict::Failed { code: "x".into() }),
            SwitchDecision::Stay
        );
        assert_eq!(
            policy.decide(
                &mut st,
                &ProbeVerdict::Restricted {
                    reason: "geo".into()
                }
            ),
            SwitchDecision::SwitchTo(String::new()),
            "failure streak reaching the threshold → leave suggested (target chosen by the routing surface)"
        );
        // Unknown also counts toward the unavailable direction
        let mut st2 = AutoSwitchState::default();
        assert_eq!(
            policy.decide(&mut st2, &ProbeVerdict::Unknown),
            SwitchDecision::Stay
        );
    }
}
