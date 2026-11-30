//! provider payload download lifecycle (RIL-010)
//!
//! proxy-provider (RIL-009 declaration) and rule-provider (RIL-014 declaration)
//! share the same download closed loop: **size/concurrency limits, timeout,
//! cancellation, conditional caching, exponential backoff, and failure state**. This
//! layer only handles "fetch content + publish gate"; payload semantics are injected
//! as parse by the caller (isomorphic to [`SourceSnapshotStore::refresh_with`]) —
//! a failure at **any** stage (network down / over limit / bad content) never
//! publishes a bad version: the store keeps the old snapshot as-is (RIL-008
//! semantics), the failure enters the ledger, and no network request is issued
//! within the backoff interval.
//!
//! Credential and redirect boundary (acceptance policy):
//! - Credentials in the URL (userinfo, credential-like query params) **travel only on
//!   the transport face**; every log, tracing, and error text goes through
//!   [`redact_url`] redaction;
//! - At most 10 redirects; on a cross-host redirect sensitive headers are stripped by
//!   reqwest's built-in policy, and this layer does not additionally merge the
//!   original query string into the new URL (credentials do not spread across hosts);
//! - The digest (SHA-256, same origin as the snapshot `content_hash`) **only proves
//!   content identity** — across retries/cache/publish; source trust is constrained
//!   separately by the transport (HTTPS) or the
//!   [`ProviderFetcher::set_expected_digest`] preset-digest comparison; a preset
//!   digest mismatch is treated as a terminal failure without publishing.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::{watch, Semaphore};
use tracing::{debug, warn};

use rillane_config::{SourceId, SourceObject};

use crate::fetcher::{redact_url, ConditionalGet, FetcherConfig, SubscriptionFetcher};
use crate::snapshots::{RefreshOutcome, SourceSnapshotStore};

/// provider download policy (RIL-010): payloads are smaller than subscriptions and
/// their update frequency is driven by the declared interval, so the default limits
/// are tighter than the subscription face.
#[derive(Debug, Clone)]
pub struct ProviderFetchPolicy {
    /// Per-payload byte limit (Content-Length fast reject + streaming chunk double gate)
    pub max_bytes: u64,
    /// Per-attempt timeout
    pub timeout: Duration,
    /// Retries within an attempt (transient errors; terminal errors do not retry)
    pub max_retries: u32,
    /// Initial in-attempt backoff (grows as 2^n, capped at `attempt_backoff_max`)
    pub attempt_backoff_initial: Duration,
    /// In-attempt backoff cap
    pub attempt_backoff_max: Duration,
    /// Global concurrency cap (Semaphore: the concurrently in-flight request face
    /// when multiple providers refresh in parallel)
    pub concurrency: usize,
    /// Between-refresh backoff initial: after consecutive failures, the earliest
    /// moment the next refresh may start moves back as 2^n
    pub refresh_backoff_initial: Duration,
    /// Between-refresh backoff cap
    pub refresh_backoff_max: Duration,
}

impl Default for ProviderFetchPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(20),
            max_retries: 3,
            attempt_backoff_initial: Duration::from_secs(1),
            attempt_backoff_max: Duration::from_secs(30),
            concurrency: 4,
            refresh_backoff_initial: Duration::from_secs(30),
            refresh_backoff_max: Duration::from_secs(30 * 60),
        }
    }
}

/// Backoff delay after a refresh failure: initial × 2^(consecutive failures - 1),
/// capped. Pure function for verifiability (acceptance: backoff is verifiable).
pub fn refresh_backoff_delay(policy: &ProviderFetchPolicy, fail_count: u32) -> Duration {
    let shift = fail_count.saturating_sub(1).min(20);
    policy
        .refresh_backoff_initial
        .saturating_mul(1u32 << shift)
        .min(policy.refresh_backoff_max)
}

/// Cancellation signal (the RIL-010 cancellation face): a `watch` boolean flag —
/// the sender setting true cancels in-flight downloads. A sender dropped without
/// canceling counts as "never canceled" (waiters suspend).
#[derive(Debug, Clone)]
pub struct CancelToken(watch::Receiver<bool>);

impl CancelToken {
    /// Build a cancel channel: `(sender, receiver)`
    pub fn channel() -> (watch::Sender<bool>, CancelToken) {
        let (tx, rx) = watch::channel(false);
        (tx, CancelToken(rx))
    }

    /// Whether the cancel flag is set (immediate check)
    pub fn is_canceled(&self) -> bool {
        *self.0.borrow()
    }
}

/// Wait for the cancel flag to flip; if the sender is dropped without canceling,
/// never returns.
async fn wait_canceled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            // the sender was dropped without canceling: never cancel
            std::future::pending::<()>().await;
        }
    }
}

/// provider refresh errors (the RIL-010 failure-state face). Text is always redacted
/// (URL credentials never leak); `Display` is the log-safe face.
#[derive(Debug, thiserror::Error)]
pub enum ProviderRefreshError {
    /// Failure backoff gate: less than a backoff interval since the last failure,
    /// **no network was issued**
    #[error("provider {provider} is in failure backoff, retry allowed in {retry_after_secs} seconds (last failure: {last_error:?})")]
    BackoffGate {
        provider: String,
        retry_after_secs: u64,
        last_error: Option<String>,
    },
    /// Canceled: an in-flight download was terminated by the cancel flag, no publish
    /// of any kind
    #[error("provider {provider} download was canceled")]
    Canceled { provider: String },
    /// Download-face failure (over limit / bad status / retries exhausted / digest
    /// mismatch) — the old snapshot is preserved
    #[error("provider {provider} download failed (old snapshot preserved): {reason}")]
    Fetch { provider: String, reason: String },
    /// Payload parse failure (bad content) — the old snapshot is preserved
    #[error("provider {provider} payload parse failed (old snapshot preserved): {reason}")]
    Parse { provider: String, reason: String },
}

/// Per-source failure-state ledger (the RIL-010 failure state): the consecutive
/// failure count drives between-refresh backoff; success resets it to zero. The
/// cache face holds conditional validators and the latest digest.
#[derive(Debug, Default, Clone)]
struct ProviderSourceState {
    /// Consecutive failure count (reset on success)
    fail_count: u32,
    /// Earliest moment the next network refresh may start (cleared on success)
    next_allowed_at: Option<Instant>,
    /// Last failure reason (redacted, feeds the BackoffGate text and diagnostics)
    last_error: Option<String>,
    /// Conditional cache validators (ETag/Last-Modified; on 304 the cache is reused
    /// without re-fetching)
    conditional: Option<ConditionalGet>,
    /// SHA-256 of the last successful payload (the content-identity verification face)
    last_digest: Option<String>,
}

/// provider payload downloader (RIL-010): policy + concurrency gate + per-source
/// failure ledger. Combined with [`SourceSnapshotStore`] (RIL-008, zero networking)
/// it forms the download closed loop.
pub struct ProviderFetcher {
    policy: ProviderFetchPolicy,
    fetcher: SubscriptionFetcher,
    /// Concurrency gate: payload requests in flight simultaneously ≤ policy.concurrency
    semaphore: Semaphore,
    /// Per-source failure ledger (short-critical-section std Mutex, never held
    /// across await)
    states: Mutex<BTreeMap<SourceId, ProviderSourceState>>,
    /// Preset digests (optional): an out-of-band source-trust constraint — a payload
    /// digest mismatching it is a terminal failure without publishing. A matching
    /// digest only proves "what we got is the expected content", not that the source
    /// is trusted (source trust is constrained by transport/preset-digest policy,
    /// the RIL-010 acceptance policy).
    expected_digests: BTreeMap<SourceId, String>,
}

impl ProviderFetcher {
    /// Build per policy (with its own SubscriptionFetcher: timeout/limits/backoff
    /// come from the policy face)
    pub fn new(policy: ProviderFetchPolicy) -> Self {
        let config = FetcherConfig {
            timeout: policy.timeout,
            max_retries: policy.max_retries,
            retry_interval: policy.attempt_backoff_initial,
            max_backoff: policy.attempt_backoff_max,
            max_bytes: policy.max_bytes,
            ..Default::default()
        };
        Self {
            semaphore: Semaphore::new(policy.concurrency),
            fetcher: SubscriptionFetcher::with_config(config),
            policy,
            states: Mutex::new(BTreeMap::new()),
            expected_digests: BTreeMap::new(),
        }
    }

    /// Preset digest (optional source-trust policy): from now on, a payload digest
    /// mismatching it is a terminal failure (no publish, into the failure ledger).
    /// Pass `None` to clear.
    pub fn set_expected_digest(&mut self, source: &SourceId, digest: Option<String>) {
        match digest {
            Some(d) => {
                self.expected_digests.insert(source.clone(), d);
            }
            None => {
                self.expected_digests.remove(source);
            }
        }
    }

    /// Query a source's failure-ledger snapshot: (consecutive failure count, seconds
    /// until retryable (ceiling), last failure reason)
    pub fn failure_state(&self, source: &SourceId) -> (u32, Option<u64>, Option<String>) {
        let states = self.states.lock().unwrap();
        match states.get(source) {
            None => (0, None, None),
            Some(s) => {
                let wait = s
                    .next_allowed_at
                    .map(|t| t.saturating_duration_since(Instant::now()))
                    .map(|d| d.as_secs() + u64::from(d.subsec_millis() > 0));
                (s.fail_count, wait, s.last_error.clone())
            }
        }
    }

    /// Digest of the last successful payload (the content-identity verification face;
    /// None = no successful payload yet)
    pub fn last_digest(&self, source: &SourceId) -> Option<String> {
        self.states
            .lock()
            .unwrap()
            .get(source)
            .and_then(|s| s.last_digest.clone())
    }

    /// Download a payload once (no parse/publish): backoff gate → concurrency gate →
    /// (cancelable) conditional get → preset digest comparison → ledger bookkeeping.
    /// 304 returns `not_modified` directly.
    pub async fn fetch_payload(
        &self,
        source: &SourceId,
        url: &str,
        cancel: &CancelToken,
    ) -> Result<crate::fetcher::FetchResult, ProviderRefreshError> {
        let provider = source.as_str().to_string();

        // 1) failure backoff gate: no network within the backoff interval (the
        // acceptance "failure state" face)
        {
            let states = self.states.lock().unwrap();
            if let Some(state) = states.get(source) {
                if let Some(until) = state.next_allowed_at {
                    if until > Instant::now() {
                        let wait = until.saturating_duration_since(Instant::now());
                        return Err(ProviderRefreshError::BackoffGate {
                            provider,
                            retry_after_secs: wait.as_secs() + u64::from(wait.subsec_millis() > 0),
                            last_error: state.last_error.clone(),
                        });
                    }
                }
            }
        }

        // 2) concurrency gate (cancel can interrupt queueing)
        let mut cancel_rx = cancel.0.clone();
        let permit = tokio::select! {
            _ = wait_canceled(&mut cancel_rx) => None,
            permit = self.semaphore.acquire() => permit.ok(),
        };
        // None = canceled (this layer never closes the semaphore; ok() failing can
        // only come from the cancel path)
        let Some(permit) = permit else {
            return Err(ProviderRefreshError::Canceled { provider });
        };

        // 3) conditional get (cancelable): carries the last validators; 304 = content
        // unchanged
        let conditional = {
            let states = self.states.lock().unwrap();
            states.get(source).and_then(|s| s.conditional.clone())
        };
        let mut cancel_rx = cancel.0.clone();
        let fetch_fut = self.fetcher.fetch_conditional(url, conditional.as_ref());
        let fetched = tokio::select! {
            _ = wait_canceled(&mut cancel_rx) => {
                warn!(
                    target: "rillane::subscription::provider_fetch",
                    source = %source.as_str(),
                    url = %redact_url(url),
                    "payload download was canceled"
                );
                None
            }
            fetched = fetch_fut => Some(fetched),
        };
        let result = match fetched {
            None => return Err(ProviderRefreshError::Canceled { provider }),
            // failures enter the ledger: between-refresh backoff takes effect from the
            // next refresh
            Some(Err(err)) => {
                let reason = format!("{err:#}");
                drop(permit);
                self.record_failure(source, &reason);
                return Err(ProviderRefreshError::Fetch { provider, reason });
            }
            Some(Ok(result)) => result,
        };

        // 304: content unchanged, the cache is still valid — the ledger is untouched
        // (counted as neither success nor failure); the caller treats it as Unchanged
        if result.not_modified {
            debug!(
                target: "rillane::subscription::provider_fetch",
                source = %source.as_str(),
                url = %redact_url(url),
                "payload 304 unchanged, reusing cache"
            );
            return Ok(result);
        }

        // 4) preset digest comparison (optional source-trust policy)
        if let Some(expected) = self.expected_digests.get(source) {
            if *expected != result.content_digest {
                let reason = format!(
                    "payload digest {} does not match the preset digest {expected} (content identity mismatch, publish rejected)",
                    result.content_digest
                );
                drop(permit);
                self.record_failure(source, &reason);
                return Err(ProviderRefreshError::Fetch { provider, reason });
            }
        }

        // success: reset the failure ledger, update cache and digest (no lock held
        // across await)
        {
            let mut states = self.states.lock().unwrap();
            let state = states.entry(source.clone()).or_default();
            state.fail_count = 0;
            state.next_allowed_at = None;
            state.last_error = None;
            state.conditional = Some(ConditionalGet {
                etag: result.etag.clone(),
                last_modified: result.last_modified.clone(),
            });
            state.last_digest = Some(result.content_digest.clone());
        }
        debug!(
            target: "rillane::subscription::provider_fetch",
            source = %source.as_str(),
            url = %redact_url(url),
            digest = %result.content_digest,
            "payload downloaded successfully"
        );
        drop(permit);
        Ok(result)
    }

    /// Download closed loop (the RIL-010 acceptance main path): `fetch_payload` →
    /// digest → [`SourceSnapshotStore::refresh_with`]. **A failure at any stage
    /// never publishes**: over limit / bad status / network down are rejected on the
    /// download face, bad content is rejected on the parse face — the store keeps
    /// the old snapshot as-is (RIL-008 semantics), and the failure enters the ledger,
    /// triggering between-refresh backoff.
    pub async fn refresh_payload<E>(
        &self,
        source: &SourceId,
        url: &str,
        store: &mut SourceSnapshotStore,
        cancel: &CancelToken,
        parse: impl FnOnce(&str) -> Result<Vec<SourceObject>, E>,
    ) -> Result<RefreshOutcome, ProviderRefreshError>
    where
        E: std::fmt::Display,
    {
        let provider = source.as_str().to_string();
        let fetched = self.fetch_payload(source, url, cancel).await?;

        // 304: content unchanged, nothing new at the publish layer (do not re-run
        // parse — parse should not run on an empty body either)
        if fetched.not_modified {
            return Ok(RefreshOutcome::Unchanged);
        }

        match store.refresh_with(source.clone(), &fetched.content, parse) {
            Ok(outcome) => Ok(outcome),
            Err(refresh_err) => {
                // bad content enters the failure ledger (a bad payload should not be
                // pulled repeatedly either), and the conditional cache updated by this
                // fetch is invalidated — the payload was never published, so the next
                // attempt must be a full GET; a 304 must not mask the fact that it
                // "never published successfully"
                self.record_failure(source, &refresh_err.reason);
                {
                    let mut states = self.states.lock().unwrap();
                    if let Some(state) = states.get_mut(source) {
                        state.conditional = None;
                    }
                }
                Err(ProviderRefreshError::Parse {
                    provider,
                    reason: refresh_err.reason,
                })
            }
        }
    }

    /// Failure bookkeeping: consecutive failures +1, the next allowed moment moves
    /// back by exponential backoff (capped).
    fn record_failure(&self, source: &SourceId, reason: &str) {
        let (fail_count, delay) = {
            let mut states = self.states.lock().unwrap();
            let state = states.entry(source.clone()).or_default();
            state.fail_count = state.fail_count.saturating_add(1);
            state.last_error = Some(reason.to_string());
            let delay = refresh_backoff_delay(&self.policy, state.fail_count);
            state.next_allowed_at = Some(Instant::now() + delay);
            (state.fail_count, delay)
        };
        warn!(
            target: "rillane::subscription::provider_fetch",
            source = %source.as_str(),
            fail_count = fail_count,
            backoff_secs = delay.as_secs(),
            "payload refresh failed, entering backoff"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::SourceSnapshot;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Test parse stub: content "BAD" errors; otherwise split on commas into node
    /// objects
    fn parse_stub(content: &str) -> Result<Vec<SourceObject>, String> {
        if content.trim() == "BAD" {
            return Err("stub bad payload".to_string());
        }
        let source = SourceId::new("p").unwrap();
        Ok(content
            .split(',')
            .filter(|s| !s.is_empty())
            .enumerate()
            .map(|(i, server)| SourceObject {
                id: rillane_config::ObjectId::new(
                    source.clone(),
                    rillane_config::derive_local_id(&["http", server, "80"]),
                ),
                kind: rillane_config::ObjectKind::Node,
                display_name: format!("node-{i}"),
                location: rillane_config::SourceLocation::new(
                    source.clone(),
                    format!("proxies/{i}"),
                ),
            })
            .collect())
    }

    /// Minimal HTTP/1.1 fake server: fixed response (holds before responding);
    /// returns the listen address.
    async fn serve(response: String, hold: Duration) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let response = response.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buf = [0u8; 2048];
                    let mut seen = Vec::new();
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(hold).await;
                    let _ = s.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}/payload")
    }

    fn tiny_policy() -> ProviderFetchPolicy {
        ProviderFetchPolicy {
            max_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(5),
            max_retries: 1,
            attempt_backoff_initial: Duration::from_millis(1),
            attempt_backoff_max: Duration::from_millis(10),
            concurrency: 2,
            refresh_backoff_initial: Duration::from_millis(50),
            refresh_backoff_max: Duration::from_millis(200),
        }
    }

    /// Acceptance "bad content never publishes a bad version": payload parse failure
    /// → Parse error, the old snapshot is preserved as-is; the next refresh then hits
    /// the between-refresh backoff gate (no network issued).
    #[tokio::test]
    async fn bad_content_keeps_old_snapshot_and_enters_backoff() {
        let body = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD";
        let url = serve(body.to_string(), Duration::from_millis(0)).await;

        let pf = ProviderFetcher::new(tiny_policy());
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(SourceId::new("p").unwrap(), "1.1.1.1", parse_stub)
            .unwrap();
        let before = store
            .snapshot(&SourceId::new("p").unwrap())
            .unwrap()
            .clone();

        let (_, cancel) = CancelToken::channel();
        let err = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderRefreshError::Parse { .. }), "{err}");

        let after = store.snapshot(&SourceId::new("p").unwrap()).unwrap();
        assert_eq!(
            after.content_hash, before.content_hash,
            "bad content must not publish"
        );
        assert_eq!(
            after.objects.len(),
            1,
            "the old snapshot's objects are preserved as-is"
        );

        // the failure enters the ledger: the next refresh within the backoff interval
        // is stopped by the gate (no network issued)
        let (fail_count, wait, last_err) = pf.failure_state(&SourceId::new("p").unwrap());
        assert_eq!(fail_count, 1);
        assert!(wait.is_some(), "there should be backoff headroom");
        assert!(last_err.unwrap().contains("bad payload"));
        let err2 = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err2, ProviderRefreshError::BackoffGate { .. }),
            "no network may be issued during backoff: {err2}"
        );

        // after backoff expires another attempt is allowed (the policy's backoff is
        // only 50ms); the ledger headroom is zeroed
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (_, wait2, _) = pf.failure_state(&SourceId::new("p").unwrap());
        assert!(
            matches!(wait2, None | Some(0)),
            "after backoff expires it should let through: {wait2:?}"
        );
    }

    /// Acceptance "over limit never publishes a bad version": a payload over the
    /// policy cap → terminal rejection on the download face, the old snapshot is
    /// kept.
    #[tokio::test]
    async fn oversize_rejected_and_snapshot_kept() {
        let big = "x".repeat(64);
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        );
        let url = serve(body, Duration::from_millis(0)).await;

        let policy = ProviderFetchPolicy {
            max_bytes: 32,
            ..tiny_policy()
        };
        let pf = ProviderFetcher::new(policy);
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(SourceId::new("p").unwrap(), "1.1.1.1", parse_stub)
            .unwrap();
        let before = store
            .snapshot(&SourceId::new("p").unwrap())
            .unwrap()
            .content_hash
            .clone();

        let (_, cancel) = CancelToken::channel();
        let err = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderRefreshError::Fetch { .. }), "{err}");
        assert!(
            format!("{err}").contains("subscription content too large"),
            "should be a size-cap error: {err}"
        );

        let after = store
            .snapshot(&SourceId::new("p").unwrap())
            .unwrap()
            .content_hash
            .clone();
        assert_eq!(after, before, "over limit must not publish");
    }

    /// Acceptance "network down never publishes a bad version": connection refused
    /// (retries exhausted) → Fetch error, the old snapshot is kept; the backoff gate
    /// then blocks the next network attempt.
    #[tokio::test]
    async fn network_down_never_publishes() {
        // occupy a port first, then release it → connections to that port are refused
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let pf = ProviderFetcher::new(tiny_policy());
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(SourceId::new("p").unwrap(), "1.1.1.1", parse_stub)
            .unwrap();
        let before = store
            .snapshot(&SourceId::new("p").unwrap())
            .unwrap()
            .content_hash
            .clone();

        let (_, cancel) = CancelToken::channel();
        let err = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &format!("http://{addr}/payload"),
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderRefreshError::Fetch { .. }), "{err}");

        let after = store
            .snapshot(&SourceId::new("p").unwrap())
            .unwrap()
            .content_hash
            .clone();
        assert_eq!(after, before, "network down must not publish");
        let (_, wait, _) = pf.failure_state(&SourceId::new("p").unwrap());
        assert!(
            wait.is_some(),
            "a network-down failure should enter backoff"
        );
    }

    /// Acceptance "conditional cache": the second refresh of the same source carries
    /// If-None-Match, the server replies 304 → Unchanged, and **the parser is not
    /// called again** (cache reused, no re-parse).
    #[tokio::test]
    async fn conditional_get_304_skips_parse() {
        use std::sync::Mutex as SyncMutex;
        let seen_if_none_match: Arc<SyncMutex<Vec<String>>> = Arc::new(SyncMutex::new(Vec::new()));

        // first response 200 + ETag v1; requests carrying If-None-Match get 304
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = seen_if_none_match.clone();
        tokio::spawn(async move {
            let body200 =
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Type: text/yaml\r\nContent-Length: 7\r\nConnection: close\r\n\r\na.com,b.com";
            let body304 = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let seen = seen.clone();
                let body200 = body200.to_string();
                let body304 = body304.to_string();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buf = [0u8; 4096];
                    let mut seen_bytes = Vec::new();
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        seen_bytes.extend_from_slice(&buf[..n]);
                        if seen_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&seen_bytes);
                    if let Some(inm) = text
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("if-none-match:"))
                    {
                        seen.lock()
                            .unwrap()
                            .push(inm.split(':').nth(1).unwrap_or("").trim().to_string());
                        let _ = s.write_all(body304.as_bytes()).await;
                    } else {
                        let _ = s.write_all(body200.as_bytes()).await;
                    }
                });
            }
        });
        let url = format!("http://{addr}/payload");

        let pf = ProviderFetcher::new(tiny_policy());
        let mut store = SourceSnapshotStore::new(1);

        let (_, cancel) = CancelToken::channel();
        let out = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap();
        assert!(
            matches!(out, RefreshOutcome::Published { .. }),
            "the first refresh must publish"
        );

        // second refresh: the validator is in the ledger, the server replies 304 →
        // Unchanged
        let parse_calls = Arc::new(AtomicUsize::new(0));
        let calls_for_parse = parse_calls.clone();
        let out2 = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                move |c| {
                    calls_for_parse.fetch_add(1, Ordering::SeqCst);
                    parse_stub(c)
                },
            )
            .await
            .unwrap();
        assert_eq!(
            out2,
            RefreshOutcome::Unchanged,
            "304 should be treated as nothing new"
        );
        assert_eq!(
            parse_calls.load(Ordering::SeqCst),
            0,
            "304 must not trigger a parse (cache reused)"
        );
        let seen = seen_if_none_match.lock().unwrap();
        assert_eq!(
            seen.last().map(String::as_str),
            Some("\"v1\""),
            "the If-None-Match validator should be carried"
        );
    }

    /// Acceptance "cancellation": an in-flight download is terminated by the cancel
    /// flag (fast), producing no publish.
    #[tokio::test]
    async fn cancellation_stops_inflight_download() {
        // hold 5s before responding: the cancellation must land during the hold
        let body = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD";
        let url = serve(body.to_string(), Duration::from_secs(5)).await;

        let pf = Arc::new(ProviderFetcher::new(tiny_policy()));
        let (cancel_tx, cancel) = CancelToken::channel();
        let src = SourceId::new("p").unwrap();

        // go through fetch_payload directly (no publish), verifying the cancel face
        let pf2 = pf.clone();
        let src2 = src.clone();
        let handle = tokio::spawn(async move { pf2.fetch_payload(&src2, &url, &cancel).await });

        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        cancel_tx.send(true).unwrap();
        let res = handle.await.unwrap();
        assert!(
            matches!(res, Err(ProviderRefreshError::Canceled { .. })),
            "after canceling it should be Canceled: {res:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation should take effect immediately, got {:?}",
            started.elapsed()
        );
        assert!(
            pf.last_digest(&src).is_none(),
            "cancellation must not record a success digest"
        );
    }

    /// Acceptance "concurrency cap": 8 parallel downloads with policy
    /// concurrency=2 → the server observes at most 2 in-flight requests at once.
    #[tokio::test]
    async fn concurrency_cap_respected() {
        let current = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cur, mx) = (current.clone(), max_seen.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let cur = cur.clone();
                let mx = mx.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    mx.fetch_max(now, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let mut seen = Vec::new();
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nn1,n2",
                        )
                        .await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let url = format!("http://{addr}/payload");

        let pf = Arc::new(ProviderFetcher::new(tiny_policy()));
        let (_, cancel) = CancelToken::channel();
        let src = SourceId::new("p").unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pf = pf.clone();
            let url = url.clone();
            let src = src.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(async move {
                pf.fetch_payload(&src, &url, &cancel).await
            }));
        }
        for h in handles {
            h.await
                .unwrap()
                .expect("concurrent downloads should succeed");
        }
        let max = max_seen.load(Ordering::SeqCst);
        assert!(
            max <= 2,
            "the concurrency cap of 2 must not be exceeded; the server observed a peak of {max}"
        );
    }

    /// Acceptance "preset digest": a payload digest mismatching the preset → terminal
    /// failure without publishing; a match → normal publish and the ledger records
    /// the digest.
    #[tokio::test]
    async fn preset_digest_mismatch_rejects_publish() {
        let body = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\na.com,b.com";
        let url = serve(body.to_string(), Duration::from_millis(0)).await;

        let mut pf = ProviderFetcher::new(tiny_policy());
        let mut store = SourceSnapshotStore::new(1);
        let src = SourceId::new("p").unwrap();

        // preset the digest of "some other content"
        pf.set_expected_digest(&src, Some(SourceSnapshot::hash_content(b"other")));

        let (_, cancel) = CancelToken::channel();
        let err = pf
            .refresh_payload(&src, &url, &mut store, &cancel, parse_stub)
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderRefreshError::Fetch { .. }), "{err}");
        assert!(
            format!("{err}").contains("preset digest"),
            "should be a preset digest mismatch: {err}"
        );
        assert!(
            store.snapshot(&src).is_none(),
            "a digest mismatch must not publish"
        );

        // after clearing the preset the same content can publish (waiting for the
        // failure backoff to expire first), and the ledger records the digest
        pf.set_expected_digest(&src, None);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let out = pf
            .refresh_payload(&src, &url, &mut store, &cancel, parse_stub)
            .await
            .unwrap();
        assert!(matches!(out, RefreshOutcome::Published { .. }));
        // Content-Length: 7 → the body actually read is "a.com,b"
        let expect = SourceSnapshot::hash_content(b"a.com,b");
        assert_eq!(pf.last_digest(&src), Some(expect));
    }

    /// Acceptance "backoff is verifiable": the backoff delay grows as 2^n and is
    /// capped.
    #[test]
    fn backoff_delay_grows_and_caps() {
        let policy = ProviderFetchPolicy {
            refresh_backoff_initial: Duration::from_secs(1),
            refresh_backoff_max: Duration::from_secs(60),
            ..ProviderFetchPolicy::default()
        };
        assert_eq!(refresh_backoff_delay(&policy, 1), Duration::from_secs(1));
        assert_eq!(refresh_backoff_delay(&policy, 2), Duration::from_secs(2));
        assert_eq!(refresh_backoff_delay(&policy, 3), Duration::from_secs(4));
        assert_eq!(refresh_backoff_delay(&policy, 4), Duration::from_secs(8));
        assert_eq!(
            refresh_backoff_delay(&policy, 7),
            Duration::from_secs(60),
            "capped"
        );
        assert_eq!(
            refresh_backoff_delay(&policy, 100),
            Duration::from_secs(60),
            "capped"
        );
    }

    /// No credential leaks (acceptance): failure text (including the backoff gate)
    /// contains only the redacted URL.
    #[tokio::test]
    async fn failure_messages_do_not_leak_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let pf = ProviderFetcher::new(tiny_policy());
        let mut store = SourceSnapshotStore::new(1);
        let (_, cancel) = CancelToken::channel();
        let url = format!("http://user:hunter2@{addr}/payload?token=abc123");
        let err = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        let text = format!("{err}");
        assert!(
            !text.contains("hunter2"),
            "the password must not enter error text: {text}"
        );
        assert!(
            !text.contains("abc123"),
            "the token must not enter error text: {text}"
        );

        // the backoff-gate text is redacted too
        let gate = pf
            .refresh_payload(
                &SourceId::new("p").unwrap(),
                &url,
                &mut store,
                &cancel,
                parse_stub,
            )
            .await
            .unwrap_err();
        let gate_text = format!("{gate}");
        assert!(
            matches!(gate, ProviderRefreshError::BackoffGate { .. }),
            "the second attempt should be stopped by the backoff gate: {gate_text}"
        );
        assert!(
            !gate_text.contains("hunter2"),
            "the password must not enter backoff text: {gate_text}"
        );
    }
}
