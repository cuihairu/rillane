//! Streaming probe executor (RIL-145 egress-dialed HTTP probe executor):
//! sends an HTTP GET over the "selected egress" to a service's check
//! endpoint, extracts evidence, accounts probe bytes separately, and reports
//! to the decision layer ([`rillane_core::streaming::StreamingProbeService::complete`]).
//!
//! Division of labor with the decision layer (`rillane_core::streaming`):
//! the decision layer is the OS-free classification/cache/quota surface;
//! this module is the I/O execution surface. **The dial surface is injected**
//! ([`StreamingProbeDial`]), making this executor's HTTP/1.1 mechanics and
//! evidence extraction deterministically testable in this seat (injected
//! fake dials, no network, no platform privileges).
//!
//! Boundaries (honest notes, same lineage as the decision-layer module
//! docs):
//! - **Dial semantics belong to the injected surface**: `EgressConnector`
//!   today is a pure flow-forwarding surface (no "dial and measure" shape,
//!   per named RIL-059 evidence), and connectors interpret `flow.target`
//!   differently (cloudflared is a fixed edge that ignores the target; tailcat
//!   uses port only; socks5/direct use host+port). The real dial surface
//!   (composing a duplex stream through `FlowOutput` and riding the existing
//!   forward path) is injected at runtime assembly; this module assumes no
//!   connector semantics.
//! - **Region/block evidence rules land per machine batch**: region
//!   extraction and block-text rules for real services (Netflix/Disney etc.)
//!   are pinned against real responses; this module provides
//!   [`DefaultEvidenceRules`] (region=None, block=[] — no invented block
//!   evidence), and real rules are injected via
//!   [`StreamingEvidenceRules`].
//! - Check traffic is accounted separately: probe bytes accumulate inside
//!   [`StreamingProbeExecutor::probe`] and land via the decision layer's
//!   `probe_bytes_up/down`, never merged into business accounting.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use rillane_core::streaming::{ProbeEvidence, ProbeVerdict, StreamingProbeService};
use rillane_core::{
    BoxedIo, Flow, FlowId, FlowMetadata, FlowOutput, FlowTarget, RouteDecision, RoutePath,
    RouteType, TargetProto,
};

/// Dial surface: dial an HTTP endpoint over the "selected egress", returning
/// a byte stream writable with HTTP.
///
/// Semantics are up to the implementation (a connector composing a stream
/// via `FlowOutput`/`EgressConnector`, or a local direct connection); this
/// executor only assumes the returned stream is already the two-way byte
/// stream to the check endpoint, and writes HTTP/1.1 directly on it.
#[async_trait]
pub trait StreamingProbeDial: Send + Sync {
    /// Dial `host:port` via `exit` (the assembled egress node name).
    /// Failure = transport-layer dial failure (the executor uses it to move
    /// on to the next check endpoint or judge Failed).
    async fn dial(&self, exit: &str, host: &str, port: u16) -> Result<BoxedIo, String>;
}

/// Region/block evidence extraction rules (per service rules; real-service
/// rules land per machine batch).
pub trait StreamingEvidenceRules: Send + Sync {
    /// Extract (region_hint, block_indicators) from response headers/body.
    /// The caller is responsible for the structural substring matching of
    /// markers_hit (expect_markers subset).
    fn region_and_blocks(&self, headers: &str, body: &str) -> (Option<String>, Vec<String>);
}

/// Default rules: no invented region hints or block evidence (region=None,
/// block=[]). Before real-service rules land, classification can only come
/// from HTTP status and criterion markers (Available/Unknown/Failed/
/// 403|451→Restricted).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultEvidenceRules;

impl StreamingEvidenceRules for DefaultEvidenceRules {
    fn region_and_blocks(&self, _headers: &str, _body: &str) -> (Option<String>, Vec<String>) {
        (None, Vec::new())
    }
}

/// Real dial surface: compose a duplex stream through the "assembled
/// egress"'s [`FlowOutput`] and ride the existing forward path (same
/// precedent as [`rillane_core::probe_via_output`]); the dial returns the
/// client-side byte stream — the executor writes HTTP/1.1 directly on it.
///
/// The egress table is an **assembly-time snapshot** (cloned by
/// `RuntimeBuilder::build` after `flow_outputs` is built; same policy as the
/// url-test probe handler, no Arc/RwLock hot sync). Dial success does not
/// mean the egress connection succeeded: an egress-side connection failure
/// surfaces as a peer EOF via the forward task, and the executor treats it
/// as "no response bytes -> next check endpoint" (no fabricated conclusions).
pub struct OutputStreamingDial {
    /// exit name (assembled egress node name) -> egress forwarding surface
    outputs: HashMap<String, Arc<dyn FlowOutput>>,
}

impl OutputStreamingDial {
    /// Egress table snapshot (`HashMap<String, Arc<dyn FlowOutput>>`, keys =
    /// egress node names)
    pub fn new(outputs: HashMap<String, Arc<dyn FlowOutput>>) -> Self {
        Self { outputs }
    }
}

#[async_trait]
impl StreamingProbeDial for OutputStreamingDial {
    async fn dial(&self, exit: &str, host: &str, port: u16) -> Result<BoxedIo, String> {
        let output = self
            .outputs
            .get(exit)
            .cloned()
            .ok_or_else(|| format!("egress not assembled: {exit}"))?;
        let (client, server) = tokio::io::duplex(16 * 1024);
        let flow = Flow {
            id: FlowId::default(),
            target: FlowTarget {
                host: host.to_string(),
                port,
                proto: TargetProto::Tcp,
            },
            io: Box::new(server),
            metadata: FlowMetadata::default(),
        };
        let decision = RouteDecision {
            path: RoutePath::Direct {
                node: exit.to_string(),
            },
            reason: Some("streaming probe".to_string()),
            route_type: RouteType::Standard,
        };
        // Forwarding runs in a detached task: dial returns immediately, and
        // an egress-side failure surfaces via EOF (the executor moves to the
        // next endpoint / judges Failed on zero response bytes, without
        // blocking the dial surface)
        tokio::spawn(async move {
            let _ = output.forward(decision, flow).await;
        });
        Ok(Box::new(client))
    }
}

/// Streaming probe executor: submit -> dial GET to each check endpoint in
/// turn -> extract evidence -> complete. Check traffic accounted separately.
pub struct StreamingProbeExecutor {
    service: Arc<Mutex<StreamingProbeService>>,
    dial: Arc<dyn StreamingProbeDial>,
    rules: Arc<dyn StreamingEvidenceRules>,
    /// End-to-end timeout (dial + HTTP round trip)
    timeout: Duration,
    /// Response body read cap (truncation stops further reads, and the body
    /// is parsed as already read — guards against memory amplification)
    max_body: usize,
}

impl StreamingProbeExecutor {
    pub fn new(
        service: Arc<Mutex<StreamingProbeService>>,
        dial: Arc<dyn StreamingProbeDial>,
        rules: Arc<dyn StreamingEvidenceRules>,
        timeout: Duration,
    ) -> Self {
        Self {
            service,
            dial,
            rules,
            timeout,
            max_body: 256 * 1024,
        }
    }

    /// Decision service access (control-plane status/running_jobs/probe_bytes
    /// queries go through this).
    pub fn service(&self) -> &Mutex<StreamingProbeService> {
        &self.service
    }

    /// Run one (service, exit) probe: submit -> dial GET -> extract
    /// evidence -> complete. Returns the classification verdict.
    ///
    /// - Service unregistered / same (service, exit) in flight / quota full
    ///   -> submit returns a named refusal;
    /// - All endpoints fail at the transport layer -> complete with
    ///   `http_status=None` evidence (-> [`ProbeVerdict::Failed`], not a
    ///   cancellation);
    /// - Timeout -> likewise completes with `http_status=None` (failure, no
    ///   fabricated conclusion);
    /// - Service has no check endpoint -> cancel and return a named error
    ///   (a config defect, not a probe conclusion).
    pub async fn probe(&self, service: &str, exit: &str) -> Result<ProbeVerdict, String> {
        let job_id = self.service.lock().await.submit(service, exit)?;
        let check_urls = self.service.lock().await.check_urls(service);
        let expect_markers = self.service.lock().await.expect_markers(service);
        if check_urls.is_empty() {
            self.service.lock().await.cancel(job_id);
            return Err(format!(
                "service {service} has no check endpoint (check_urls is empty)"
            ));
        }

        let outcome = tokio::time::timeout(
            self.timeout,
            self.run_probe(exit, &check_urls, &expect_markers),
        )
        .await;

        let (evidence, up, down) = match outcome {
            Err(_) => (
                ProbeEvidence {
                    http_status: None,
                    ..ProbeEvidence::default()
                },
                0,
                0,
            ),
            Ok(Ok(x)) => x,
            Ok(Err(e)) => {
                // Config/internal error: cancel (no Failed verdict is
                // produced), surface explicitly
                self.service.lock().await.cancel(job_id);
                return Err(e);
            }
        };
        self.service
            .lock()
            .await
            .complete(job_id, &evidence, up, down)
    }

    /// Cancel a running job (verifying "cancel"; via the decision layer,
    /// cancellation is not failure)
    pub async fn cancel(&self, job_id: u64) -> bool {
        self.service.lock().await.cancel(job_id)
    }

    /// Per-endpoint probing: the first endpoint that yields an HTTP response
    /// (parseable status line) is authoritative; all endpoints failing at
    /// the transport layer -> http_status=None (Failed). Probe bytes are
    /// accumulated in full.
    async fn run_probe(
        &self,
        exit: &str,
        check_urls: &[String],
        expect_markers: &[String],
    ) -> Result<(ProbeEvidence, u64, u64), String> {
        let mut up_total = 0u64;
        let mut down_total = 0u64;
        for url in check_urls {
            let (host, port, path) = parse_check_url(url)?;
            let mut stream = match self.dial.dial(exit, &host, port).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("streaming probe dial failed {exit} → {host}:{port}: {e}");
                    continue;
                }
            };
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rillane-streaming-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            );
            if let Err(e) = stream.write_all(req.as_bytes()).await {
                tracing::warn!("streaming probe request write failed {exit} → {url}: {e}");
                continue;
            }
            up_total += req.len() as u64;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        down_total += n as u64;
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() >= self.max_body {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "streaming probe response read interrupted {exit} → {url}: {e}"
                        );
                        break;
                    }
                }
            }
            if buf.is_empty() {
                // No response bytes at all: transport-layer failure, move to
                // the next endpoint
                continue;
            }
            let (status, headers, body) = parse_http_response(&buf);
            let (region, blocks) = self.rules.region_and_blocks(&headers, &body);
            let markers_hit: Vec<String> = expect_markers
                .iter()
                .filter(|m| response_contains(&buf, m))
                .cloned()
                .collect();
            return Ok((
                ProbeEvidence {
                    http_status: status,
                    markers_hit,
                    region_hint: region,
                    block_indicators: blocks,
                },
                up_total,
                down_total,
            ));
        }
        // All endpoints failed at the transport layer -> connection/timeout
        // layer failure evidence (decision layer judges Failed)
        Ok((
            ProbeEvidence {
                http_status: None,
                ..ProbeEvidence::default()
            },
            up_total,
            down_total,
        ))
    }
}

/// Check endpoint parsing: `http(s)://host[:port]/path` -> (host, port,
/// path). Default ports https=443 / http=80; path defaults to "/". IPv6
/// hosts require brackets `[::1]:443`. http/https only.
fn parse_check_url(url: &str) -> Result<(String, u16, String), String> {
    let (rest, default_port) = match url.strip_prefix("https://") {
        Some(r) => (r, 443u16),
        None => match url.strip_prefix("http://") {
            Some(r) => (r, 80u16),
            None => {
                return Err(format!(
                    "only http/https check endpoints are supported: {url}"
                ))
            }
        },
    };
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6 brackets
        match rest.find(']') {
            Some(end) => {
                let host = &rest[..end];
                let tail = &rest[end + 1..];
                let port = if let Some(p) = tail.strip_prefix(':') {
                    p.parse::<u16>().map_err(|_| format!("invalid port: {p}"))?
                } else {
                    default_port
                };
                (host, port)
            }
            None => return Err(format!("IPv6 host brackets not closed: {url}")),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                let port = p.parse::<u16>().map_err(|_| format!("invalid port: {p}"))?;
                (h, port)
            }
            _ => (host_port, default_port),
        }
    };
    if host.is_empty() {
        return Err(format!("check endpoint host is empty: {url}"));
    }
    if path.is_empty() {
        return Err(format!("check endpoint path is empty: {url}"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

/// HTTP/1.1 response parsing: status line + header block + body (split at
/// `\r\n\r\n`). An unparseable status code (truncated response) -> None
/// (the caller treats it as a transport-layer failure).
fn parse_http_response(buf: &[u8]) -> (Option<u16>, String, String) {
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match sep {
        Some(i) => (
            String::from_utf8_lossy(&buf[..i]).into_owned(),
            String::from_utf8_lossy(&buf[i + 4..]).into_owned(),
        ),
        None => (String::from_utf8_lossy(buf).into_owned(), String::new()),
    };
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok());
    (status, head, body)
}

/// Criterion marker hit: substring matching (case-insensitive) — the
/// decision layer's "expect_markers subset" semantics; body and headers are
/// checked together (a playback criterion may land in either).
fn response_contains(buf: &[u8], marker: &str) -> bool {
    if marker.is_empty() {
        return false;
    }
    let needle = marker.to_ascii_lowercase();
    let hay = buf.to_ascii_lowercase();
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::streaming::{StreamingService, StreamingStatus};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Scripted fake dial: dispatches preset responses / hangs / errors per
    /// exit + host
    struct FakeDial {
        /// exit -> host:port -> script
        responses: std::collections::HashMap<(String, String), Scripted>,
        calls: std::sync::Mutex<Vec<(String, String, u16)>>,
    }

    enum Scripted {
        Respond(Vec<u8>),
        /// The dial returns a stream that never produces data and never EOFs
        /// (read blocks until timeout)
        Hang,
        Fail(String),
    }

    impl FakeDial {
        fn new() -> Self {
            Self {
                responses: std::collections::HashMap::new(),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn set(&mut self, exit: &str, host: &str, port: u16, script: Scripted) {
            self.responses
                .insert((exit.to_string(), format!("{host}:{port}")), script);
        }
        fn set_ok(&mut self, exit: &str, host: &str, port: u16, bytes: Vec<u8>) {
            self.set(exit, host, port, Scripted::Respond(bytes));
        }
        fn set_err(&mut self, exit: &str, host: &str, port: u16, e: &str) {
            self.set(exit, host, port, Scripted::Fail(e.to_string()));
        }
    }

    #[async_trait]
    impl StreamingProbeDial for FakeDial {
        async fn dial(&self, exit: &str, host: &str, port: u16) -> Result<BoxedIo, String> {
            self.calls
                .lock()
                .unwrap()
                .push((exit.to_string(), host.to_string(), port));
            let key = (exit.to_string(), format!("{host}:{port}"));
            match self.responses.get(&key) {
                Some(Scripted::Respond(bytes)) => {
                    let (a, b) = tokio::io::duplex(16 * 1024);
                    let bytes = bytes.clone();
                    tokio::spawn(async move {
                        use tokio::io::AsyncWriteExt;
                        let mut b = b;
                        let _ = b.write_all(&bytes).await;
                        let _ = b.shutdown().await;
                    });
                    Ok(Box::new(a))
                }
                Some(Scripted::Hang) => {
                    let (a, b) = tokio::io::duplex(16 * 1024);
                    // Hold b without writing or closing: the peer's read
                    // blocks until timeout
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        drop(b);
                    });
                    Ok(Box::new(a))
                }
                Some(Scripted::Fail(e)) => Err(e.clone()),
                None => Err(format!("no preset response: {exit} → {host}:{port}")),
            }
        }
    }

    /// Fixed rules: region/block come from the preset
    struct FixedRules {
        region: Option<String>,
        blocks: Vec<String>,
    }
    impl StreamingEvidenceRules for FixedRules {
        fn region_and_blocks(&self, _h: &str, _b: &str) -> (Option<String>, Vec<String>) {
            (self.region.clone(), self.blocks.clone())
        }
    }

    fn fixed_now(ms: u64) -> (Arc<dyn Fn() -> u64 + Send + Sync>, Arc<AtomicU64>) {
        let c = Arc::new(AtomicU64::new(ms));
        let c2 = c.clone();
        (Arc::new(move || c2.load(Ordering::SeqCst)), c)
    }

    fn service(name: &str, urls: &[&str], markers: &[&str]) -> StreamingService {
        StreamingService {
            name: name.to_string(),
            check_urls: urls.iter().map(|s| s.to_string()).collect(),
            expect_markers: markers.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn make_executor(
        dial: Arc<dyn StreamingProbeDial>,
        rules: Arc<dyn StreamingEvidenceRules>,
    ) -> (
        Arc<StreamingProbeExecutor>,
        Arc<Mutex<StreamingProbeService>>,
    ) {
        let svc = Arc::new(Mutex::new(
            StreamingProbeService::new(
                vec![
                    service("svc-a", &["https://example.com/a"], &["playable", "ready"]),
                    service("svc-b", &["https://example.com/b"], &["ok-region"]),
                ],
                2,
                Duration::from_secs(3600),
            )
            .with_now(fixed_now(1_000_000).0),
        ));
        let exec = Arc::new(StreamingProbeExecutor::new(
            svc.clone(),
            dial,
            rules,
            Duration::from_secs(5),
        ));
        (exec, svc)
    }

    #[test]
    fn parses_check_url_shapes() {
        assert_eq!(
            parse_check_url("https://example.com/foo").unwrap(),
            ("example.com".to_string(), 443, "/foo".to_string())
        );
        assert_eq!(
            parse_check_url("http://example.com:8080").unwrap(),
            ("example.com".to_string(), 8080, "/".to_string())
        );
        assert_eq!(
            parse_check_url("https://[2001:db8::1]:8443/x").unwrap(),
            ("2001:db8::1".to_string(), 8443, "/x".to_string())
        );
        assert!(
            parse_check_url("ftp://x/y").is_err(),
            "non-http/https is rejected"
        );
        assert!(
            parse_check_url("https:///path").is_err(),
            "empty host is rejected"
        );
    }

    #[test]
    fn parses_http_response_status_and_split() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello playable";
        let (status, head, body) = parse_http_response(buf);
        assert_eq!(status, Some(200));
        assert!(head.contains("Content-Type"));
        assert_eq!(body, "hello playable");
        // Truncated: no status line -> None
        let (status2, _, _) = parse_http_response(b"garbage");
        assert_eq!(status2, None);
    }

    #[test]
    fn marker_match_is_case_insensitive_substring() {
        assert!(response_contains(b"<p>PLAYABLE</p>", "playable"));
        assert!(!response_contains(b"<p>blocked</p>", "playable"));
        assert!(!response_contains(b"anything", ""));
    }

    /// Available path: 200 + criterion marker hit + no block -> Available{region}
    #[tokio::test]
    async fn probe_available_with_marker_and_region() {
        let mut dial = FakeDial::new();
        dial.set_ok(
            "edge-1",
            "example.com",
            443,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>playable</html>".to_vec(),
        );
        let (exec, _svc) = make_executor(
            Arc::new(dial),
            Arc::new(FixedRules {
                region: Some("us".into()),
                blocks: vec![],
            }),
        );
        let verdict = exec
            .probe("svc-a", "edge-1")
            .await
            .expect("probe should be available");
        assert_eq!(
            verdict,
            ProbeVerdict::Available {
                region: Some("us".into())
            }
        );
        // Bytes are accounted separately
        let bytes = exec.service().lock().await.probe_bytes("svc-a", "edge-1");
        assert!(bytes.is_some(), "probe bytes should be accounted");
        let (up, down) = bytes.unwrap();
        assert!(up > 0, "request bytes should be counted {up}");
        assert!(down > 0, "response bytes should be counted {down}");
    }

    /// HTTP 200 does not equal playable: a bare 200 with no marker and no
    /// block -> Unknown
    #[tokio::test]
    async fn probe_bare_200_is_unknown_not_available() {
        let mut dial = FakeDial::new();
        dial.set_ok(
            "edge-1",
            "example.com",
            443,
            b"HTTP/1.1 200 OK\r\n\r\n<html>no marker</html>".to_vec(),
        );
        let (exec, _svc) = make_executor(Arc::new(dial), Arc::new(DefaultEvidenceRules));
        let verdict = exec
            .probe("svc-a", "edge-1")
            .await
            .expect("probe should complete");
        assert_eq!(
            verdict,
            ProbeVerdict::Unknown,
            "a bare 200 must not be judged available"
        );
    }

    /// 403 with no marker -> Restricted (decision-layer status surface)
    #[tokio::test]
    async fn probe_403_is_restricted() {
        let mut dial = FakeDial::new();
        dial.set_ok(
            "edge-1",
            "example.com",
            443,
            b"HTTP/1.1 403 Forbidden\r\n\r\naccess denied".to_vec(),
        );
        let (exec, _svc) = make_executor(Arc::new(dial), Arc::new(DefaultEvidenceRules));
        let verdict = exec
            .probe("svc-a", "edge-1")
            .await
            .expect("probe should complete");
        assert_eq!(
            verdict,
            ProbeVerdict::Restricted {
                reason: "http_403".into()
            }
        );
    }

    /// All endpoints failing at the transport layer -> Failed (not a
    /// cancellation, not restricted)
    #[tokio::test]
    async fn probe_transport_failure_is_failed_not_restricted() {
        let mut dial = FakeDial::new();
        dial.set_err("edge-1", "example.com", 443, "dial refused");
        let (exec, _svc) = make_executor(Arc::new(dial), Arc::new(DefaultEvidenceRules));
        let verdict = exec
            .probe("svc-a", "edge-1")
            .await
            .expect("should be judged Failed");
        assert_eq!(
            verdict,
            ProbeVerdict::Failed {
                code: "streaming.exec.no_response".into()
            }
        );
    }

    /// Timeout (dial returns a hanging stream, read blocks) -> Failed (the
    /// timeout covers the whole run; a failure verdict, not a cancellation).
    /// Uses a short timeout to keep the suite fast.
    #[tokio::test]
    async fn probe_timeout_is_failed() {
        let svc = Arc::new(Mutex::new(
            StreamingProbeService::new(
                vec![service("svc-a", &["https://example.com/a"], &["playable"])],
                2,
                Duration::from_secs(3600),
            )
            .with_now(fixed_now(1_000_000).0),
        ));
        let mut dial = FakeDial::new();
        dial.set("edge-1", "example.com", 443, Scripted::Hang);
        let exec = Arc::new(StreamingProbeExecutor::new(
            svc.clone(),
            Arc::new(dial),
            Arc::new(DefaultEvidenceRules),
            Duration::from_millis(200),
        ));
        let verdict = exec
            .probe("svc-a", "edge-1")
            .await
            .expect("should be judged Failed");
        assert_eq!(
            verdict,
            ProbeVerdict::Failed {
                code: "streaming.exec.no_response".into()
            }
        );
    }

    /// Cancel: explicitly cancel a running job (via the decision layer's
    /// cancel; no Failed verdict is produced)
    #[tokio::test]
    async fn cancel_running_job_keeps_untested() {
        let (exec, _svc) = make_executor(Arc::new(FakeDial::new()), Arc::new(DefaultEvidenceRules));
        let job_id = exec
            .service()
            .lock()
            .await
            .submit("svc-a", "edge-1")
            .unwrap();
        assert!(
            exec.cancel(job_id).await,
            "running job should cancel successfully"
        );
        assert!(
            !exec.cancel(job_id).await,
            "repeat cancel is explicitly false"
        );
        let st = exec.service().lock().await.status("svc-a", "edge-1");
        assert_eq!(
            st,
            StreamingStatus::Untested,
            "cancellation produces no verdict"
        );
    }

    /// Submit refusal surface: unknown service / duplicate in-flight / quota
    #[tokio::test]
    async fn submit_refusals_named() {
        let (exec, _svc) = make_executor(Arc::new(FakeDial::new()), Arc::new(DefaultEvidenceRules));
        let mut svc = exec.service().lock().await;
        assert!(
            svc.submit("nope", "edge-1").is_err(),
            "unknown service is refused"
        );
        svc.submit("svc-a", "edge-1").unwrap();
        assert!(
            svc.submit("svc-a", "edge-1").is_err(),
            "same pair in flight is refused"
        );
        // Quota = 2: a second distinct pair can run, a third exceeds quota
        svc.submit("svc-b", "edge-2").unwrap();
        assert!(
            svc.submit("svc-a", "edge-2").is_err(),
            "full quota is refused"
        );
    }

    /// Multi-endpoint fallback: first endpoint fails at transport -> second
    /// endpoint responds -> judged from it
    #[tokio::test]
    async fn probe_falls_back_to_next_check_url() {
        // svc-b has a single URL; build a multi-URL service
        let svc = Arc::new(Mutex::new(
            StreamingProbeService::new(
                vec![service(
                    "multi",
                    &["https://a.example/f", "https://b.example/g"],
                    &["playable"],
                )],
                2,
                Duration::from_secs(3600),
            )
            .with_now(fixed_now(1_000_000).0),
        ));
        let mut dial = FakeDial::new();
        dial.set_err("edge-1", "a.example", 443, "first endpoint refused");
        dial.set_ok(
            "edge-1",
            "b.example",
            443,
            b"HTTP/1.1 200 OK\r\n\r\nplayable".to_vec(),
        );
        let exec = Arc::new(StreamingProbeExecutor::new(
            svc.clone(),
            Arc::new(dial),
            Arc::new(DefaultEvidenceRules),
            Duration::from_secs(5),
        ));
        let verdict = exec
            .probe("multi", "edge-1")
            .await
            .expect("available after fallback");
        assert_eq!(verdict, ProbeVerdict::Available { region: None });
    }
}
