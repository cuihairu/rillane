//! Subscription content fetcher

use std::{collections::HashMap, time::Duration};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::{header, Client, Proxy, Response};
use std::error::Error as _;
use tracing::{debug, warn};

/// Terminal fetch errors: retrying cannot change the outcome (content over limit /
/// non-UTF-8 / bad HTTP status). Distinguished from transient errors (network drops,
/// timeouts, 5xx) — `fetch()` returns terminal errors immediately, avoiding repeated
/// downloads from a persistently oversized / chunk-over-limit endpoint `max_retries`
/// times.
#[derive(Debug, thiserror::Error)]
pub enum FetcherError {
    #[error("subscription content too large: {0} bytes (limit {1})")]
    Oversized(u64, u64),
    #[error("subscription content exceeds the {0} byte limit")]
    ChunkOverLimit(u64),
    #[error("subscription content is not UTF-8")]
    NotUtf8,
    /// HTTP client error (4xx, except 408/429): missing endpoint/resource, failed
    /// auth, etc. — retrying cannot change the outcome; terminal. 408 (Request
    /// Timeout) and 429 (Too Many Requests) are retryable in semantics (429 carries
    /// Retry-After backpressure, 408 is a transient timeout) and are excluded;
    /// 5xx is excluded too (server-side transient errors, retryable).
    #[error("bad HTTP status: {0}")]
    HttpStatus(u16),
}

/// Subscription fetcher configuration
#[derive(Debug, Clone)]
pub struct FetcherConfig {
    /// Timeout
    pub timeout: Duration,
    /// Max retry count
    pub max_retries: u32,
    /// Retry interval (first attempt; afterwards 2^n exponential backoff, capped at
    /// [`Self::max_backoff`])
    pub retry_interval: Duration,
    /// Backoff cap (RIL-010): exponential backoff must not grow unboundedly
    pub max_backoff: Duration,
    /// User agent
    pub user_agent: Option<String>,
    /// Whether to follow redirects
    pub follow_redirects: bool,
    /// Custom request headers
    pub headers: HashMap<String, String>,
    /// Proxy settings
    pub proxy: Option<String>,
    /// Content byte limit (RIL-010 configurable): subscriptions default to 50MiB;
    /// provider payloads tighten it per policy (Content-Length fast reject +
    /// streaming chunk double gate, see `fetch_attempt`)
    pub max_bytes: u64,
}

impl Default for FetcherConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_retries: 3,
            retry_interval: Duration::from_secs(5),
            max_backoff: Duration::from_secs(60),
            user_agent: Some(format!(
                "rillane-subscription/{} (rust)",
                env!("CARGO_PKG_VERSION")
            )),
            follow_redirects: true,
            headers: HashMap::new(),
            proxy: None,
            max_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Conditional-request parameters (RIL-010 conditional caching): carries the
/// validators from the last successful response; a server hit replies 304
/// (`FetchResult::not_modified`) and the caller reuses cached content without
/// re-fetching and re-parsing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConditionalGet {
    /// ETag from the last response (sent as `If-None-Match`)
    pub etag: Option<String>,
    /// Last-Modified from the last response (sent as `If-Modified-Since`)
    pub last_modified: Option<String>,
}

/// URL redaction for the log/error face (RIL-010 credential boundary): userinfo
/// passwords and credential-like query values are always masked. Credentials are
/// only allowed to travel with the URL / explicit headers on the transport face;
/// **no** log, tracing, or error text may ever carry the raw value — the boundary is
/// explicit: raw for transport, redacted for display.
pub fn redact_url(url: &str) -> String {
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return "<url parse failed>".to_string(),
    };
    // rebuild as scheme://host[:port]/path — userinfo is stripped naturally
    let mut base = format!(
        "{}://{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or("<host>")
    );
    if let Some(port) = parsed.port() {
        base.push_str(&format!(":{port}"));
    }
    base.push_str(parsed.path());
    // keep query pairs per key; mask credential-like values
    const CREDENTIAL_KEYS: [&str; 12] = [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "sign",
        "apikey",
        "api_key",
        "access_token",
        "ticket",
    ];
    let pairs: Vec<String> = parsed
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, _) = pair.split_once('=').unwrap_or((pair, ""));
            let k_lower = k.to_ascii_lowercase();
            if CREDENTIAL_KEYS.contains(&k_lower.as_str()) {
                format!("{k}=***")
            } else {
                pair.to_string()
            }
        })
        .collect();
    if pairs.is_empty() {
        base
    } else {
        format!("{base}?{}", pairs.join("&"))
    }
}

/// Subscription fetch result
#[derive(Debug, Clone)]
pub struct FetchResult {
    /// Fetched content (empty on 304 — use [`Self::not_modified`] to tell it apart
    /// from "a genuinely empty body")
    pub content: String,
    /// ETag response header
    pub etag: Option<String>,
    /// Last-Modified response header
    pub last_modified: Option<String>,
    /// Response status code
    pub status_code: u16,
    /// Response headers
    pub headers: HashMap<String, String>,
    /// Content type
    pub content_type: Option<String>,
    /// 304 Not Modified (RIL-010 conditional cache hit): content unchanged, `content`
    /// is empty, the caller should reuse the cache rather than treat the empty body as
    /// a new version
    pub not_modified: bool,
    /// Content SHA-256 digest (hex, same origin as `SourceSnapshot::hash_content`).
    /// The digest only proves content identity (across fetch/cache/retry), **it does
    /// not prove the source is trusted** — source trust is constrained separately by
    /// the transport (HTTPS) or preset-digest comparison (the RIL-010 policy).
    pub content_digest: String,
}

/// Subscription fetcher
pub struct SubscriptionFetcher {
    client: Client,
    config: FetcherConfig,
}

impl SubscriptionFetcher {
    /// Create a new fetcher
    pub fn new() -> Self {
        Self::with_config(FetcherConfig::default())
    }

    /// Create a fetcher with custom configuration
    pub fn with_config(config: FetcherConfig) -> Self {
        let follow_redirects = config.follow_redirects;
        let mut builder =
            Client::builder()
                .timeout(config.timeout)
                .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                    if follow_redirects && attempt.previous().len() < 10 {
                        attempt.follow()
                    } else {
                        attempt.stop()
                    }
                }));

        // set the proxy
        if let Some(proxy_url) = &config.proxy {
            if let Ok(proxy) = Proxy::all(proxy_url) {
                builder = builder.proxy(proxy);
            } else {
                warn!(
                    target: "rillane::subscription::fetcher",
                    proxy = %proxy_url,
                    "invalid proxy configuration"
                );
            }
        }

        if let Some(user_agent) = &config.user_agent {
            builder = builder.user_agent(user_agent.clone());
        }

        let client = builder.build().unwrap_or_default();

        Self { client, config }
    }

    /// Set the timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Set the user agent
    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.config.user_agent = user_agent;
        self
    }

    /// Set the proxy
    pub fn with_proxy(mut self, proxy: String) -> Self {
        self.config.proxy = Some(proxy);
        self
    }

    /// Add a request header
    pub fn add_header(&mut self, key: String, value: String) {
        self.config.headers.insert(key, value);
    }

    /// Fetch subscription content
    pub async fn fetch(&self, url: &str) -> Result<FetchResult> {
        self.fetch_conditional(url, None).await
    }

    /// Conditional fetch (RIL-010 conditional caching): carries the validators from
    /// the last successful response; when the server hits with 304 it returns
    /// `not_modified = true` (empty body) and the caller reuses the cache. `fetch` is
    /// the unconditional form of this method.
    pub async fn fetch_conditional(
        &self,
        url: &str,
        conditions: Option<&ConditionalGet>,
    ) -> Result<FetchResult> {
        // the log/error face is always redacted (RIL-010 credential boundary: the raw
        // value only travels on the transport face)
        let redacted = redact_url(url);
        debug!(
            target: "rillane::subscription::fetcher",
            url = %redacted,
            "starting subscription fetch"
        );

        let mut last_error = None;

        for attempt in 1..=self.config.max_retries {
            match self.fetch_attempt(url, conditions).await {
                Ok(result) => {
                    debug!(
                        target: "rillane::subscription::fetcher",
                        url = %redacted,
                        attempt = attempt,
                        status = result.status_code,
                        size = result.content.len(),
                        "subscription content fetched successfully"
                    );
                    return Ok(result);
                }
                Err(err) => {
                    // terminal error: retrying cannot change the outcome, return
                    // immediately (no wasted retries/intervals)
                    if let Some(ferr) = err.downcast_ref::<FetcherError>() {
                        warn!(
                            target: "rillane::subscription::fetcher",
                            url = %redacted,
                            error = %ferr,
                            "terminal subscription error, not retrying"
                        );
                        return Err(err);
                    }
                    warn!(
                        target: "rillane::subscription::fetcher",
                        url = %redacted,
                        attempt = attempt,
                        error = %err,
                        "fetch failed, will retry"
                    );

                    last_error = Some(err);

                    // not the last attempt: wait with 2^n exponential backoff
                    // (RIL-010), capped at max_backoff
                    if attempt < self.config.max_retries {
                        let shift = (attempt - 1).min(16);
                        let backoff = self
                            .config
                            .retry_interval
                            .saturating_mul(1u32 << shift)
                            .min(self.config.max_backoff);
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow!("all retries failed")))
    }

    /// Single fetch attempt
    async fn fetch_attempt(
        &self,
        url: &str,
        conditions: Option<&ConditionalGet>,
    ) -> Result<FetchResult> {
        let mut request = self.client.get(url);

        // set request headers
        for (key, value) in &self.config.headers {
            request = request.header(key, value);
        }

        // set the user agent
        if let Some(user_agent) = &self.config.user_agent {
            request = request.header(header::USER_AGENT, user_agent);
        }

        // conditional cache validators (RIL-010): a hit makes the server reply 304
        if let Some(cond) = conditions {
            if let Some(etag) = &cond.etag {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
            if let Some(lm) = &cond.last_modified {
                request = request.header(header::IF_MODIFIED_SINCE, lm);
            }
        }

        // send the request (error text redacted — credentials only travel on the
        // transport face). reqwest's own error chain embeds the raw URL (with
        // credentials) and must not be passed through whole: take the deepest cause
        // (only transport diagnostics like "connection refused", no URL) and rewrite
        // the message.
        let mut response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let cause = {
                    let mut cur = e.source();
                    while let Some(next) = cur.and_then(|c| c.source()) {
                        cur = Some(next);
                    }
                    cur.map(|c| c.to_string())
                        .unwrap_or_else(|| "failed to send request".to_string())
                };
                return Err(anyhow!(
                    "failed to send request to {}: {cause}",
                    redact_url(url)
                ));
            }
        };

        let status_code = response.status().as_u16();

        // handle 304 Not Modified
        if status_code == 304 {
            debug!(
                target: "rillane::subscription::fetcher",
                url = %redact_url(url),
                "content not modified"
            );
            return Ok(FetchResult {
                content: String::new(),
                etag: response
                    .headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string()),
                last_modified: response
                    .headers()
                    .get(header::LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string()),
                status_code,
                headers: self.extract_headers(&response),
                content_type: response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string()),
                not_modified: true,
                content_digest: String::new(),
            });
        }

        // check the response status. Among 4xx (client errors), 404/403 etc. are
        // terminal — retrying does not change the outcome, so wrap them in
        // FetcherError to let fetch() short-circuit; 408 (Request Timeout) and
        // 429 (Too Many Requests) are retryable in semantics (429 carries Retry-After
        // backpressure, 408 is a transient timeout) and stay transient anyhow
        // (retryable) like 5xx.
        if !response.status().is_success() {
            if (400..500).contains(&status_code) && !matches!(status_code, 408 | 429) {
                return Err(FetcherError::HttpStatus(status_code).into());
            }
            return Err(anyhow!(
                "HTTP request failed: {} {}",
                status_code,
                response.status().canonical_reason().unwrap_or("Unknown")
            ));
        }

        // extract response headers before consuming the response
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let last_modified = response
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let headers = self.extract_headers(&response);

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        // bounded read: subscription endpoints are an untrusted third-party face, and
        // an unbounded text() read is a memory DoS surface. Check Content-Length for a
        // fast reject first, then accumulate in streaming with a hard cap, guarding
        // against chunked bodies / lied-about lengths. The cap is configurable
        // (RIL-010): subscriptions default to 50MiB, provider payloads tighten it per
        // policy.
        let max_bytes: u64 = self.config.max_bytes;
        if let Some(len) = response.content_length() {
            if len > max_bytes {
                return Err(FetcherError::Oversized(len, max_bytes).into());
            }
        }
        let mut body =
            Vec::with_capacity(response.content_length().unwrap_or(0).min(max_bytes) as usize);
        loop {
            let chunk = response
                .chunk()
                .await
                .context("failed to read response body")?;
            let Some(chunk) = chunk else { break };
            if body.len() + chunk.len() > max_bytes as usize {
                return Err(FetcherError::ChunkOverLimit(max_bytes).into());
            }
            body.extend_from_slice(&chunk);
        }
        let content = match String::from_utf8(body) {
            Ok(s) => s,
            Err(_) => return Err(FetcherError::NotUtf8.into()),
        };

        // the digest only proves content identity (across retries/cache), not that the
        // source is trusted (RIL-010)
        let content_digest = rillane_config::SourceSnapshot::hash_content(content.as_bytes());

        Ok(FetchResult {
            content,
            etag,
            last_modified,
            status_code,
            headers,
            content_type,
            not_modified: false,
            content_digest,
        })
    }

    /// Extract response headers
    fn extract_headers(&self, response: &Response) -> HashMap<String, String> {
        let mut headers = HashMap::new();

        for (name, value) in response.headers() {
            if let Ok(value_str) = value.to_str() {
                headers.insert(name.as_str().to_lowercase(), value_str.to_string());
            }
        }

        headers
    }

    /// Validate the response content
    pub fn validate_content(&self, content: &str, url: &str) -> Result<()> {
        if content.is_empty() {
            return Err(anyhow!("subscription content is empty"));
        }

        // check content length
        if content.len() > 50 * 1024 * 1024 {
            // 50MB
            return Err(anyhow!(
                "subscription content too large: {} bytes",
                content.len()
            ));
        }

        // basic format validation
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("subscription content contains only whitespace"));
        }

        // check whether it looks like an expected format
        let first_char = trimmed.chars().next().unwrap_or('\0');
        if !self.is_valid_content_start(first_char) {
            warn!(
                target: "rillane::subscription::fetcher",
                url = %url,
                first_char = %first_char,
                "subscription content format may be abnormal"
            );
        }

        Ok(())
    }

    /// Check whether the content's starting character is valid
    fn is_valid_content_start(&self, c: char) -> bool {
        matches!(c,
            '{' | '[' | '<' | // JSON, YAML, XML
            'A'..='Z' | 'a'..='z' // letter start (possibly plain text)
        )
    }

    /// Try to decode Base64 content
    pub fn try_decode_base64(&self, content: &str) -> Result<String> {
        // check whether it is Base64-shaped
        if !self.looks_like_base64(content) {
            return Ok(content.to_string());
        }

        match BASE64.decode(content.trim()) {
            Ok(decoded_bytes) => match String::from_utf8(decoded_bytes) {
                Ok(decoded_string) => {
                    debug!(
                        target: "rillane::subscription::fetcher",
                        original_len = content.len(),
                        decoded_len = decoded_string.len(),
                        "decoded Base64 content successfully"
                    );
                    Ok(decoded_string)
                }
                Err(_) => {
                    warn!(
                        target: "rillane::subscription::fetcher",
                        "Base64 decoded successfully but is not valid UTF-8"
                    );
                    Ok(content.to_string())
                }
            },
            Err(_) => {
                debug!(
                    target: "rillane::subscription::fetcher",
                    "content is not valid Base64"
                );
                Ok(content.to_string())
            }
        }
    }

    /// Check whether the content looks like Base64
    fn looks_like_base64(&self, content: &str) -> bool {
        let trimmed = content.trim();

        // blank-line split check
        let lines: Vec<&str> = trimmed.lines().collect();

        // single line and long — possibly Base64
        if lines.len() == 1 {
            let t = trimmed;
            return t.len() >= 8
                && t.len().is_multiple_of(4)
                && t.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
                });
        }

        // multiple lines, every line Base64 (V2Ray subscription format)
        if lines.len() > 1 {
            let base64_lines = lines
                .iter()
                .filter(|line| {
                    let line = line.trim();
                    if line.is_empty() {
                        return false;
                    }

                    if line.starts_with("vmess://")
                        || line.starts_with("vless://")
                        || line.starts_with("trojan://")
                        || line.starts_with("ss://")
                    {
                        return true;
                    }

                    line.len() >= 8
                        && line.len() % 4 == 0
                        && line.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
                        })
                })
                .count();

            return base64_lines > lines.len() / 2; // more than half the lines look like Base64
        }

        false
    }

    /// Clean up and normalize content
    pub fn normalize_content(&self, content: &str) -> String {
        let mut lines = Vec::new();

        for line in content.lines() {
            let line = line.trim();

            // skip empty and comment lines
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            lines.push(line);
        }

        lines.join("\n")
    }

    /// Fetcher configuration
    pub fn config(&self) -> &FetcherConfig {
        &self.config
    }
}

impl Default for SubscriptionFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RIL-010 credential boundary regression: URL redaction on the log/error face —
    /// userinfo stripped, credential-like query values masked, non-credential queries
    /// preserved, host and path unchanged.
    #[test]
    fn redact_url_masks_credentials() {
        // userinfo password stripped
        assert_eq!(
            redact_url("https://user:hunter2@example.com/sub"),
            "https://example.com/sub"
        );
        // credential-like query values masked (case-insensitive), non-credential keys kept
        assert_eq!(
            redact_url("http://example.com/sub?token=abc123&flag=1"),
            "http://example.com/sub?token=***&flag=1"
        );
        assert_eq!(
            redact_url("http://example.com/sub?API_KEY=zzz&x=y"),
            "http://example.com/sub?API_KEY=***&x=y"
        );
        // port and path preserved
        assert_eq!(
            redact_url("http://example.com:8443/a/b?secret=top"),
            "http://example.com:8443/a/b?secret=***"
        );
        // no query: unchanged (host face)
        assert_eq!(
            redact_url("https://example.com/sub"),
            "https://example.com/sub"
        );
    }

    #[test]
    fn test_base64_detection() {
        let fetcher = SubscriptionFetcher::new();

        // plain Base64
        let base64_content = "SGVsbG8gV29ybGQ="; // "Hello World"
        assert!(fetcher.looks_like_base64(base64_content));

        // V2Ray subscription format
        let v2ray_content = r#"
vmess://eyJ2IjogIjIiLCAicHMiOiAi6L+Z5Liq6L295Lu95py66L2m77yM5riF5r2t5L2c5Li677yB6Zif5Lqy5paH5pys5paH5Lu2"
trojan://password@server.com:443#test
        "#;
        assert!(fetcher.looks_like_base64(v2ray_content));

        // JSON format
        let json_content = r#"
{
    "proxies": [
        {
            "name": "proxy1",
            "type": "http"
        }
    ]
}
        "#;
        assert!(!fetcher.looks_like_base64(json_content));
    }

    #[test]
    fn test_content_validation() {
        let fetcher = SubscriptionFetcher::new();

        // valid content
        let valid_content = "{\"proxies\": []}";
        assert!(fetcher
            .validate_content(valid_content, "http://example.com")
            .is_ok());

        // empty content
        assert!(fetcher.validate_content("", "http://example.com").is_err());

        // whitespace-only content
        assert!(fetcher
            .validate_content("   \n\t   ", "http://example.com")
            .is_err());

        // oversized content (simulated)
        let large_content = "x".repeat(50 * 1024 * 1024 + 1);
        assert!(fetcher
            .validate_content(&large_content, "http://example.com")
            .is_err());
    }

    #[test]
    fn test_normalize_content() {
        let fetcher = SubscriptionFetcher::new();

        let content = r#"
# This is a comment

{
    "key": "value"
}

# Another comment
        "#;

        let normalized = fetcher.normalize_content(content);
        assert!(!normalized.contains('#'));
        assert!(!normalized.contains("\n\n"));
        assert!(normalized.contains("\"key\": \"value\""));
    }

    #[test]
    fn test_valid_content_start() {
        let fetcher = SubscriptionFetcher::new();

        assert!(fetcher.is_valid_content_start('{'));
        assert!(fetcher.is_valid_content_start('['));
        assert!(fetcher.is_valid_content_start('<'));
        assert!(fetcher.is_valid_content_start('A'));
        assert!(fetcher.is_valid_content_start('v'));
        assert!(fetcher.is_valid_content_start('t'));
        assert!(fetcher.is_valid_content_start('s'));

        assert!(!fetcher.is_valid_content_start('!'));
        assert!(!fetcher.is_valid_content_start('@'));
    }

    /// Bounded-read regression: a Content-Length over the 50MiB cap is fast-rejected
    /// (body never read).
    #[tokio::test]
    async fn fetch_rejects_oversized_content_length() {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let big: u64 = 50 * 1024 * 1024 + 1;
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                use tokio::io::AsyncReadExt as _;
                // read the request headers first (up to the blank line), then reply:
                // hyper reports "unexpected message" if response bytes arrive while it
                // is still sending request headers; follow real server ordering.
                let mut buf = [0u8; 1024];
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
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n");
                let _ = s.write_all(resp.as_bytes()).await;
                // keep the connection alive briefly so the client finishes reading the
                // headers and hits the content-length check
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });

        // max_retries=3: a terminal error must return immediately, not get masked as
        // Connection refused after the one-shot fake server is exhausted by fetch()
        // retries (terminal errors used to be retried max_retries times too).
        let fetcher = SubscriptionFetcher::with_config(FetcherConfig {
            max_retries: 3,
            ..Default::default()
        });
        let err = fetcher
            .fetch(&format!("http://{addr}/sub"))
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("subscription content too large"),
            "should hit the Content-Length cap fast reject, got: {msg}"
        );

        // the terminal error must carry the FetcherError marker (fetch uses it to
        // decide not to retry).
        assert!(
            err.downcast_ref::<FetcherError>().is_some(),
            "oversized content should be a terminal FetcherError"
        );
    }

    /// P3 deep-review regression (2026-11-03): non-2xx status classification.
    /// 4xx (404) must be wrapped as FetcherError::HttpStatus (terminal, fetch does
    /// not retry); 408/429 are retryable in semantics (backpressure / transient
    /// timeout) and must stay transient anyhow (retryable); 5xx (500) stays transient
    /// anyhow (retryable).
    #[tokio::test]
    async fn fetch_classifies_4xx_terminal_5xx_transient() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn serve_one_response(status: &str, requests: &'static AtomicUsize) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let status = status.to_string();
            tokio::spawn(async move {
                // keep serving up to max_retries times (4xx terminal serves once;
                // retryable statuses serve to the cap).
                for _ in 0..4 {
                    if let Ok((mut s, _)) = listener.accept().await {
                        requests.fetch_add(1, Ordering::SeqCst);
                        let mut buf = [0u8; 1024];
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
                        let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            });
            format!("http://{addr}/sub")
        }

        use std::sync::atomic::{AtomicUsize, Ordering};

        // 4xx → terminal FetcherError::HttpStatus
        let reqs = Box::leak(Box::new(AtomicUsize::new(0)));
        let fetcher = SubscriptionFetcher::with_config(FetcherConfig {
            max_retries: 3,
            retry_interval: Duration::from_millis(1),
            ..Default::default()
        });
        let url = serve_one_response("404 Not Found", reqs).await;
        let err = fetcher.fetch(&url).await.unwrap_err();
        match err.downcast_ref::<FetcherError>() {
            Some(FetcherError::HttpStatus(code)) => assert_eq!(*code, 404),
            other => panic!("404 should be terminal HttpStatus, got: {other:?}"),
        }
        assert_eq!(
            reqs.load(Ordering::SeqCst),
            1,
            "terminal 404 must not retry"
        );

        // 408/429 → transient anyhow (not FetcherError), retried to the cap.
        for (status, label) in [
            ("408 Request Timeout", "408"),
            ("429 Too Many Requests", "429"),
        ] {
            let reqs = Box::leak(Box::new(AtomicUsize::new(0)));
            let fetcher = SubscriptionFetcher::with_config(FetcherConfig {
                max_retries: 3,
                retry_interval: Duration::from_millis(1),
                ..Default::default()
            });
            let url = serve_one_response(status, reqs).await;
            let err = fetcher.fetch(&url).await.unwrap_err();
            assert!(
                err.downcast_ref::<FetcherError>().is_none(),
                "{label} should be transient (retryable), not a FetcherError"
            );
            assert_eq!(
                reqs.load(Ordering::SeqCst),
                3,
                "{label} should retry max_retries times"
            );
        }

        // 5xx → transient anyhow (not FetcherError)
        let reqs = Box::leak(Box::new(AtomicUsize::new(0)));
        let fetcher = SubscriptionFetcher::with_config(FetcherConfig {
            max_retries: 3,
            retry_interval: Duration::from_millis(1),
            ..Default::default()
        });
        let url = serve_one_response("500 Internal Server Error", reqs).await;
        let err = fetcher.fetch(&url).await.unwrap_err();
        assert!(
            err.downcast_ref::<FetcherError>().is_none(),
            "5xx should be transient (retryable), not a FetcherError"
        );
        assert_eq!(
            reqs.load(Ordering::SeqCst),
            3,
            "5xx should retry max_retries times"
        );
    }

    /// P3 deep-review regression (2026-11-03): the two terminal branches of chunked
    /// over-limit and non-UTF-8 must also carry the FetcherError marker (previously
    /// only the Content-Length over-limit branch was regression-covered).
    #[tokio::test]
    async fn fetch_terminal_chunk_overlimit_and_not_utf8() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // chunked=true → Transfer-Encoding: chunked (triggers the ChunkOverLimit
        // branch); chunked=false → Content-Length (the non-UTF-8 branch).
        async fn serve_body(body: &[u8], chunked: bool) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = body.to_vec();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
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
                    if chunked {
                        // one huge chunk (over 50MiB) → streaming body read triggers
                        // ChunkOverLimit.
                        let resp =
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string();
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s
                            .write_all(format!("{:X}\r\n", body.len()).as_bytes())
                            .await;
                        let _ = s.write_all(&body).await;
                        let _ = s.write_all(b"\r\n0\r\n\r\n").await;
                    } else {
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(&body).await;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            });
            format!("http://{addr}/sub")
        }

        let fetcher = SubscriptionFetcher::with_config(FetcherConfig {
            max_retries: 3,
            ..Default::default()
        });

        // chunk over-limit: body over 50MiB → ChunkOverLimit (terminal).
        let big = vec![0u8; 50 * 1024 * 1024 + 1];
        let url = serve_body(&big, true).await;
        let err = fetcher.fetch(&url).await.unwrap_err();
        match err.downcast_ref::<FetcherError>() {
            Some(FetcherError::ChunkOverLimit(_)) => {}
            other => panic!("an over-limit body should be terminal ChunkOverLimit, got: {other:?}"),
        }

        // non-UTF-8: a legal small body with illegal bytes → NotUtf8 (terminal).
        let bad = vec![0xFF, 0xFE, 0x00];
        let url = serve_body(&bad, false).await;
        let err = fetcher.fetch(&url).await.unwrap_err();
        match err.downcast_ref::<FetcherError>() {
            Some(FetcherError::NotUtf8) => {}
            other => panic!("a non-UTF-8 body should be terminal NotUtf8, got: {other:?}"),
        }
    }
}
