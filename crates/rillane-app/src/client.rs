//! Reference executor (`client-blocking` feature): the blocking HTTP
//! executor used by the CLI. The base URL and admin token **go in and never
//! come out** (private fields, no getters); the public surface is only
//! [`BlockingApp::execute`] — URL assembly, token injection, and envelope
//! decoding are all encapsulated, and surface code sees only operations and
//! replies. The async executor lands with the MCP assembly (RIL-067) and
//! shares the same ops/reply contract.

use crate::ops::{AppOperation, Method};
use crate::reply::{AppError, AppReply};

/// Per-execute timeout (seconds): the whole request (connect + send + wait
/// for reply) is bounded
pub const EXECUTE_TIMEOUT_SECS: u64 = 30;

/// Blocking application service client (single execution entry — no generic
/// request surface)
pub struct BlockingApp {
    base: String,
    token: Option<String>,
    http: reqwest::blocking::Client,
}

impl BlockingApp {
    /// Constructor: base URL non-empty validation (blank rejected — same as
    /// the old CLI rule), token optional. Per-execute timeout of
    /// [`EXECUTE_TIMEOUT_SECS`] seconds — calls are bounded (a hung control
    /// plane cannot hold the caller forever; the RIL-067 stdio assembly
    /// relies on this guarantee).
    pub fn new(base: &str, token: Option<&str>) -> Result<Self, AppError> {
        let trimmed = base.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(AppError::param("control.base.invalid", "base url is empty"));
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(EXECUTE_TIMEOUT_SECS))
            .build()
            .map_err(|e| AppError::transport(format!("client build: {e}")))?;
        Ok(Self {
            base: trimmed,
            token: token.map(String::from),
            http,
        })
    }

    /// Query string assembly (clean shape: `?k=v&k2=v2`; bare path when
    /// there are no parameters)
    fn url(&self, req: &crate::ops::OpRequest) -> String {
        let mut url = format!("{}{}", self.base, req.path);
        if !req.query.is_empty() {
            url.push('?');
            // Percent-encode the value side (keys are &'static str constants —
            // no injection surface): values pass through the ops layer's
            // sanitize_untrusted (control chars → U+FFFD), then reserved
            // characters (&?# space etc.) get encoded — data cannot become a
            // second instruction or extra parameters
            let pairs: Vec<String> = req
                .query
                .iter()
                .map(|(k, v)| format!("{k}={}", encode_query_value(v)))
                .collect();
            url.push_str(&pairs.join("&"));
        }
        url
    }

    /// Execute one operation: 2xx → [`AppReply`]; non-2xx → envelope-decoded
    /// [`AppError`]; transport failure → `control.unreachable`.
    pub fn execute(&self, op: AppOperation) -> Result<AppReply, AppError> {
        let req = op.request()?;
        let url = self.url(&req);
        let mut builder = match req.method {
            Method::Get => self.http.get(&url),
            Method::Post => self.http.post(&url),
        };
        if let Some(token) = &self.token {
            builder = builder.header("x-admin-token", token);
        }
        if let Some(body) = &req.body {
            builder = builder.json(body);
        }
        let resp = builder
            .send()
            .map_err(|e| AppError::transport(format!("{}: {e}", op.name())))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .map_err(|e| AppError::transport(format!("{}: {e}", op.name())))?;
        if !(200..300).contains(&status) {
            return Err(AppError::from_response(status, &body));
        }
        // JSON envelope preferred; non-JSON bodies carried as text (SVG
        // export surface)
        let (json, text, schema_version) = match serde_json::from_str::<serde_json::Value>(&body) {
            Ok(v) => (
                Some(v.clone()),
                None,
                v.get("schema_version")
                    .and_then(|s| s.as_u64())
                    .map(|s| s as u32),
            ),
            Err(_) => (None, Some(body), None),
        };
        Ok(AppReply {
            status,
            schema_version,
            json,
            text,
        })
    }
}

/// Percent-encode query string values: every byte outside the reserved set
/// (RFC 3986 unreserved + the customary `:`) becomes %XX — `&`/`#`/`?`/
/// space/`%`/control bytes cannot turn into parameter separators or a new
/// request line. Input is always the raw ops-layer-sanitized value (not
/// pre-encoded) — there is no double-encoding surface.
fn encode_query_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::AppOperation;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Minimal HTTP responder (single connection): records the request
    /// line/headers, replies with the given status and body
    fn one_shot_server(
        status_line: &'static str,
        body: &'static str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Option<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                *seen2.lock().expect("lock") = Some(request);
                let response = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes());
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[test]
    fn new_rejects_empty_base() {
        assert!(BlockingApp::new("  ", None).is_err());
        assert!(BlockingApp::new("", None).is_err());
        // trailing slash normalized
        let app = BlockingApp::new("http://127.0.0.1:9/", None).expect("base ok");
        assert_eq!(app.base, "http://127.0.0.1:9");
    }

    #[test]
    fn execute_sends_token_header_and_clean_query() {
        let (base, seen) = one_shot_server(
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"found":true,"trace":{}}"#,
        );
        let app = BlockingApp::new(&base, Some("sekrit-token-1")).expect("app");
        let reply = app
            .execute(AppOperation::FlowTrace {
                id: "f-1".to_string(),
            })
            .expect("reply");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.schema_version, Some(1));
        assert_eq!(reply.found(), Some(true));
        let request = seen.lock().expect("lock").clone().expect("request seen");
        assert!(request.starts_with("GET /trace/flow?id=f-1 HTTP/1.1"));
        assert!(request.contains("x-admin-token: sekrit-token-1"));
        // clean query shape (no `?&` residue)
        assert!(!request.contains("?&"));
    }

    #[test]
    fn execute_maps_non_2xx_to_envelope_error() {
        let (base, _seen) = one_shot_server(
            "HTTP/1.1 404 Not Found",
            r#"{"schema_version":1,"error":{"code":"collector.flow.expired","context":"ttl"}}"#,
        );
        let app = BlockingApp::new(&base, None).expect("app");
        let err = app
            .execute(AppOperation::FlowTrace {
                id: "f-1".to_string(),
            })
            .expect_err("error");
        assert_eq!(err.status, Some(404));
        assert_eq!(err.code, "collector.flow.expired");
    }

    #[test]
    fn query_values_are_percent_encoded_before_transport() {
        // value-side encoding (RIL-072): reserved characters (space & # ? %)
        // and control bytes cannot turn into parameter separators or a new
        // request line — data cannot become a second instruction or extra
        // query parameters; plain values carry no encoding traces (same
        // input, same output)
        let (base, seen) =
            one_shot_server("HTTP/1.1 200 OK", r#"{"schema_version":1,"found":false}"#);
        let app = BlockingApp::new(&base, None).expect("app");
        let reply = app
            .execute(AppOperation::FlowTrace {
                id: "f 1&x=2#f?g%1\r\nGET /admin HTTP/1.1".to_string(),
            })
            .expect("reply");
        assert_eq!(reply.found(), Some(false));
        let request = seen.lock().expect("lock").clone().expect("request seen");
        let first = request.lines().next().expect("request line");
        // space %20, & %26, # %23, ? %3F, % %25, CRLF → sanitize's
        // U+FFFD %EF%BF%BD — one request line, the injected text fully
        // encoded inside the value
        assert!(first.starts_with("GET /trace/flow?id=f%20"), "{first}");
        assert!(first.contains("%26x%3D2"), "{first}");
        assert!(first.contains("%23f%3Fg%251"), "{first}");
        assert!(first.contains("%EF%BF%BD"), "{first}");
        assert!(!request.contains("\r\nGET /admin"), "{request}");
        let plain = one_shot_server("HTTP/1.1 200 OK", r#"{"schema_version":1}"#);
        BlockingApp::new(&plain.0, None)
            .expect("app")
            .execute(AppOperation::FlowTrace {
                id: "f-1".to_string(),
            })
            .expect("reply");
        let plain_request = plain.1.lock().expect("lock").clone().expect("seen");
        assert!(
            plain_request.starts_with("GET /trace/flow?id=f-1 HTTP/1.1"),
            "plain value passed through as-is: {plain_request}"
        );
    }

    #[test]
    fn execute_carries_post_body_json() {
        let (base, seen) = one_shot_server("HTTP/1.1 200 OK", r#"{"schema_version":1,"job_id":7}"#);
        let app = BlockingApp::new(&base, None).expect("app");
        let reply = app
            .execute(AppOperation::ProbeSubmit(crate::ops::ProbeJobSpec::Dns {
                host: "example.com".to_string(),
            }))
            .expect("reply");
        assert_eq!(
            reply
                .json()
                .and_then(|j| j.get("job_id"))
                .and_then(|v| v.as_u64()),
            Some(7)
        );
        let request = seen.lock().expect("lock").clone().expect("request seen");
        assert!(request.starts_with("POST /probe HTTP/1.1"));
        assert!(request.contains(r#""kind":"dns""#));
        assert!(request.contains(r#""host":"example.com""#));
    }
}
