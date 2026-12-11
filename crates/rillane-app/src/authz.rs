//! MCP server-side scope authorization (RIL-068, control.md): a
//! **pure engine** for scopes and rate limiting — the stdio assembly surface
//! (rillane-mcp) builds the authorization state once at startup, and the
//! request surface has no field that can change it (the model being unable
//! to escalate scopes by claiming so is a structural guarantee:
//! GrantedScopes comes only from startup config).
//!
//! Contract points:
//! - Authorization reads only [`crate::tools::ToolContract::scope`] (the
//!   server-internal source of truth); tool annotations (hint fields) never
//!   participate in any authorization decision;
//! - Credentials (admin token) stay in the adapter executor's private field
//!   — the authorization surface sees scopes, not credentials; denial
//!   replies carry only the stable code and the required scope name, no
//!   credentials, no request body;
//! - Rate limiting is a **fixed-window** counter (default per-minute
//!   window) — over-limit gets stable code [`RATE_LIMITED_CODE`], and the
//!   window advancing restores capacity;
//! - Denial precedes execution: out-of-scope / over-limit requests never
//!   enter any tool execution (let alone reach the control plane).

use crate::api_types::JsonRpcErrorData;
use crate::mcp::JsonRpcError;
use crate::tools::Scope;
use serde_json::json;
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Out-of-scope denial stable code (server range -32001 — the protocol
/// range -32602/-32022 is taken by parameter and version semantics;
/// authorization is a separate tier)
pub const SCOPE_DENIED_CODE: i32 = -32001;

/// Rate over-limit stable code (server range -32002)
pub const RATE_LIMITED_CODE: i32 = -32002;

/// Out-of-scope denial reply shape: data carries only the required scope
/// name (machine form) — no credentials, no request body, no echo of tool
/// arguments
pub fn scope_denied_error(scope: Scope) -> JsonRpcError {
    JsonRpcError {
        code: SCOPE_DENIED_CODE,
        message: "tool requires a scope not granted to this session".to_string(),
        data: Some(JsonRpcErrorData::with_detail(
            "mcp.scope.denied",
            json!({"required": scope_name(scope)}),
        )),
    }
}

/// Rate over-limit reply shape: data carries the window seconds (machine form)
pub fn rate_limited_error(window: Duration) -> JsonRpcError {
    JsonRpcError {
        code: RATE_LIMITED_CODE,
        message: "tool call rate limit exceeded".to_string(),
        data: Some(JsonRpcErrorData::with_detail(
            "mcp.rate.limited",
            json!({"window_secs": window.as_secs()}),
        )),
    }
}

/// Wire name of an authorization scope (shared by CLI and error data)
pub fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Read => "read",
        Scope::DetailedIdentity => "detailed",
        Scope::Probe => "probe",
        Scope::Write => "write",
    }
}

/// Granted scope set (**only** from startup config — the request surface
/// has no field that can change it)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedScopes {
    inner: HashSet<Scope>,
}

impl GrantedScopes {
    /// Parse comma-separated scope names (`read,detailed,probe`). Unknown
    /// names / empty strings are rejected (startup-time failure — the
    /// assembly surface exits 1 rather than run degraded).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut inner = HashSet::new();
        for part in spec.split(',') {
            let part = part.trim();
            let scope = match part {
                "read" => Scope::Read,
                "detailed" => Scope::DetailedIdentity,
                "probe" => Scope::Probe,
                "write" => Scope::Write,
                other => {
                    return Err(format!(
                        "unknown scope `{other}` (read|detailed|probe|write)"
                    ))
                }
            };
            inner.insert(scope);
        }
        if inner.is_empty() {
            return Err("at least one scope is required".to_string());
        }
        Ok(Self { inner })
    }

    /// Default grant: read-only (minimal surface — no explicit grant means no
    /// escalation is possible)
    pub fn read_only() -> Self {
        Self {
            inner: HashSet::from([Scope::Read]),
        }
    }

    pub fn grants(&self, scope: Scope) -> bool {
        self.inner.contains(&scope)
    }
}

/// Fixed-window rate limiter (max_calls per window; the window boundary
/// advancing restores capacity). `try_acquire_at` takes an injected clock —
/// tests never sleep in real time.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    max_calls: u32,
    window: Duration,
    window_start: Instant,
    used: u32,
}

impl RateLimiter {
    /// `max_calls == 0` = unlimited (explicitly disables limiting; other
    /// values mean at least 1)
    pub fn new(max_calls: u32, window: Duration, now: Instant) -> Self {
        Self {
            max_calls,
            window,
            window_start: now,
            used: 0,
        }
    }

    /// Try to claim one slot: over limit within the window → false (and
    /// answer [`rate_limited_error`]); window expired → advance the window
    /// and reset the counter.
    pub fn try_acquire_at(&mut self, now: Instant) -> bool {
        if self.max_calls == 0 {
            return true;
        }
        if now.duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.used = 0;
        }
        if self.used >= self.max_calls {
            return false;
        }
        self.used += 1;
        true
    }

    pub fn window(&self) -> Duration {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_frozen_names_and_rejects_unknown() {
        let g = GrantedScopes::parse("read,detailed").expect("parse");
        assert!(g.grants(Scope::Read));
        assert!(g.grants(Scope::DetailedIdentity));
        assert!(!g.grants(Scope::Probe));
        assert!(!g.grants(Scope::Write));

        // the write scope is grantable (no write tool exists yet —
        // granting it exposes nothing; the semantics are honest)
        let g = GrantedScopes::parse("write").expect("parse");
        assert!(g.grants(Scope::Write));

        assert!(GrantedScopes::parse("telepathy").is_err());
        assert!(GrantedScopes::parse("").is_err());
        assert!(GrantedScopes::parse("  ").is_err());

        // default = read-only (minimal surface)
        assert!(GrantedScopes::read_only().grants(Scope::Read));
        assert!(!GrantedScopes::read_only().grants(Scope::Probe));
    }

    #[test]
    fn denial_error_carries_scope_name_only() {
        let err = scope_denied_error(Scope::Probe);
        assert_eq!(err.code, SCOPE_DENIED_CODE);
        assert_eq!(err.code, -32001);
        let data = err.data.as_ref().expect("data");
        assert_eq!(data.code, "mcp.scope.denied");
        // the data shape is only code + required — no echo of request arguments
        let detail = data
            .detail
            .as_ref()
            .expect("detail")
            .as_object()
            .expect("object");
        assert_eq!(detail.len(), 1);
        assert_eq!(detail["required"], "probe");
    }

    #[test]
    fn rate_limiter_is_fixed_window_with_injected_clock() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(3, Duration::from_secs(60), start);
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert!(limiter.try_acquire_at(at(0)));
        assert!(limiter.try_acquire_at(at(1)));
        assert!(limiter.try_acquire_at(at(2)));
        // 4th call within the window → over limit
        assert!(!limiter.try_acquire_at(at(3)));
        assert_eq!(limiter.window(), Duration::from_secs(60));
        // window advanced → reset
        assert!(limiter.try_acquire_at(at(61)));
        // 3 more calls fit within the window
        assert!(limiter.try_acquire_at(at(62)));
        assert!(limiter.try_acquire_at(at(63)));
        assert!(!limiter.try_acquire_at(at(64)));
    }

    #[test]
    fn unlimited_limiter_never_denies() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(0, Duration::from_secs(60), start);
        for i in 0..10_000u32 {
            assert!(limiter.try_acquire_at(start + Duration::from_millis(i as u64)));
        }
    }

    #[test]
    fn rate_error_carries_window_not_caller_identity() {
        let err = rate_limited_error(Duration::from_secs(60));
        assert_eq!(err.code, RATE_LIMITED_CODE);
        assert_eq!(err.code, -32002);
        let data = err.data.expect("data");
        assert_eq!(data.code, "mcp.rate.limited");
        assert_eq!(data.detail.expect("detail")["window_secs"], 60);
    }
}
