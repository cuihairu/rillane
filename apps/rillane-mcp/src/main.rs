//! Optional stdio MCP program (RIL-067, control.md): an explicitly
//! started local stdio adapter — **off by default, listens on no port** (no
//! TcpListener; it is a client of the control plane, reaching the daemon
//! outbound through the rillane-app boundary, RIL-065).
//!
//! stdio contract (official 2026-07-28 modern era, frozen by RIL-066):
//! - stdout carries **only** protocol messages (one JSON-RPC per line); all
//!   logging goes to stderr;
//! - EOF (stdin closed) -> clean exit (exit code 0) — the process leaves no
//!   background tasks behind: probe jobs submitted but not yet released by
//!   this session get a late cancel one by one (RIL-071; the jobs are
//!   already governed by the daemon's quota/TTL, so the extra cancel is
//!   session courtesy);
//! - Per-request time limit (the boundary executor
//!   [`rillane_app::client::BlockingApp`] has a built-in 30 s cap) — a hung
//!   control plane cannot hold the session indefinitely;
//! - Cancellation: once `notifications/cancelled` is registered, the
//!   cancelled request's reply is **never written**; probe jobs already
//!   submitted by that request get a synchronous late release (official
//!   contract: stop processing, release resources, do not reply; the
//!   registration set is bounded, evicting the oldest on overflow).
//! - Authorization (RIL-068): the granted tier comes **only** from startup
//!   configuration (read-only by default — minimal surface); no field on
//!   the request surface can change it (a model's claimed authorization
//!   cannot escalate the scope — that is a structural guarantee);
//!   out-of-scope/over-limit requests are rejected before execution (stable
//!   codes -32001/-32002); rejected requests do not execute and do not
//!   consume quota; the credential goes only into the executor's private
//!   field.

use clap::Parser;
use rillane_app::authz::{self, GrantedScopes, RateLimiter};
use rillane_app::client::BlockingApp;
use rillane_app::dispatch;
use rillane_app::mcp::{
    self, IncomingMessage, JsonRpcEnvelope, JsonRpcError, JsonRpcParams, JsonRpcResult, RequestId,
    ServerMethod,
};
use rillane_app::ops::AppOperation;
use rillane_app::reply::AppError;
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::io::BufRead;

/// Cancellation registration set cap (bounded — a malicious client's
/// cancellation storm cannot grow memory)
const CANCELLED_SET_CAP: usize = 4096;

/// Probe-job tracking cap (RIL-071): the session tracks at most this many
/// "submitted but unreleased" probe jobs; overflow evicts the oldest
/// (tracking is session courtesy — the hard bound is the daemon-side quota)
const PROBE_TRACK_CAP: usize = 256;

/// Fixed-window width for rate limiting (one window = one minute)
const RATE_WINDOW_SECS: u64 = 60;

#[derive(Parser)]
#[command(
    name = "rillane-mcp",
    about = "rillane optional stdio MCP adapter (off by default)"
)]
struct Cli {
    /// Config file path (reads control.api_bind and admin_token as defaults)
    #[arg(short, long, default_value = "config/rillane.yaml")]
    config: String,
    /// Control-plane base URL (overrides config)
    #[arg(long)]
    endpoint: Option<String>,
    /// Admin token (overrides config; goes only into the executor, never
    /// appears in any reply/log)
    #[arg(long)]
    token: Option<String>,
    /// Session authorization tier (comma-separated read|detailed|probe|write;
    /// read-only by default; a startup parse failure exits immediately — no
    /// running in a broken state)
    #[arg(long, default_value = "read")]
    scope: String,
    /// Tool-call cap per minute window (0 = unlimited; default 60)
    #[arg(long, default_value_t = 60)]
    rate_limit: u32,
}

/// Session state: boundary executor + authorization state (RIL-068: only
/// from startup config) + cancellation registrations (bounded queue +
/// membership set) + tracking of probe jobs submitted but not yet released
/// by this session (RIL-071: (request, job) association — a late release is
/// issued on a cancellation hit or when the session exits)
struct ServerState {
    app: BlockingApp,
    grants: GrantedScopes,
    rate: RateLimiter,
    cancelled_queue: VecDeque<RequestId>,
    cancelled_set: HashSet<RequestId>,
    probe_jobs: VecDeque<(RequestId, u64)>,
}

impl ServerState {
    fn new(app: BlockingApp, grants: GrantedScopes, rate: RateLimiter) -> Self {
        Self {
            app,
            grants,
            rate,
            cancelled_queue: VecDeque::new(),
            cancelled_set: HashSet::new(),
            probe_jobs: VecDeque::new(),
        }
    }

    /// Register a successfully submitted probe job (bounded capacity —
    /// overflow evicts the oldest; an evicted job is still governed by the
    /// daemon's quota/TTL, so tracking owes only session courtesy, not a
    /// hard guarantee)
    fn track_probe_job(&mut self, req: RequestId, job: u64) {
        if self.probe_jobs.len() >= PROBE_TRACK_CAP {
            self.probe_jobs.pop_front();
        }
        self.probe_jobs.push_back((req, job));
    }

    /// Take the job associated with a request ID (issues a late release on
    /// cancellation hit — once taken it is no longer tracked)
    fn take_tracked_job(&mut self, req: &RequestId) -> Option<u64> {
        let pos = self.probe_jobs.iter().position(|(r, _)| r == req)?;
        let (_, job) = self.probe_jobs.remove(pos)?;
        Some(job)
    }

    /// Unregister by job ID (after an explicit probe_cancel succeeds — EOF
    /// will not re-issue the release)
    fn forget_job(&mut self, job: u64) {
        self.probe_jobs.retain(|(_, j)| *j != job);
    }

    /// List of unreleased jobs (canceled one by one on EOF exit)
    fn outstanding_jobs(&self) -> Vec<u64> {
        self.probe_jobs.iter().map(|(_, j)| *j).collect()
    }

    fn mark_cancelled(&mut self, id: RequestId) {
        if self.cancelled_set.contains(&id) {
            return;
        }
        if self.cancelled_queue.len() >= CANCELLED_SET_CAP {
            if let Some(oldest) = self.cancelled_queue.pop_front() {
                self.cancelled_set.remove(&oldest);
            }
        }
        self.cancelled_queue.push_back(id.clone());
        self.cancelled_set.insert(id);
    }

    fn take_cancelled(&mut self, id: &RequestId) -> bool {
        if self.cancelled_set.contains(id) {
            self.cancelled_set.remove(id);
            self.cancelled_queue.retain(|x| x != id);
            true
        } else {
            false
        }
    }
}

/// Process one line -> a reply to write to stdout (None = silence —
/// notifications / client replies / cancelled requests produce no output).
/// Malformed messages answer -32700/-32600 (id unknown, so answered with
/// null — per JSON-RPC 2.0).
fn handle_line(state: &mut ServerState, line: &str) -> Option<JsonRpcEnvelope> {
    match mcp::parse_line(line) {
        Err(err) => Some(mcp::error_response(None, &err)),
        Ok(None) => None,
        Ok(Some(IncomingMessage::Response { .. })) => None,
        Ok(Some(IncomingMessage::Notification { method, params })) => {
            if method == mcp::methods::CANCELLED_NOTIFICATION {
                if let Some(notice) = mcp::parse_cancelled(params.as_ref()) {
                    // Late cancellation (request already answered): if the
                    // associated probe job is still outstanding, issue the
                    // late release now — resources are returned with the
                    // cancellation and do not outlive it
                    if let Some(job) = state.take_tracked_job(&notice.request_id) {
                        release_probe_job(state, job);
                    }
                    state.mark_cancelled(notice.request_id);
                }
            }
            None
        }
        Ok(Some(IncomingMessage::Request { id, method, params })) => {
            let outcome = dispatch_request(state, &id, &method, params.as_ref());
            // Cancellation semantics: a cancellation received during
            // processing -> discard the reply (never write it). If the
            // request already submitted a probe job (race where cancellation
            // arrives before the reply), issue a late release — the caller
            // never seeing job_id does not mean the job may go unclaimed
            if state.take_cancelled(&id) {
                if let Some(job) = state.take_tracked_job(&id) {
                    release_probe_job(state, job);
                }
                return None;
            }
            Some(match outcome {
                Ok(result) => mcp::result_response(&id, &result),
                Err(err) => mcp::error_response(Some(&id), &err),
            })
        }
    }
}

/// Request dispatch: discover is a probe surface (no version declaration
/// required); everything else goes through the per-request version gate. A
/// tool execution failure is an in-band reply (isError:true) — only
/// protocol-level malformation goes through JSON-RPC error.
fn dispatch_request(
    state: &mut ServerState,
    id: &RequestId,
    method: &str,
    params: Option<&JsonRpcParams>,
) -> Result<JsonRpcResult, JsonRpcError> {
    let classified =
        mcp::classify_request(method).ok_or_else(|| JsonRpcError::method_not_found(method))?;
    match classified {
        ServerMethod::Discover => Ok(mcp::discover_result()),
        ServerMethod::ToolsList => {
            mcp::check_request_version(params)?;
            Ok(JsonRpcResult::new(rillane_app::tools::tools_list_result()))
        }
        ServerMethod::ToolsCall => {
            mcp::check_request_version(params)?;
            let args = params.ok_or_else(|| {
                JsonRpcError::invalid_params("tools/call needs params")
                    .with_code_data("mcp.input.required", serde_json::json!({"field": "params"}))
            })?;
            let name = args.get("name").and_then(Value::as_str).ok_or_else(|| {
                JsonRpcError::invalid_params("tools/call needs a tool name")
                    .with_code_data("mcp.input.required", serde_json::json!({"field": "name"}))
            })?;
            // The scope gate and rate gate (RIL-068) precede argument
            // validation: authorization reads only the server-side tier from
            // the tool catalog — request-surface fields (claimed
            // authorization / scope / granted, etc.) and tool annotations
            // never participate in the decision; a rejected request does not
            // enter validation/execution and does not consume quota. An
            // unknown name has no tier to speak of — it falls back to
            // build_operation's -32602.
            if let Some(tool) = rillane_app::tools::tool(name) {
                if !state.grants.grants(tool.scope) {
                    eprintln!(
                        "rillane-mcp: denied {} (requires {})",
                        name,
                        authz::scope_name(tool.scope)
                    );
                    return Err(authz::scope_denied_error(tool.scope));
                }
                if !state.rate.try_acquire_at(std::time::Instant::now()) {
                    eprintln!("rillane-mcp: rate limited ({})", name);
                    return Err(authz::rate_limited_error(state.rate.window()));
                }
            }
            let arguments = args.get("arguments").cloned().map(JsonRpcParams::new);
            let (op, _tool) = dispatch::build_operation(name, arguments.as_ref())?;
            // Explicit cancellation surface (RIL-071): a successful cancel
            // unregisters the job — EOF will not re-issue the release
            let explicitly_cancelled = match &op {
                AppOperation::ProbeCancel { id: job } => Some(*job),
                _ => None,
            };
            let started = std::time::Instant::now();
            let reply = state.app.execute(op);
            // Probe-job registration (RIL-071): a successful submission
            // associates (request, job) — a late release is issued on a
            // cancellation hit or session exit; a rejection produces no job
            // (service-surface contract), and a failed reply has nothing to
            // register
            if name == "probe_submit" {
                if let Ok(ok_reply) = &reply {
                    if let Some(job) = ok_reply
                        .json()
                        .and_then(|j| j.get("job_id"))
                        .and_then(Value::as_u64)
                    {
                        state.track_probe_job(id.clone(), job);
                    }
                }
            }
            if name == "probe_cancel" && reply.is_ok() {
                if let Some(job) = explicitly_cancelled {
                    state.forget_job(job);
                }
            }
            eprintln!(
                "rillane-mcp: tool {} executed in {:?}",
                name,
                started.elapsed()
            );
            Ok(match reply {
                Ok(reply) => dispatch::call_result(&reply),
                Err(err) => log_and_result(name, &err),
            })
        }
    }
}

/// Execution failure: log to stderr (stable code only, no context body —
/// the body may carry sensitive surfaces such as targets/addresses), and
/// answer in-band with isError:true.
fn log_and_result(tool: &str, err: &AppError) -> JsonRpcResult {
    eprintln!("rillane-mcp: tool {} failed with code {}", tool, err.code);
    rillane_app::tools::result_from_error(err)
}

/// Session-courtesy release (RIL-071): issue a late cancel for probe jobs
/// submitted but not yet released by this session. This is not a tool call —
/// it bypasses the scope/rate gates and consumes no quota (a session that
/// could leave a job behind must hold the probe tier: the scope gate already
/// guarded submission); best-effort — failures log only the stable code
/// (the body may carry target surfaces), and the jobs are governed by the
/// daemon's quota/TTL anyway.
fn release_probe_job(state: &mut ServerState, job: u64) {
    match state.app.execute(AppOperation::ProbeCancel { id: job }) {
        Ok(_) => eprintln!("rillane-mcp: probe job {job} released"),
        Err(err) => {
            eprintln!(
                "rillane-mcp: probe job {job} release failed with code {}",
                err.code
            )
        }
    }
}

/// Release all unreleased jobs (EOF exit path) — returns the number of
/// late releases for test assertions; registrations are cleared along with
/// session teardown (the tracking surface is consumed)
fn release_outstanding_jobs(state: &mut ServerState) -> usize {
    let outstanding = state.outstanding_jobs();
    for job in &outstanding {
        release_probe_job(state, *job);
    }
    state.probe_jobs.clear();
    outstanding.len()
}

fn main() {
    let cli = Cli::parse();
    let config = match rillane_config::RillaneConfig::load_from_path(&cli.config) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("rillane-mcp: config load failed: {err}");
            std::process::exit(1);
        }
    };
    let base = cli
        .endpoint
        .unwrap_or_else(|| format!("http://{}", config.control.api_bind));
    let token = cli.token.or(config.control.admin_token.clone());
    // Startup-time parse of the authorization tier (RIL-068) — an unknown
    // tier name / empty string exits; no running in a broken state
    let grants = match GrantedScopes::parse(&cli.scope) {
        Ok(grants) => grants,
        Err(reason) => {
            eprintln!("rillane-mcp: invalid --scope: {reason}");
            std::process::exit(1);
        }
    };
    let rate = RateLimiter::new(
        cli.rate_limit,
        std::time::Duration::from_secs(RATE_WINDOW_SECS),
        std::time::Instant::now(),
    );
    let app = match BlockingApp::new(&base, token.as_deref()) {
        Ok(app) => app,
        Err(err) => {
            eprintln!(
                "rillane-mcp: invalid control endpoint: {} ({})",
                err.code, err.context
            );
            std::process::exit(1);
        }
    };
    eprintln!(
        "rillane-mcp: stdio adapter started (protocol {}, scopes <{}>, no listener port)",
        mcp::PROTOCOL_VERSION,
        cli.scope
    );
    let mut state = ServerState::new(app, grants, rate);
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                eprintln!("rillane-mcp: stdin read error: {err}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(outgoing) = handle_line(&mut state, &line) {
            // stdout carries protocol only (serde serialization failure is
            // impossible — replies are constructed Values; if it happens,
            // exit as a fatal error rather than write a truncated line)
            let text = serde_json::to_string(&outgoing).unwrap_or_else(|err| {
                eprintln!("rillane-mcp: reply serialization failed: {err}");
                std::process::exit(1);
            });
            println!("{text}");
        }
    }
    eprintln!("rillane-mcp: stdin closed, exiting");
    // Clean exit on EOF (RIL-071): unreleased probe jobs submitted by this
    // session get a late cancel one by one (best-effort — if the daemon is
    // down, only the stable code is logged); the jobs are governed by the
    // daemon's quota/TTL anyway, so the late cancel is session courtesy:
    // probes do not outlive the session
    let released = release_outstanding_jobs(&mut state);
    if released > 0 {
        eprintln!("rillane-mcp: released {released} probe job(s) at exit");
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests;
