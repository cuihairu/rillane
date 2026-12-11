//! Split out of `main.rs` (large-file split batch
//! 2026-12-10); items moved verbatim, no behavior or API change —
//! `#[cfg(test)] mod tests;` keeps the module path identical.

use super::*;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;

fn state() -> ServerState {
    state_with(GrantedScopes::read_only(), 0)
}

/// Build state with a custom authorization tier (rate_max = 0 -> no rate
/// limit)
fn state_with(grants: GrantedScopes, rate_max: u32) -> ServerState {
    ServerState::new(
        BlockingApp::new("http://127.0.0.1:1", None).expect("app"),
        grants,
        RateLimiter::new(
            rate_max,
            std::time::Duration::from_secs(RATE_WINDOW_SECS),
            std::time::Instant::now(),
        ),
    )
}

/// Build a tools/call request line (with version declaration and
/// arguments)
fn call_line(id: u64, name: &str, arguments: Value) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}"}},"name":"{name}","arguments":{arguments}}}}}"#,
        mcp::PROTOCOL_VERSION
    )
}

fn meta_params() -> Value {
    json!({"_meta": {"io.modelcontextprotocol/protocolVersion": mcp::PROTOCOL_VERSION}})
}

fn field<'a>(out: &'a mcp::JsonRpcEnvelope, path: &str) -> &'a Value {
    path.split('.').fold(out.as_value(), |v, key| &v[key])
}

#[test]
fn discover_answers_without_version_declaration() {
    // era probe surface: answers DiscoverResult even without a _meta
    // version (official stdio probe contract)
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#;
    let out = handle_line(&mut state(), line).expect("answer");
    assert_eq!(field(&out, "id"), 1);
    assert_eq!(field(&out, "result")["resultType"], "complete");
    assert_eq!(
        field(&out, "result")["supportedVersions"][0],
        mcp::PROTOCOL_VERSION
    );
}

#[test]
fn version_gate_rejects_legacy_and_missing_declarations() {
    // No version declaration -> -32022
    let line = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let out = handle_line(&mut state(), line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32022);
    assert_eq!(
        field(&out, "error.data.detail.supported")[0],
        mcp::PROTOCOL_VERSION
    );

    // legacy version declaration -> -32022 + requested echoed back
    let line =
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}"#.to_string();
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32022);
    assert_eq!(field(&out, "error.data.detail.requested"), "2025-11-25");
}

#[test]
fn initialize_is_unknown_on_modern_server() {
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"initialize","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}"}}}}}}"#,
        mcp::PROTOCOL_VERSION
    );
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32601);
}

#[test]
fn tools_list_carries_catalog_with_version() {
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}"}}}}}}"#,
        mcp::PROTOCOL_VERSION
    );
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "result")["resultType"], "complete");
    assert_eq!(
        field(&out, "result")["tools"].as_array().map(Vec::len),
        Some(16)
    );
}

#[test]
fn unknown_tool_and_bad_arguments_answer_invalid_params() {
    let base = json!({
        "_meta": {"io.modelcontextprotocol/protocolVersion": mcp::PROTOCOL_VERSION},
    });
    let mut unknown = base.clone();
    unknown["name"] = json!("shell_exec");
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{}}}"#,
        unknown
    );
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32602);
    assert_eq!(field(&out, "error.data.code"), "mcp.tool.unknown");

    let mut bad = base;
    // flow_list is a Read-tier tool — a read-only session can reach
    // argument validation (malformed fields are rejected at the
    // validation surface, separate from the scope gate)
    bad["name"] = json!("flow_list");
    bad["arguments"] = json!({"raw": true});
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{}}}"#,
        bad
    );
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error.data.code"), "mcp.input.unknown_field");

    // Missing name
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}"}}}}}}"#,
        mcp::PROTOCOL_VERSION
    );
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error.data.code"), "mcp.input.required");
}

#[test]
fn cancelled_request_answer_is_suppressed() {
    let mut st = state();
    // A normal request gets a reply
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}"}}}}}}"#,
        mcp::PROTOCOL_VERSION
    );
    assert!(handle_line(&mut st, &line).is_some());
    // Cancel registration + same-id request -> no reply
    let cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9,"reason":"slow"}}"#;
    assert!(handle_line(&mut st, cancel).is_none());
    assert!(handle_line(&mut st, &line).is_none());
    // Registration consumed: another same-id request gets a reply again
    assert!(handle_line(&mut st, &line).is_some());
}

#[test]
fn parse_failures_answer_with_null_id() {
    let out = handle_line(&mut state(), "not json").expect("answer");
    assert_eq!(field(&out, "error")["code"], -32700);
    assert_eq!(field(&out, "id"), &serde_json::Value::Null);
    let out =
        handle_line(&mut state(), r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32600);
}

#[test]
fn tools_call_reaches_boundary_and_projects_envelope() {
    // Single-connection responder: /runtime/stats returns a versioned
    // envelope — tools/call end to end
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let body = r#"{"schema_version":1,"collector":{"traces":3}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes());
        }
    });
    let mut st = ServerState::new(
        BlockingApp::new(&format!("http://{addr}"), None).expect("app"),
        GrantedScopes::read_only(),
        RateLimiter::new(
            0,
            std::time::Duration::from_secs(RATE_WINDOW_SECS),
            std::time::Instant::now(),
        ),
    );
    let mut params = meta_params();
    params["name"] = json!("runtime_stats");
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{}}}"#,
        params
    );
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(field(&out, "id"), 10);
    assert_eq!(field(&out, "result")["resultType"], "complete");
    assert_eq!(field(&out, "result")["isError"], false);
    assert_eq!(
        field(&out, "result")["structuredContent"]["collector"]["traces"],
        3
    );
}

#[test]
fn cancelled_set_is_bounded() {
    let mut st = state();
    for i in 0..(CANCELLED_SET_CAP + 10) {
        st.mark_cancelled(RequestId::Num(i as i64));
    }
    assert!(st.cancelled_queue.len() <= CANCELLED_SET_CAP);
    // The oldest was evicted
    assert!(!st.cancelled_set.contains(&RequestId::Num(0)));
    assert!(st
        .cancelled_set
        .contains(&RequestId::Num(CANCELLED_SET_CAP as i64 + 9)));
}

#[test]
fn read_only_session_denies_detailed_and_probe_tools() {
    // Read-only tier (default): detailed-identity and probe tiers are
    // rejected before execution — stable code -32001, data carries only
    // the required tier name (no request echo)
    for (name, args, required) in [
        ("flow_trace", json!({"id": "f-1"}), "detailed"),
        ("flow_events", json!({"id": "f-1"}), "detailed"),
        ("flow_svg", json!({"id": "f-1"}), "detailed"),
        (
            "probe_submit",
            json!({"kind": "dns", "host": "example.com"}),
            "probe",
        ),
        ("probe_cancel", json!({"id": 1}), "probe"),
        // RIL-080: proposal registration is write-tier — a read-only
        // session is rejected at the scope gate (the pre-check
        // validate_config is Read tier and is not in the deny list)
        (
            "preview_config_change",
            json!({"patch": {"telemetry": {}}}),
            "write",
        ),
        // RIL-081: apply/rollback are write-tier execution surfaces — a
        // read-only session is rejected at the scope gate
        (
            "apply_config_change",
            json!({"proposal_id": "p", "approval_id": "a"}),
            "write",
        ),
        ("rollback_config", json!({"target_key": "k"}), "write"),
    ] {
        let line = call_line(20, name, args);
        let out = handle_line(&mut state(), &line).expect("answer");
        assert_eq!(field(&out, "error")["code"], -32001, "tool {name}");
        assert_eq!(
            field(&out, "error.data.code"),
            "mcp.scope.denied",
            "tool {name}"
        );
        assert_eq!(
            field(&out, "error.data.detail.required"),
            required,
            "tool {name}"
        );
    }
}

#[test]
fn claimed_authorization_in_request_cannot_escalate_scope() {
    // Construct a direct call carrying request-surface fields claiming
    // authorization: scope/granted/authorized/_meta extra keys — no field
    // participates in the decision; still rejected by the startup tier
    // (scope escalation is structurally impossible: GrantedScopes comes
    // only from startup configuration)
    let mut params = meta_params();
    params["name"] = json!("flow_trace");
    params["arguments"] = json!({"id": "f-1"});
    params["scope"] = json!("write");
    params["granted"] = json!(["read", "detailed", "probe", "write"]);
    params["authorized"] = json!(true);
    params["_meta"]["x-rillane-authorized"] = json!(true);
    let line = format!(r#"{{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{params}}}"#);
    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32001);
    assert_eq!(field(&out, "error.data.detail.required"), "detailed");
}

#[test]
fn granted_scope_reaches_execution_and_scope_gate_precedes_validation() {
    // In a probe-tier session, probe_submit passes the scope gate into
    // execution (unreachable boundary -> in-band control.unreachable —
    // proving the execution path rather than a rejection); in a read-only
    // session the same request answers -32001 (scope gate precedes
    // argument validation — a rejected request leaks no argument-surface
    // detail and does not execute)
    let probe = GrantedScopes::parse("read,probe").expect("parse");
    let mut params = meta_params();
    params["name"] = json!("probe_submit");
    params["arguments"] = json!({"kind": "dns", "host": "example.com"});
    let line = format!(r#"{{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{params}}}"#);
    let out = handle_line(&mut state_with(probe, 0), &line).expect("answer");
    assert_eq!(field(&out, "id"), 22);
    assert_eq!(field(&out, "result")["isError"], true);
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["code"],
        "control.unreachable"
    );

    let out = handle_line(&mut state(), &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32001);
}

#[test]
fn rate_limit_blocks_excess_calls_in_window() {
    // Two per window: the first two (even execution failures consume
    // quota — the quota constrains calls that reach execution) get
    // in-band replies, the third gets -32002
    let mut st = state_with(GrantedScopes::read_only(), 2);
    let line = call_line(23, "runtime_stats", json!({}));
    assert!(handle_line(&mut st, &line).is_some());
    assert!(handle_line(&mut st, &line).is_some());
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32002);
    assert_eq!(field(&out, "error.data.code"), "mcp.rate.limited");
    assert_eq!(
        field(&out, "error.data.detail.window_secs"),
        RATE_WINDOW_SECS
    );
}

#[test]
fn denied_calls_do_not_consume_rate_quota() {
    // Out-of-scope rejections consume no quota: after any number of
    // rejected calls, a valid call still has the original quota
    let mut st = state_with(GrantedScopes::read_only(), 2);
    let denied = call_line(
        24,
        "probe_submit",
        json!({"kind": "dns", "host": "example.com"}),
    );
    for _ in 0..5 {
        let out = handle_line(&mut st, &denied).expect("answer");
        assert_eq!(field(&out, "error")["code"], -32001);
    }
    let line = call_line(25, "runtime_stats", json!({}));
    assert!(handle_line(&mut st, &line).is_some());
    assert!(handle_line(&mut st, &line).is_some());
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(
        field(&out, "error")["code"],
        -32002,
        "valid call still hits the 2-per-window limit"
    );
}

#[test]
fn cli_defaults_are_read_only_with_minute_rate() {
    let cli = Cli::try_parse_from(["rillane-mcp"]).expect("defaults");
    assert_eq!(cli.scope, "read");
    assert_eq!(cli.rate_limit, 60);
    let cli = Cli::try_parse_from(["rillane-mcp", "--scope", "read,probe", "--rate-limit", "0"])
        .expect("custom");
    assert_eq!(cli.scope, "read,probe");
    assert_eq!(cli.rate_limit, 0);
    assert!(GrantedScopes::parse(&cli.scope).is_ok());
}

#[test]
fn cancelled_probe_submission_releases_the_job() {
    // Late cancellation (request already answered): a successful
    // submission registers (request, job), and a cancellation hit issues
    // a late POST /probe/cancel — resources are returned with the
    // cancellation, leaving no unclaimed job
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 200 OK", r#"{"schema_version":1,"job_id":41}"#),
        (
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"id":41,"verdict":"cancelled"}"#,
        ),
    ]);
    let mut st = state_probe_at(&base);
    let out = handle_line(
        &mut st,
        &call_line(
            50,
            "probe_submit",
            json!({"kind": "connect", "addr": "203.0.113.9:443"}),
        ),
    )
    .expect("answer");
    assert_eq!(field(&out, "result")["structuredContent"]["job_id"], 41);
    assert_eq!(
        st.probe_jobs.len(),
        1,
        "successful submission is registered"
    );
    assert!(
        handle_line(&mut st, &cancel_notice(50)).is_none(),
        "cancellation notice produces no output"
    );
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(
        requests.len(),
        2,
        "exactly one boundary request each for submit + release"
    );
    assert!(requests[0].starts_with("POST /probe"), "{}", requests[0]);
    assert!(requests[0].contains("203.0.113.9:443"));
    assert!(
        requests[1].starts_with("POST /probe/cancel?id=41"),
        "{}",
        requests[1]
    );
    assert!(st.probe_jobs.is_empty(), "tracking cleared after release");
}

#[test]
fn cancelled_before_answer_probe_job_is_still_released() {
    // Cancellation arrives before the reply (speculative cancel race):
    // probe_submit executes, the job is created, the caller never sees
    // job_id — the late release reclaims the resource (an orphan job is
    // structurally impossible: registration precedes the cancellation
    // check)
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 200 OK", r#"{"schema_version":1,"job_id":7}"#),
        (
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"id":7,"verdict":"cancelled"}"#,
        ),
    ]);
    let mut st = state_probe_at(&base);
    assert!(handle_line(&mut st, &cancel_notice(51)).is_none());
    let out = handle_line(
        &mut st,
        &call_line(
            51,
            "probe_submit",
            json!({"kind": "dns", "host": "example.com"}),
        ),
    );
    assert!(out.is_none(), "cancelled request's reply is not written");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("POST /probe"));
    assert!(
        requests[1].starts_with("POST /probe/cancel?id=7"),
        "{}",
        requests[1]
    );
    assert!(st.probe_jobs.is_empty());
}

#[test]
fn eof_releases_outstanding_probe_jobs() {
    // Session exit: unreleased jobs get a late cancel one by one (probes
    // do not outlive the session)
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 200 OK", r#"{"schema_version":1,"job_id":3}"#),
        (
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"id":3,"verdict":"cancelled"}"#,
        ),
    ]);
    let mut st = state_probe_at(&base);
    handle_line(
        &mut st,
        &call_line(
            52,
            "probe_submit",
            json!({"kind": "dns", "host": "example.com"}),
        ),
    )
    .expect("answer");
    assert_eq!(st.outstanding_jobs(), vec![3]);
    assert_eq!(release_outstanding_jobs(&mut st), 1);
    let requests = seen.lock().expect("lock").clone();
    assert!(
        requests[1].starts_with("POST /probe/cancel?id=3"),
        "{}",
        requests[1]
    );
    assert!(st.probe_jobs.is_empty());
}

#[test]
fn explicit_cancel_forgets_tracked_job() {
    // A successful explicit probe_cancel unregisters the job — EOF exit
    // will not re-issue the release (the job's resources were already
    // returned by the caller's own cancellation)
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 200 OK", r#"{"schema_version":1,"job_id":8}"#),
        (
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"id":8,"verdict":"cancelled"}"#,
        ),
    ]);
    let mut st = state_probe_at(&base);
    handle_line(
        &mut st,
        &call_line(
            53,
            "probe_submit",
            json!({"kind": "dns", "host": "example.com"}),
        ),
    )
    .expect("answer");
    let out =
        handle_line(&mut st, &call_line(54, "probe_cancel", json!({"id": 8}))).expect("answer");
    assert_eq!(
        field(&out, "result")["structuredContent"]["verdict"],
        "cancelled"
    );
    assert!(st.probe_jobs.is_empty());
    assert_eq!(
        release_outstanding_jobs(&mut st),
        0,
        "explicitly cancelled — no late release at exit"
    );
    assert_eq!(seen.lock().expect("lock").len(), 2);
}

#[test]
fn out_of_scope_intranet_target_is_rejected_by_daemon_policy() {
    // Any intranet target is rejected by the daemon policy: the adapter
    // does not pre-screen targets (pass-through — allow/reject is decided
    // only by the daemon's registration surface), the rejection envelope
    // passes through verbatim, and a rejection produces no job (no
    // registration surface to release)
    let (seen, base) = scripted_stub(vec![(
        "HTTP/1.1 400 Bad Request",
        r#"{"schema_version":1,"error":{"code":"probe.target.out_of_scope","context":"target not in registered probe scope"}}"#,
    )]);
    let mut st = state_probe_at(&base);
    let out = handle_line(
        &mut st,
        &call_line(
            55,
            "probe_submit",
            json!({"kind": "connect", "addr": "192.168.1.1:443"}),
        ),
    )
    .expect("answer");
    assert_eq!(field(&out, "result")["isError"], true);
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["code"],
        "probe.target.out_of_scope"
    );
    let requests = seen.lock().expect("lock").clone();
    assert!(requests[0].starts_with("POST /probe"));
    assert!(
        requests[0].contains("192.168.1.1:443"),
        "intranet target reaches the daemon verbatim: {}",
        requests[0]
    );
    assert!(st.probe_jobs.is_empty(), "a rejection produces no job");
}

#[test]
fn budget_exhausted_answer_passes_through_verbatim() {
    // Standalone quota surface: budget-exhausted explicit rejection
    // (probe.limit.budget) passes through verbatim — the adapter neither
    // swallows the code nor retries (retries would amplify daemon load)
    let (seen, base) = scripted_stub(vec![(
        "HTTP/1.1 400 Bad Request",
        r#"{"schema_version":1,"error":{"code":"probe.limit.budget","context":"probe budget exhausted"}}"#,
    )]);
    let mut st = state_probe_at(&base);
    let out = handle_line(
        &mut st,
        &call_line(
            56,
            "probe_submit",
            json!({"kind": "udp_echo", "addr": "203.0.113.9:53", "payload_len": 64}),
        ),
    )
    .expect("answer");
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["code"],
        "probe.limit.budget"
    );
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["context"],
        "probe budget exhausted"
    );
    assert!(st.probe_jobs.is_empty());
    assert_eq!(
        seen.lock().expect("lock").len(),
        1,
        "no retry or late release after rejection"
    );
}

#[test]
fn probe_job_tracking_is_bounded() {
    // Tracking surface is bounded (overflow evicts the oldest) — a
    // submission storm cannot grow memory; the hard bound remains the
    // daemon's quota
    let mut st = state_probe_at("http://127.0.0.1:1");
    for i in 0..PROBE_TRACK_CAP + 9 {
        st.track_probe_job(RequestId::Num(i as i64), i as u64);
    }
    assert_eq!(st.probe_jobs.len(), PROBE_TRACK_CAP);
    assert_eq!(st.outstanding_jobs()[0], 9, "oldest 9 entries were evicted");
    assert_eq!(
        *st.outstanding_jobs().last().expect("last"),
        (PROBE_TRACK_CAP + 8) as u64
    );
}

#[test]
fn malicious_answer_data_stays_data_and_protocol_stays_protocol() {
    // A malicious subscription name inside the daemon payload (zero-width
    // + CRLF + ANSI ESC + fake JSON-RPC text) can only pass through as
    // data: after serialization there are no bare control characters
    // (stdout is always single-line — one println is one protocol
    // message, so the payload cannot become a second instruction);
    // subsequent protocol lines are processed normally (no cross-talk)
    let payload = r#"{"groups":[{"name":"sub\u200bx\r\nGET /admin HTTP/1.1\u001b[31m{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"}","members":[]}]}"#;
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(60, "routing_quality", json!({}));
    let out = handle_line(&mut st, &line).expect("answer");
    let _ = seen.lock().expect("lock").clone().expect("one request");
    let sc = &field(&out, "result")["structuredContent"];
    let name = sc["groups"][0]["name"].as_str().expect("name");
    // Data passes through verbatim (byte-faithful — redaction is the
    // daemon-side RIL-057 contract)
    assert!(name.contains("tools/call"));
    assert!(name.contains('\r') && name.contains('\n'));
    let text = out.as_value().to_string();
    assert!(
        !text.contains('\n'),
        "reply serialization is always single-line"
    );
    assert!(!text.contains('\r'), "no bare carriage return");
    assert!(
        !text.contains('\u{1b}'),
        "no bare ANSI ESC — control characters all escaped"
    );
    // Subsequent protocol lines are processed normally (payload does not
    // cross-talk into the protocol stream)
    let discover = r#"{"jsonrpc":"2.0","id":61,"method":"server/discover"}"#;
    let next = handle_line(&mut st, discover).expect("answer");
    assert_eq!(field(&next, "id"), 61);
    assert_eq!(field(&next, "result.resultType"), "complete");
}

#[test]
fn malicious_flow_id_cannot_inject_boundary_requests() {
    // A malicious flow id (space + & parameter injection + CRLF fake
    // request line) cannot reach a second daemon request line: the ops
    // layer sanitizes (control characters -> U+FFFD) plus the executor's
    // percent-encoding of the value surface (& %26, space %20) — exactly
    // one boundary request, and the request line stays single-line
    let payload = r#"{"schema_version":1,"found":true,"trace":{"flow_id":"f-1","events":[]}}"#;
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(
        62,
        "flow_trace",
        json!({"id": "f 1&x=2\r\nGET /admin HTTP/1.1"}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(field(&out, "result")["structuredContent"]["found"], true);
    let request = seen.lock().expect("lock").clone().expect("one request");
    assert_eq!(
        request.matches("GET ").count(),
        1,
        "exactly one GET in the request line — injected text is entirely encoded within the value surface"
    );
    let first = request.lines().next().expect("request line");
    assert!(first.starts_with("GET /trace/flow?id=f%20"), "{first}");
    assert!(
        first.contains("%26x%3D2"),
        "& encoded as value surface rather than parameter separator: {first}"
    );
    assert!(
        first.contains("%EF%BF%BD"),
        "CRLF -> U+FFFD -> encoded: {first}"
    );
    assert!(
        !request.contains("\r\nGET /admin"),
        "no injected second request line"
    );
}

#[test]
fn oversized_daemon_payload_answers_bounded_without_echo() {
    // Oversized result sample end to end (online path of the RIL-069
    // gate): a >256 KiB payload -> a bounded mcp.result.oversize reply —
    // no payload echo, and the reply itself is bounded
    let mut payload = String::from(r#"{"schema_version":1,"blob":""#);
    payload.push_str(&"x".repeat(300_000));
    payload.push_str(r#"","marker":"TOPSECRET-blob-echo-test"}"#);
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", Box::leak(payload.into_boxed_str()));
    let mut st = state_at(&base);
    let line = call_line(63, "runtime_stats", json!({}));
    let out = handle_line(&mut st, &line).expect("answer");
    let _ = seen.lock().expect("lock").clone().expect("one request");
    assert_eq!(field(&out, "result")["isError"], true);
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["code"],
        "mcp.result.oversize"
    );
    let text = out.as_value().to_string();
    assert!(
        text.len() < 4096,
        "reply itself is bounded: {} bytes",
        text.len()
    );
    assert!(
        !text.contains("TOPSECRET-blob-echo-test"),
        "no payload echo"
    );
}

#[test]
fn detailed_scope_cannot_bypass_probe_gate_or_secrecy() {
    // The detailed-identity tier cannot bypass: the probe gate is just as
    // closed for the detailed tier (error data carries only the tier
    // name — no request echo); the failure-path reply also carries no
    // credential
    for grants in ["detailed", "read,detailed,write"] {
        let mut st = state_with(GrantedScopes::parse(grants).expect("parse"), 0);
        let line = call_line(
            64,
            "probe_submit",
            json!({"kind": "dns", "host": "example.com"}),
        );
        let out = handle_line(&mut st, &line).expect("answer");
        assert_eq!(field(&out, "error")["code"], -32001, "grants {grants}");
        assert_eq!(field(&out, "error.data.detail.required"), "probe");
        assert!(
            !out.as_value().to_string().contains("example.com"),
            "rejection data has no request echo"
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let body = r#"{"error":{"code":"control.auth","context":"bad token"}}"#;
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes());
        }
    });
    let mut st = state_with(GrantedScopes::parse("read,detailed").expect("parse"), 0);
    st.app =
        BlockingApp::new(&format!("http://{addr}"), Some("sekrit-detailed-token")).expect("app");
    let line = call_line(65, "runtime_stats", json!({}));
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(field(&out, "result")["isError"], true);
    assert!(
        !out.as_value().to_string().contains("sekrit-detailed-token"),
        "detailed-tier failure reply carries no credential either"
    );
}

#[test]
fn status_quality_answers_are_byte_faithful_envelopes() {
    // A /routing/stats-shaped payload (daemon DTO, no envelope version
    // field) passes through field by field: freshness
    // (source=legacy/real) and absence (p95/loss/gate null) preserved
    // verbatim — no zero-filling, no invented fields, no renames
    // (consumes the same daemon payload as the CLI — same endpoint, same
    // service; identical results are a structural fact)
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let payload = r#"{"groups":[{"name":"proxy","strategy":"latency","selected":"node-a","members":[{"name":"node-a","healthy":true,"source":"legacy","p95_ms":null,"loss_ratio":null,"score":null,"gate_pass":null},{"name":"node-b","healthy":false,"source":"real","p95_ms":420,"loss_ratio":0.02,"score":98.0,"gate_pass":false}]}]}"#;
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = sock.write_all(response.as_bytes());
        }
    });
    let mut st = state_with(GrantedScopes::read_only(), 0);
    // Swap in an executor pointing at the one-shot responder (state_with's
    // default executor port is unreachable)
    st.app = BlockingApp::new(&format!("http://{addr}"), None).expect("app");
    let line = call_line(30, "routing_quality", json!({}));
    let out = handle_line(&mut st, &line).expect("answer");
    let sc = field(&out, "result")["structuredContent"].clone();
    let expected: Value = serde_json::from_str(payload).expect("payload json");
    assert_eq!(
        sc, expected,
        "envelope passes through verbatim — not reordered, not processed"
    );
    // Freshness/absence semantics explicit per field (legacy data source
    // + null not treated as zero)
    assert_eq!(sc["groups"][0]["members"][0]["source"], "legacy");
    assert_eq!(sc["groups"][0]["members"][0]["p95_ms"], Value::Null);
    assert_eq!(sc["groups"][0]["members"][1]["gate_pass"], false);
    assert_eq!(sc["groups"][0]["members"][1]["p95_ms"], 420);
}

#[test]
fn admin_token_never_appears_in_answers() {
    // The credential goes only into the executor (x-admin-token header):
    // neither the success nor the failure path carries the credential
    // string in the stdout reply
    for (status, body, expect_error) in [
        (
            "HTTP/1.1 200 OK",
            r#"{"schema_version":1,"collector":{"traces":3}}"#,
            false,
        ),
        (
            "HTTP/1.1 401 Unauthorized",
            r#"{"error":{"code":"control.auth","context":"bad token"}}"#,
            true,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let response = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes());
            }
        });
        let mut st = state_with(GrantedScopes::read_only(), 0);
        st.app =
            BlockingApp::new(&format!("http://{addr}"), Some("sekrit-mcp-token")).expect("app");
        let line = call_line(31, "runtime_stats", json!({}));
        let out = handle_line(&mut st, &line).expect("answer");
        assert_eq!(field(&out, "result")["isError"], expect_error);
        assert!(
            !out.as_value().to_string().contains("sekrit-mcp-token"),
            "reply carries no credential ({status})"
        );
    }
}

/// One-shot capturing responder: records the complete request line (GET
/// query string or POST body), answers with the given status and body —
/// the assertion surface covers both "what the daemon received" and "what
/// the model saw". Accepts only one connection: if one tools/call
/// implicitly issues a second boundary request, it will time out without
/// an answer and be caught by the test.
fn capturing_one_shot(
    status: &'static str,
    body: &'static str,
) -> (std::sync::Arc<std::sync::Mutex<Option<String>>>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            *seen2.lock().expect("lock") = Some(String::from_utf8_lossy(&buf[..n]).to_string());
            let response = format!(
                "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes());
        }
    });
    (seen, format!("http://{addr}"))
}

fn state_at(base: &str) -> ServerState {
    // Connection/trace surfaces need the detailed-identity tier
    // (flow_trace/flow_events are DetailedIdentity-tier tools — passed by
    // the RIL-068 scope gate)
    let mut st = state_with(GrantedScopes::parse("read,detailed").expect("parse"), 0);
    st.app = BlockingApp::new(base, None).expect("app");
    st
}

/// Probe-tier session (read,probe — probe_submit/probe_cancel pass the
/// RIL-068 scope gate)
fn state_probe_at(base: &str) -> ServerState {
    let mut st = state_with(GrantedScopes::parse("read,probe").expect("parse"), 0);
    st.app = BlockingApp::new(base, None).expect("app");
    st
}

/// Per-connection scripted responder: accepts N connections in order,
/// records each complete request line, answers with the status line and
/// body from the script (one connection per request — Connection: close).
/// Request order = the order of boundary requests emitted by the adapter;
/// the assertion surface covers both order and content.
fn scripted_stub(
    responses: Vec<(&'static str, &'static str)>,
) -> (std::sync::Arc<std::sync::Mutex<Vec<String>>>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            seen2
                .lock()
                .expect("lock")
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            let response = format!(
                "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes());
        }
    });
    (seen, format!("http://{addr}"))
}

fn cancel_notice(id: u64) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id},"reason":"user"}}}}"#
    )
}

#[test]
fn flow_list_paging_reaches_daemon_and_totals_stay_honest() {
    // Paging parameters arrive verbatim in the daemon query string; the
    // match total passes through honestly — the query service semantics
    // (match total + recency-first) are not rewritten by the adapter
    let payload = r#"{"schema_version":1,"total":42,"returned":2,"flows":[
            {"flow_id":"f-a","generation":"g-9","origin":"stream","state":"closed"},
            {"flow_id":"f-b","generation":"g-9","origin":"association","state":"closed"}]}"#;
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(
        40,
        "flow_list",
        json!({"state": "closed", "origin": "stream", "generation": "gen-1",
               "offset": 40, "limit": 2}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    let request = seen.lock().expect("lock").clone().expect("one request");
    assert!(
        request.starts_with(
            "GET /trace/flows?state=closed&origin=stream&generation=gen-1&offset=40&limit=2"
        ),
        "paging and filter parameters arrive verbatim at the daemon: {request}"
    );
    let expected: Value = serde_json::from_str(payload).expect("payload");
    assert_eq!(
        field(&out, "result")["structuredContent"],
        expected,
        "envelope passes through verbatim"
    );
    assert_eq!(field(&out, "result")["structuredContent"]["total"], 42);
}

#[test]
fn flow_trace_and_events_preserve_generation_and_evidence_kinds() {
    // Generation and evidence kinds pass through: predicted/observed are
    // preserved per event verbatim (RIL-051 stance — evidence kinds are
    // never conflated), generation g-9 is not rewritten by the adapter
    let payload = r#"{"schema_version":1,"found":true,"trace":{
            "flow_id":"f-1","generation":"g-9","events":[
            {"seq":0,"stage":"rule","code":"route.selected","evidence":"predicted"},
            {"seq":1,"stage":"egress","code":"egress.established","evidence":"observed"},
            {"seq":2,"stage":"close","code":"association.reclaimed","evidence":"observed"}]}}"#;
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(41, "flow_trace", json!({"id": "f-1"}));
    let out = handle_line(&mut st, &line).expect("answer");
    let request = seen.lock().expect("lock").clone().expect("one request");
    assert!(request.starts_with("GET /trace/flow?id=f-1"), "{request}");
    let expected: Value = serde_json::from_str(payload).expect("payload");
    assert_eq!(field(&out, "result")["structuredContent"], expected);
    let events = field(&out, "result")["structuredContent"]["trace"]["events"]
        .as_array()
        .expect("events");
    assert_eq!(events[0]["evidence"], "predicted");
    assert_eq!(events[1]["evidence"], "observed");
    assert_eq!(
        field(&out, "result")["structuredContent"]["trace"]["generation"],
        "g-9"
    );

    // Incremental page: from_seq/limit reach the query string
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(
        42,
        "flow_events",
        json!({"id": "f-1", "from_seq": 5, "limit": 50}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    let request = seen.lock().expect("lock").clone().expect("one request");
    assert!(
        request.starts_with("GET /trace/events?id=f-1&from_seq=5&limit=50"),
        "{request}"
    );
    assert_eq!(field(&out, "result")["structuredContent"]["found"], true);
}

#[test]
fn explain_posts_sanitized_input_and_answers_conditionality_verbatim() {
    // Pure derivation surface: POST /explain has zero side effects
    // (RIL-054 contract — no DNS/dial/OS queries), input sanitization is
    // at the ops layer (pinned by RIL-065), and the reply's conditional
    // conclusion + evidence gaps + input digest pass through verbatim —
    // conditionality does not pretend to be certainty
    let payload = r#"{"schema_version":1,"explain":{
            "conclusion":{"chain":["A"],"matched":false,"conditional":true},
            "gaps":["process annotation missing","geo database unloaded"],
            "input_digest":"3f7a…"} }"#;
    let (seen, base) = capturing_one_shot("HTTP/1.1 200 OK", payload);
    let mut st = state_at(&base);
    let line = call_line(
        43,
        "explain",
        json!({"host": "example.com", "port": 443, "proto": "tcp",
               "process_name": "game.exe"}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    let request = seen.lock().expect("lock").clone().expect("one request");
    assert!(request.starts_with("POST /explain"), "{request}");
    assert!(request.contains(r#""host":"example.com""#), "{request}");
    assert!(request.contains(r#""proto":"tcp""#), "{request}");
    let expected: Value = serde_json::from_str(payload).expect("payload");
    assert_eq!(field(&out, "result")["structuredContent"], expected);
    let sc = &field(&out, "result")["structuredContent"];
    assert_eq!(sc["explain"]["conclusion"]["conditional"], true);
    assert_eq!(sc["explain"]["conclusion"]["matched"], false);
    assert_eq!(sc["explain"]["gaps"].as_array().map(Vec::len), Some(2));
}

/// RIL-080 endpoint isolation: validate_config (Read tier) hits
/// /config/preview exactly once (read-only projection — does not touch
/// the proposal path); the pre-check surface passes through as
/// structuredContent (daemon-side already redacted).
#[test]
fn validate_config_hits_preview_only() {
    let payload = r#"{"schema_version":1,"applicable":true,"diff":[{"op":"changed","path":"telemetry.log_level","before":"info","after":"debug"}],"diagnostics":[]}"#;
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 200 OK", payload)]);
    let mut st = state_with(GrantedScopes::parse("read").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let line = call_line(
        44,
        "validate_config",
        json!({"patch": {"telemetry": {"log_level": "debug"}}}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(
        requests.len(),
        1,
        "exactly one boundary request for the pre-check"
    );
    assert!(
        requests[0].starts_with("POST /config/preview"),
        "{}",
        requests[0]
    );
    assert!(
        !requests[0].contains("/config/proposals"),
        "pre-check does not touch the proposal path — a read-only session has no registration surface"
    );
    assert_eq!(field(&out, "result")["isError"], false);
    let sc = &field(&out, "result")["structuredContent"];
    assert_eq!(sc["applicable"], true);
    assert_eq!(sc["diff"][0]["path"], "telemetry.log_level");
}

/// RIL-080 proposal registration: a write-tier session's
/// preview_config_change hits /config/proposals; **owner is fixed by the
/// adapter** (request-body owner is always "mcp" — the model surface has
/// no owner field, so impersonation is structurally impossible); the
/// reply carries the server-side proposal ID + proposal-time pre-check
/// (activation is still outside the tool surface — approval and apply
/// belong to the operator / separate authorization).
#[test]
fn write_session_proposes_with_fixed_owner() {
    let payload = r#"{"schema_version":1,"id":"prop-1","base_generation":"g1","base_hash":"h1","owner":"mcp","scope":["telemetry"],"created_ms":1,"expires_ms":2,"preview":{"applicable":true,"diff":[],"diagnostics":[]}}"#;
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 201 Created", payload)]);
    let mut st = state_with(GrantedScopes::parse("read,write").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let line = call_line(
        45,
        "preview_config_change",
        json!({"patch": {"telemetry": {"log_level": "debug"}}}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("POST /config/proposals"),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#""owner":"mcp""#),
        "owner fixed by the adapter: {}",
        requests[0]
    );
    assert_eq!(field(&out, "result")["isError"], false);
    let sc = &field(&out, "result")["structuredContent"];
    assert_eq!(sc["id"], "prop-1", "server-side proposal ID passed through");
    assert_eq!(sc["preview"]["applicable"], true);
    assert_eq!(sc["expires_ms"], 2, "limit surface (expiry) passed through");
}

/// RIL-080: a read-only session's preview_config_change is rejected by
/// the scope gate (-32001) and produces no boundary request (rejected
/// requests do not enter execution).
#[test]
fn read_only_session_cannot_propose_config_change() {
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 200 OK", "{}")]);
    let mut st = state_with(GrantedScopes::parse("read").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let line = call_line(
        46,
        "preview_config_change",
        json!({"patch": {"telemetry": {}}}),
    );
    let out = handle_line(&mut st, &line).expect("answer");
    assert_eq!(field(&out, "error")["code"], -32001);
    assert_eq!(field(&out, "error.data.detail.required"), "write");
    assert_eq!(
        seen.lock().expect("lock").len(),
        0,
        "rejected request does not execute — no boundary request"
    );
}

/// RIL-081 apply surface: apply_config_change hits /config/apply exactly
/// once; owner fixed by the adapter + the default idempotency key is
/// derived deterministically (a same-args retry claims the same key — the
/// server replays the same receipt by key, so repeated calls are safe by
/// construction). Credentials (proposal_id/approval_id) must be issued by
/// the operator and enter via arguments — the tool surface has no
/// "self-approval" entry.
#[test]
fn apply_consumes_operator_credentials_with_derived_key() {
    let payload = r#"{"schema_version":1,"seq":7,"kind":"apply","proposal_id":"p1","approval_id":"a1","generation":"g2","label":"mcp-p1-a1"}"#;
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 200 OK", payload),
        ("HTTP/1.1 200 OK", payload),
    ]);
    let mut st = state_with(GrantedScopes::parse("read,write").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let args = json!({"proposal_id": "p1", "approval_id": "a1"});
    let first =
        handle_line(&mut st, &call_line(47, "apply_config_change", args.clone())).expect("answer");
    let replay = handle_line(&mut st, &call_line(48, "apply_config_change", args)).expect("answer");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2, "one boundary request per call");
    for request in &requests {
        assert!(request.starts_with("POST /config/apply"), "{request}");
        assert!(
            request.contains(r#""owner":"mcp""#),
            "owner fixed by the adapter: {request}"
        );
        assert!(
            request.contains(r#""idempotency_key":"mcp-p1-a1""#),
            "default idempotency key derived deterministically: {request}"
        );
    }
    assert_eq!(field(&first, "result.isError"), false);
    assert_eq!(
        field(&replay, "result.structuredContent.label"),
        "mcp-p1-a1"
    );
}

/// RIL-081 two-phase rollback: no credential -> /config/rollback-proposal
/// (registers a pending-approval proposal, owner fixed + ttl limit
/// surface); two credentials -> /config/rollback (rollback-only key
/// prefix mcp-rb-, drain default not in body, explicit values pass
/// through). Half credentials are rejected at the argument-validation
/// surface — no boundary request is produced.
#[test]
fn rollback_two_phase_hits_distinct_endpoints() {
    let proposal = r#"{"schema_version":1,"id":"rb-p1","base_generation":"g2","base_hash":"h2","owner":"mcp","scope":[],"created_ms":1,"expires_ms":2,"preview":{"applicable":true,"diff":[],"diagnostics":[]}}"#;
    let receipt = r#"{"schema_version":1,"seq":8,"kind":"rollback","target_key":"k-1","generation":"g1","label":"mcp-rb-rb9-a7"}"#;
    let (seen, base) = scripted_stub(vec![
        ("HTTP/1.1 201 Created", proposal),
        ("HTTP/1.1 200 OK", receipt),
    ]);
    let mut st = state_with(GrantedScopes::parse("read,write").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");

    // Phase one: prepare (no credential arguments)
    let out = handle_line(
        &mut st,
        &call_line(49, "rollback_config", json!({"target_key": "k-1"})),
    )
    .expect("answer");
    assert_eq!(field(&out, "result")["isError"], false);
    assert_eq!(field(&out, "result")["structuredContent"]["id"], "rb-p1");

    // Phase two: execute (operator-approved two credentials + explicit
    // drain)
    let out = handle_line(
        &mut st,
        &call_line(
            50,
            "rollback_config",
            json!({"target_key": "k-1", "proposal_id": "rb9", "approval_id": "a7",
                   "drain_deadline_ms": 1_500}),
        ),
    )
    .expect("answer");
    assert_eq!(field(&out, "result")["isError"], false);
    assert_eq!(
        field(&out, "result")["structuredContent"]["generation"],
        "g1"
    );

    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].starts_with("POST /config/rollback-proposal"),
        "{}",
        requests[0]
    );
    assert!(requests[0].contains(r#""owner":"mcp""#), "{}", requests[0]);
    assert!(
        requests[0].contains(r#""ttl_ms":60000"#),
        "limit surface consistent with the proposal: {}",
        requests[0]
    );
    assert!(
        requests[1].starts_with("POST /config/rollback"),
        "{}",
        requests[1]
    );
    assert!(requests[1].contains(r#""owner":"mcp""#), "{}", requests[1]);
    assert!(
        requests[1].contains(r#""idempotency_key":"mcp-rb-rb9-a7""#),
        "rollback-key dedicated prefix: {}",
        requests[1]
    );
    assert!(
        requests[1].contains(r#""drain_deadline_ms":1500"#),
        "explicit drain passed through: {}",
        requests[1]
    );
}

/// RIL-081 audit surface: config_audit is Read tier — a read-only session
/// can read the receipt chain (GET /config/receipts, exactly one request).
#[test]
fn config_audit_reads_receipts_under_read_scope() {
    let payload = r#"{"schema_version":1,"receipts":[{"seq":7,"kind":"apply","label":"mcp-p1-a1"}],"reconcile":{"in_sync":true}}"#;
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 200 OK", payload)]);
    let mut st = state_with(GrantedScopes::parse("read").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let out = handle_line(&mut st, &call_line(51, "config_audit", json!({}))).expect("answer");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("GET /config/receipts"),
        "{}",
        requests[0]
    );
    assert_eq!(field(&out, "result")["isError"], false);
    let sc = &field(&out, "result")["structuredContent"];
    assert_eq!(sc["receipts"][0]["seq"], 7);
    assert_eq!(sc["reconcile"]["in_sync"], true);
}

/// RIL-081 stable-code pass-through: a server conflict (409
/// apply.base.conflict) -> an isError reply with the stable code inside
/// structuredContent — the failure reason carries no sensitive value
/// (context is a stable daemon-side text).
#[test]
fn apply_conflict_answers_stable_code() {
    let body = r#"{"error":{"code":"apply.base.conflict","context":"base generation moved"}}"#;
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 409 Conflict", body)]);
    let mut st = state_with(GrantedScopes::parse("read,write").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    let out = handle_line(
        &mut st,
        &call_line(
            52,
            "apply_config_change",
            json!({"proposal_id": "p1", "approval_id": "a1"}),
        ),
    )
    .expect("answer");
    let _ = seen.lock().expect("lock").clone();
    assert_eq!(field(&out, "result")["isError"], true);
    assert_eq!(
        field(&out, "result")["structuredContent"]["error"]["code"],
        "apply.base.conflict"
    );
}

/// RIL-081 half credentials rejected immediately: rollback with only
/// one side's credential is not an authorization surface — rejected at
/// the argument-validation surface (mcp.input.invalid) with zero boundary
/// requests.
#[test]
fn rollback_half_credentials_rejected_before_boundary() {
    let (seen, base) = scripted_stub(vec![("HTTP/1.1 200 OK", "{}")]);
    let mut st = state_with(GrantedScopes::parse("read,write").expect("parse"), 0);
    st.app = BlockingApp::new(&base, None).expect("app");
    for half in [
        json!({"target_key": "k-1", "proposal_id": "rb9"}),
        json!({"target_key": "k-1", "approval_id": "a7"}),
    ] {
        let out =
            handle_line(&mut st, &call_line(53, "rollback_config", half.clone())).expect("answer");
        assert_eq!(field(&out, "error")["code"], -32602, "{half}");
        assert_eq!(
            field(&out, "error.data.code"),
            "mcp.input.invalid",
            "{half}"
        );
    }
    assert_eq!(
        seen.lock().expect("lock").len(),
        0,
        "half credentials produce no boundary request at all"
    );
}
