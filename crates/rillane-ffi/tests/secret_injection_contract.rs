//! RIL-044 segment two: config / secret-reference injection face contract
//! (locally verifiable face).
//!
//! The pinning method for the FFI half of the acceptance clause "config /
//! secret-reference injection": `rillane_ffi_start_with_secrets` resolves
//! `${secret:<name>}` references in the YAML via a JSON secret map before
//! assembling the runtime, and proves via a **real RFC1929 auth round trip**
//! that the injected value actually takes effect (on an authenticated socks5
//! inbound: the correct secret passes authentication + the echo round trip is
//! byte-exact; a wrong value or username is rejected). The fail-closed family:
//! missing reference / malformed reference / invalid map / map drift (unused
//! keys) all yield NULL + a named stable code — never a silent substitution
//! with an empty string; the direct `rillane_ffi_start` path rejects reference
//! literals and points to the correct entry point (a reference never lands as
//! a literal password).
//!
//! Honest boundary: this gate pins the FFI parsing half; the Kotlin host half
//! (Keystore/Encrypted secret sources, `startWithSecrets` calling discipline,
//! runtime proof that secret values do not reach logs) belongs to the same
//! batch as RIL-043's device face and stays unchecked. The JNI symbol face is
//! covered by jni_symbol_face's exact gate, and the C header face by
//! contract_query_face's header gate.

use std::ffi::CStr;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const CONTROL_PORT: u16 = 27998;
const SOCKS_PORT: u16 = 27595;
const ECHO_PORT: u16 = 27596;
// Ports used only by the failure family (parse failures bind nothing; the
// non-recursive success sample must really start)
const CONTROL_PORT_B: u16 = 27999;
const SOCKS_PORT_B: u16 = 27597;
const ECHO_PORT_B: u16 = 27598;

const SECRET_VALUE: &str = "contract-secret-pw-9f31";

fn config_template(socks: u16, control: u16) -> String {
    format!(
        r#"
control:
  api_bind: 127.0.0.1:{control}
  uds_path: null
  admin_token: contract-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:{socks}
    auth:
      - username: contract-user
        password: ${{secret:ingress_pw}}
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
"#
    )
}

fn last_error() -> String {
    let raw = unsafe { rillane_ffi::rillane_ffi_last_error() };
    assert!(!raw.is_null(), "a failure face must have a last_error");
    let msg = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("UTF-8")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    msg
}

unsafe fn start_with_secrets(yaml: &str, secrets: &str) -> *mut rillane_ffi::FfiHandle {
    rillane_ffi::rillane_ffi_start_with_secrets(
        yaml.as_ptr().cast(),
        yaml.len(),
        secrets.as_ptr().cast(),
        secrets.len(),
    )
}

/// One handshake attempt: connect + RFC1928 greeting + the 2-byte method reply.
/// Returns `None` when the listener is bound but not serving yet (connection
/// refused, or the reply still outstanding at the budget) — the caller retries.
fn greeting(port: u16, budget: Duration) -> Option<TcpStream> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).ok()?;
    sock.set_read_timeout(Some(budget)).expect("read timeout");
    sock.write_all(&[0x05, 0x01, 0x02]).ok()?;
    let mut method = [0u8; 2];
    sock.read_exact(&mut method).ok()?;
    assert_eq!(
        method,
        [0x05, 0x02],
        "inbound should select the user/pass method (auth is configured)"
    );
    Some(sock)
}

/// RFC1928 method negotiation + RFC1929 username/password authentication;
/// returns (stream, auth status byte)
fn socks5_auth(port: u16, user: &str, password: &str) -> (TcpStream, u8) {
    // There's a race between start returning and the inbound task being bound
    // *and* serving: `Runtime::start` only spawns the accept loop, so the kernel
    // can complete a connect before the handler task first polls — under a loaded
    // CI runner the method reply then lands well past a single read timeout
    // (observed on run 47985529594: 3s would-block on the greeting). The bounded
    // retry therefore covers the whole greeting exchange under one wall-clock
    // deadline; a timeout still fails with a named reason.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("socks inbound served no method reply within the retry deadline");
        }
        match greeting(port, remaining.min(Duration::from_secs(3))) {
            Some(s) => break s,
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    // Handshake replies past this point must be prompt; the startup lag is gone.
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let mut auth_req = vec![0x01, user.len() as u8];
    auth_req.extend_from_slice(user.as_bytes());
    auth_req.push(password.len() as u8);
    auth_req.extend_from_slice(password.as_bytes());
    sock.write_all(&auth_req).expect("auth request");
    let mut auth = [0u8; 2];
    sock.read_exact(&mut auth).expect("auth reply");
    assert_eq!(auth[0], 0x01, "auth sub-negotiation version");
    (sock, auth[1])
}

/// CONNECT + echo round trip after successful auth (byte-exact; with
/// expect_ok=false only reads the reply without asserting)
fn connect_echo(sock: &mut TcpStream, echo_port: u16, expect_ok: bool) {
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&echo_port.to_be_bytes());
    sock.write_all(&req).expect("connect request");
    let mut rep = [0u8; 10];
    sock.read_exact(&mut rep).expect("connect reply");
    if expect_ok {
        assert_eq!(rep[1], 0x00, "CONNECT should succeed");
        sock.write_all(b"secret-echo").expect("payload");
        let mut echo = [0u8; 11];
        sock.read_exact(&mut echo).expect("echo");
        assert_eq!(
            &echo, b"secret-echo",
            "egress round trip restores bytes exactly"
        );
    }
}

/// echo listener (separate ports for test A / B, same shape as
/// contract_query_face)
fn spawn_echo(port: u16) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("echo bind");
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { break };
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap_or(0);
            let _ = sock.write_all(&buf[..n]);
            let _ = sock.flush();
        }
    })
}

// ---------------------------------------------------------------------------
// Positive face: the injected value really takes effect (auth round trip) +
// no secret leakage into the query faces
// ---------------------------------------------------------------------------

/// The injected value really takes effect: the correct secret passes RFC1929 +
/// the echo round trip; a wrong value/username is rejected; the raw strings of
/// every query face contain neither the secret value nor the reference marker
/// (no secret leakage into diagnostics).
#[test]
fn secret_ref_resolution_authenticates_real_roundtrip() {
    let _echo = spawn_echo(ECHO_PORT);
    let yaml = config_template(SOCKS_PORT, CONTROL_PORT);
    let secrets = format!(r#"{{"ingress_pw":"{SECRET_VALUE}"}}"#);
    let h = unsafe { start_with_secrets(&yaml, &secrets) };
    assert!(
        !h.is_null(),
        "complete references should start successfully"
    );

    // Correct secret: auth 0x00 + a real CONNECT echo round trip
    let (mut sock, status) = socks5_auth(SOCKS_PORT, "contract-user", SECRET_VALUE);
    assert_eq!(status, 0x00, "the injected secret should pass RFC1929 auth");
    connect_echo(&mut sock, ECHO_PORT, true);

    // Wrong secret: auth 0x01 (rejected) — the injected value is really being
    // compared, not anonymously accepted
    let (_, bad_pw) = socks5_auth(SOCKS_PORT, "contract-user", "wrong-password");
    assert_eq!(
        bad_pw, 0x01,
        "a wrong secret must be rejected (injected value really takes effect)"
    );
    let (_, bad_user) = socks5_auth(SOCKS_PORT, "nobody", SECRET_VALUE);
    assert_eq!(bad_user, 0x01, "a wrong username must be rejected");

    // No secret leakage into diagnostics: raw strings of all queries (not
    // parsed — any embedding shows up)
    for (name, raw) in [
        ("stats", unsafe { rillane_ffi::rillane_ffi_stats_json(h) }),
        ("routing", unsafe {
            rillane_ffi::rillane_ffi_routing_json(h)
        }),
        ("nodes", unsafe { rillane_ffi::rillane_ffi_nodes_json(h) }),
        ("dns_stats", unsafe {
            rillane_ffi::rillane_ffi_dns_stats_json(h)
        }),
        ("dns_resolvers", unsafe {
            rillane_ffi::rillane_ffi_dns_resolvers_json(h)
        }),
        ("flows", unsafe {
            rillane_ffi::rillane_ffi_flows_json(h, 0, 50)
        }),
    ] {
        assert!(!raw.is_null(), "{name} query response is not NULL");
        let s = unsafe { CStr::from_ptr(raw) }.to_str().expect("UTF-8");
        assert!(
            !s.contains(SECRET_VALUE),
            "secret value leaked into the {name} query face — the injection face must not carry secrets into diagnostic output"
        );
        assert!(
            !s.contains("${secret:"),
            "reference marker remained in the {name} query face — the parsing half did not consume the reference"
        );
        unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    }

    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);
}

// ---------------------------------------------------------------------------
// Fail-closed family: missing refs / malformed refs / invalid map / map drift /
// direct-path misuse, all rejected with a named reason
// ---------------------------------------------------------------------------

/// Fail-closed: missing refs / malformed refs / invalid maps / map drift each
/// name a distinct stable code (every start in this test is rejected during
/// parsing and binds no ports).
#[test]
fn unresolved_and_malformed_refs_fail_closed() {
    let yaml = config_template(SOCKS_PORT, CONTROL_PORT);
    let secrets = format!(r#"{{"ingress_pw":"{SECRET_VALUE}"}}"#);

    // Missing reference (empty map): stable code + the referenced key is named
    let h = unsafe { start_with_secrets(&yaml, "{}") };
    assert!(h.is_null(), "a missing reference must fail closed");
    let err = last_error();
    assert!(
        err.contains("secret.ref.missing") && err.contains("ingress_pw"),
        "a missing reference should name both the stable code and the key, got: {err:?}"
    );

    // Invalid map: non-object / non-string value / invalid JSON / null pointer
    for bad in ["[]", r#"{"ingress_pw":123}"#, "{not-json"] {
        let h = unsafe { start_with_secrets(&yaml, bad) };
        assert!(h.is_null(), "invalid map {bad} must fail closed");
        assert!(
            last_error().contains("secret.map.invalid"),
            "an invalid map should name secret.map.invalid: {bad}"
        );
    }
    let h = unsafe {
        rillane_ffi::rillane_ffi_start_with_secrets(
            yaml.as_ptr().cast(),
            yaml.len(),
            std::ptr::null(),
            0,
        )
    };
    assert!(h.is_null(), "a null secrets_json pointer must fail closed");

    // Malformed reference: empty name / missing closing brace
    let no_name =
        config_template(SOCKS_PORT, CONTROL_PORT).replace("${secret:ingress_pw}", "${secret:}");
    let h = unsafe { start_with_secrets(&no_name, &secrets) };
    assert!(h.is_null(), "an empty reference name must fail closed");
    assert!(
        last_error().contains("secret.ref.malformed"),
        "an empty name should name the malformed-reference code"
    );
    let unterminated = config_template(SOCKS_PORT, CONTROL_PORT)
        .replace("${secret:ingress_pw}", "${secret:ingress_pw");
    let h = unsafe { start_with_secrets(&unterminated, &secrets) };
    assert!(h.is_null(), "a missing closing brace must fail closed");
    assert!(
        last_error().contains("secret.ref.malformed"),
        "a missing closing brace should name the malformed-reference code"
    );

    // Map drift: the reference name changed but the map key did not — the
    // missing key is named
    let renamed = config_template(SOCKS_PORT, CONTROL_PORT)
        .replace("${secret:ingress_pw}", "${secret:renamed_key}");
    let h = unsafe { start_with_secrets(&renamed, &secrets) };
    assert!(h.is_null(), "a drifted config must fail closed");
    let err = last_error();
    assert!(
        err.contains("secret.ref.missing") && err.contains("renamed_key"),
        "a missing new key should be named, got: {err:?}"
    );
    // Reverse drift: the map has a key the template no longer references —
    // secret.map.unused names it, never silently swallowed
    let stale_map = format!(r#"{{"ingress_pw":"{SECRET_VALUE}","stale_key":"v"}}"#);
    let h = unsafe { start_with_secrets(&yaml, &stale_map) };
    assert!(h.is_null(), "an unused key must fail closed");
    let err = last_error();
    assert!(
        err.contains("secret.map.unused") && err.contains("stale_key"),
        "map drift should name secret.map.unused and the key, got: {err:?}"
    );

    // Direct-path misuse: a reference literal into rillane_ffi_start →
    // rejected and pointed to the correct entry point
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(h.is_null(), "the direct path must reject a reference");
    let err = last_error();
    assert!(
        err.contains("secret.ref.missing") && err.contains("start_with_secrets"),
        "the direct path should point to the correct entry point, got: {err:?}"
    );
}

/// Non-recursive: a replacement value that looks like a reference is not
/// expanded a second time — the map holds only one key (whose value is exactly
/// a literal reference to a missing key); a rescan would reject startup as a
/// missing reference. Starting successfully + passing that literal through
/// auth = proof of single-pass, non-recursive behavior.
#[test]
fn replacement_value_is_not_rescanned() {
    let _echo = spawn_echo(ECHO_PORT_B);
    let yaml = config_template(SOCKS_PORT_B, CONTROL_PORT_B);
    let nested = r#"{"ingress_pw":"${secret:phantom_ref}"}"#;
    let h = unsafe { start_with_secrets(&yaml, nested) };
    assert!(
        !h.is_null(),
        "replacement values are not rescanned: a literal reference inside the value must not trigger a second parse"
    );
    let (mut sock, status) = socks5_auth(SOCKS_PORT_B, "contract-user", "${secret:phantom_ref}");
    assert_eq!(status, 0x00, "the literal value should take effect as-is");
    connect_echo(&mut sock, ECHO_PORT_B, false); // auth already proves it; CONNECT face not asserted
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);
}

// ---------------------------------------------------------------------------
// Comparator self-tests
// ---------------------------------------------------------------------------

/// Self-test: conflating the "missing reference" and "invalid map" stable
/// codes → this gate must name it (the two codes must be distinguishable so
/// the host can branch on them). An invalid-map case should report
/// secret.map.invalid, not secret.ref.missing.
#[test]
#[should_panic(expected = "stable code conflation")]
fn comparator_bites_on_token_conflation() {
    let yaml = config_template(SOCKS_PORT, CONTROL_PORT);
    let h = unsafe { start_with_secrets(&yaml, "{not-json") };
    assert!(h.is_null(), "an invalid map must fail closed");
    let err = last_error();
    assert!(
        err.contains("secret.ref.missing"),
        "stable code conflation: an invalid map reported {err:?} — it should report secret.map.invalid"
    );
}
