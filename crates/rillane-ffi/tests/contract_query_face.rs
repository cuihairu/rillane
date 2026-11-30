//! FFI query-face contract (RIL-083): the **exact face** of the RIL-150 frozen
//! shape (schema_version=1) is pinned in `contracts/schema_v1/ffi_face_v1.json`
//! — mobile scripts (Android Kotlin / iOS Swift) consume field names, and
//! adding or removing a key must pass an explicit gate (the schema_v2 directory
//! transaction in `contracts/schema_v1/README.md`).
//!
//! **Live-face evidence** against the accounting face: start a real runtime,
//! assert each of the seven queries one by one, and verify the diagnostic trace
//! live face via a real TCP round trip through socks5 inbound → direct egress →
//! a local echo listener — since RIL-083 segment two, the TCP ingress flow is
//! wired to SessionTracer (TracedFlowOutput); after real traffic the flows list
//! is non-empty, and both the flows_item item face and the flow_found detail
//! face are pinned from the live daemon; an unknown ID still takes the stable
//! flow_absent absence code.
//!
//! The C-header ↔ Rust-export symbol set equality is pinned as a separate
//! gate — the header is the host bridging compile contract, and symbol drift
//! means a host build failure. The JNI symbol face (android target) is outside
//! this gate and belongs to the RIL-043 mobile batch (boundary noted at the
//! end of this module).

use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};

const CONTROL_PORT: u16 = 27996;
const SOCKS_PORT: u16 = 27592;
const ECHO_PORT: u16 = 27593;
const UDP_ECHO_PORT: u16 = 27594;

fn test_config() -> String {
    format!(
        r#"
control:
  api_bind: 127.0.0.1:{CONTROL_PORT}
  uds_path: null
  admin_token: contract-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:{SOCKS_PORT}
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
udp:
  enabled: true
"#
    )
}

fn repo_root(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_face() -> Value {
    let path = repo_root("contracts/schema_v1/ffi_face_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read FFI face {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("FFI face JSON parse failed: {e}"))
}

fn face_of<'a>(face: &'a Value, id: &str) -> &'a Value {
    face["faces"]
        .get(id)
        .unwrap_or_else(|| panic!("FFI face file is missing the {id} entry"))
}

/// serde_json value-type vocabulary → measured match (any branch of `T|null`
/// counts as a hit)
fn type_matches(actual: &Value, declared: &str) -> bool {
    match declared {
        "object" => actual.is_object(),
        "array" => actual.is_array(),
        "string" => actual.is_string(),
        "boolean" => actual.is_boolean(),
        "number" => actual.is_number(),
        "null" => actual.is_null(),
        compound if compound.contains('|') => {
            compound.split('|').any(|t| type_matches(actual, t.trim()))
        }
        other => panic!("declaration outside the FFI face type vocabulary: \"{other}\" (face file itself is wrong)"),
    }
}

/// exact face: the actual key set equals the declared key set and types match;
/// subset face (absence body): required keys are present — the collector
/// variant is a superset of code/note, and both absence shapes share the gate.
fn assert_face(actual: &Value, face: &Value, face_id: &str) {
    let declared = face["keys"]
        .as_object()
        .unwrap_or_else(|| panic!("face {face_id} is missing the keys object"));
    let obj = actual
        .as_object()
        .unwrap_or_else(|| panic!("face {face_id}: actual projection is not an object"));
    let declared_keys: BTreeSet<&str> = declared.keys().map(String::as_str).collect();
    let actual_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let missing: Vec<&str> = declared_keys.difference(&actual_keys).copied().collect();
    let extra: Vec<&str> = actual_keys.difference(&declared_keys).copied().collect();
    let exact = face["mode"] == "exact";
    assert!(
        missing.is_empty(),
        "FFI face drift @ {face_id}: missing keys {missing:?} (dropping keys breaks compatibility and must pass the schema_v2 transaction)"
    );
    if exact {
        assert!(
            extra.is_empty(),
            "FFI face drift @ {face_id}: extra keys {extra:?} (adding a key changes the frozen shape; update the face with a named reason)"
        );
    }
    for (k, declared) in declared {
        let declared = declared
            .as_str()
            .expect("type declaration should be a string");
        if !obj.contains_key(k) {
            continue; // subset faces only check the types of present keys
        }
        let v = &obj[k];
        assert!(
            type_matches(v, declared),
            "FFI face drift @ {face_id}.{k}: type drift, declared {declared}, actual {v}"
        );
    }
}

unsafe fn start_runtime() -> *mut rillane_ffi::FfiHandle {
    let yaml = test_config();
    let h = unsafe {
        rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast::<std::os::raw::c_char>(), yaml.len())
    };
    assert!(
        !h.is_null(),
        "the contract config should start successfully (clear ports {CONTROL_PORT}/{SOCKS_PORT} first on collision)"
    );
    h
}

unsafe fn read_json(s: *mut std::os::raw::c_char) -> Value {
    let raw = unsafe { CStr::from_ptr(s) }
        .to_str()
        .expect("returned string should be UTF-8 JSON")
        .to_string();
    unsafe { rillane_ffi::rillane_ffi_free_string(s) };
    serde_json::from_str(&raw).expect("returned string should be valid JSON")
}

#[test]
fn ffi_query_faces_match_frozen_contract() {
    let face = load_face();
    assert_eq!(face["schema_version"], serde_json::json!(1u32));
    let h = unsafe { start_runtime() };

    // -- stats_json + the subset shared with the control face (control_face_v1 shared_stats_subset) --
    let stats = unsafe { read_json(rillane_ffi::rillane_ffi_stats_json(h)) };
    assert_face(&stats, face_of(&face, "stats_json"), "stats_json");
    let control_raw =
        std::fs::read_to_string(repo_root("contracts/schema_v1/control_face_v1.json"))
            .expect("read control_face_v1.json");
    let control: Value = serde_json::from_str(&control_raw).expect("control face JSON");
    let shared = &control["faces"]["shared_stats_subset"]["keys"];
    for k in shared.as_object().expect("shared keys").keys() {
        assert!(
            stats.get(k).is_some(),
            "shared subset drift @ stats_json.{k}: the FFI face narrowed the subset shared with the control face"
        );
    }

    // -- static query faces --
    let routing = unsafe { read_json(rillane_ffi::rillane_ffi_routing_json(h)) };
    assert_face(&routing, face_of(&face, "routing_json"), "routing_json");
    let nodes = unsafe { read_json(rillane_ffi::rillane_ffi_nodes_json(h)) };
    assert_face(&nodes, face_of(&face, "nodes_json"), "nodes_json");
    let dns = unsafe { read_json(rillane_ffi::rillane_ffi_dns_stats_json(h)) };
    assert_face(&dns, face_of(&face, "dns_stats_json"), "dns_stats_json");
    let resolvers = unsafe { read_json(rillane_ffi::rillane_ffi_dns_resolvers_json(h)) };
    assert_face(
        &resolvers,
        face_of(&face, "dns_resolvers_json"),
        "dns_resolvers_json",
    );

    // -- paging envelope + explicit rejection envelope for limit=0 --
    let flows = unsafe { read_json(rillane_ffi::rillane_ffi_flows_json(h, 0, 50)) };
    assert_face(&flows, face_of(&face, "flows_envelope"), "flows_envelope");
    let invalid = unsafe { read_json(rillane_ffi::rillane_ffi_flows_json(h, 0, 0)) };
    assert_face(
        &invalid,
        face_of(&face, "flows_invalid_page"),
        "flows_invalid_page",
    );
    assert_eq!(
        invalid["error"], "query.page.invalid",
        "the rejection code is stable (mobile clients branch on codes, not copy)"
    );

    // -- real traffic round trip (socks5 → direct → local echo): data-plane
    //    usability + live-face evidence — since RIL-083 segment two the
    //    ingress flow is wired to SessionTracer (TracedFlowOutput); traffic
    //    must produce a trace and close out, never returning to the old
    //    "still empty after traffic" state --
    let listener = std::net::TcpListener::bind(("127.0.0.1", ECHO_PORT)).expect("echo bind");
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut sock, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 13];
        let n = sock.read(&mut buf).unwrap_or(0);
        let _ = sock.write_all(&buf[..n]);
        let _ = sock.flush();
        std::thread::sleep(std::time::Duration::from_millis(80));
    });
    {
        use std::io::{Read, Write};
        // There's a race between start returning and the inbound listener
        // finishing bind (ConnectionRefused seen under full parallel workspaces)
        // — the bounded retry only waits for the listener; a timeout still
        // fails with a named reason.
        let mut sock = (0..100)
            .find_map(|_| std::net::TcpStream::connect(("127.0.0.1", SOCKS_PORT)).ok())
            .expect("connect to socks inbound (listener ready within 2s)");
        sock.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
        let mut reply = [0u8; 2];
        sock.read_exact(&mut reply).expect("method reply");
        assert_eq!(reply, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&ECHO_PORT.to_be_bytes());
        sock.write_all(&req).expect("connect req");
        let mut rep = [0u8; 10];
        sock.read_exact(&mut rep).expect("connect reply");
        assert_eq!(rep[1], 0x00, "CONNECT should succeed");
        sock.write_all(b"contract-echo").expect("payload");
        let mut echo = [0u8; 13];
        sock.read_exact(&mut echo).expect("echo");
        assert_eq!(
            &echo, b"contract-echo",
            "egress round trip restores bytes exactly"
        );
    }
    server.join().expect("echo thread");

    // -- RIL-083 segment four: real SOCKS5 UDP ASSOCIATE → direct → local UDP
    //    echo round trip; after the control connection EOF revokes it, the
    //    association trace must land in the live face (origin association /
    //    last_code association.reclaimed / mapping event present) --
    let udp_echo = std::net::UdpSocket::bind(("127.0.0.1", UDP_ECHO_PORT)).expect("UDP echo bind");
    udp_echo
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("UDP echo timeout");
    let udp_server = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf) {
            let _ = udp_echo.send_to(&buf[..n], peer);
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    });
    {
        use std::io::{Read, Write};
        let mut control = std::net::TcpStream::connect(("127.0.0.1", SOCKS_PORT))
            .expect("connect to socks inbound (UDP ASSOCIATE control connection)");
        control.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
        let mut method = [0u8; 2];
        control.read_exact(&mut method).expect("method reply");
        assert_eq!(method, [0x05, 0x00]);
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .expect("ASSOCIATE request");
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).expect("ASSOCIATE reply");
        assert_eq!(reply[1], 0x00, "ASSOCIATE should succeed");
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("UDP client");
        relay
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("UDP timeout");
        // SOCKS5 UDP request header: ATYP=IPv4 + DST 127.0.0.1:UDP_ECHO_PORT + payload
        let mut req = vec![0, 0, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&UDP_ECHO_PORT.to_be_bytes());
        req.extend_from_slice(b"udp-contract");
        let relay_addr = format!("127.0.0.1:{relay_port}");
        relay.send_to(&req, &relay_addr).expect("UDP upstream");
        let mut buf = [0u8; 64];
        let (n, _) = relay.recv_from(&mut buf).expect("UDP echo");
        assert_eq!(
            &buf[n - 12..n],
            b"udp-contract",
            "UDP round trip restores bytes exactly"
        );
        // Control connection EOF → force_revoke → trace association.reclaimed terminal state
        drop(control);
    }
    udp_server.join().expect("UDP echo thread");

    // Trace closeout happens on a separate task: bounded retry waits for the
    // trace to enter the collector and reach a terminal state (ready within
    // 2s); a timeout still fails with a named reason — "late" is not waved
    // through as "always empty".
    let mut live_page = None;
    for _ in 0..100 {
        let page = unsafe { read_json(rillane_ffi::rillane_ffi_flows_json(h, 0, 50)) };
        let items = page["items"].as_array().cloned().expect("items array");
        if items
            .first()
            .map(|i| i["state"] == serde_json::json!("closed"))
            .unwrap_or(false)
        {
            live_page = Some(page);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let page = live_page.expect(
        "once the TCP ingress flow is wired, real traffic must produce a trace and close out — always-active/always-empty means the wiring regressed or the trace was not admitted",
    );

    // -- flows_item live face: a real socks5 flow entry (takeover → plan →
    //    closed). Since RIL-083 segment four the list also includes association
    //    entries; select the TCP flow entry by origin --
    let first = page["items"]
        .as_array()
        .expect("items array")
        .iter()
        .find(|i| i["origin"] == serde_json::json!("stream"))
        .expect("TCP flow entry must be present");
    assert_face(first, face_of(&face, "flows_item"), "flows_item");
    assert_eq!(
        first["origin"],
        serde_json::json!("stream"),
        "TCP flow semantics"
    );
    assert_eq!(
        first["state"],
        serde_json::json!("closed"),
        "closed after traffic closeout"
    );
    assert_eq!(
        first["last_code"],
        serde_json::json!("session.closed"),
        "normal closeout code (a failure should be session.failed)"
    );
    assert!(
        first["events"].as_u64().unwrap_or(0) >= 3,
        "trace should contain at least the takeover/plan/closed events: {first}"
    );
    assert_eq!(
        first["generation"],
        serde_json::json!("local"),
        "build-time configuration generation"
    );

    // -- flow_found live face: detail by the entry's flow ID; the event
    //    sequence matches the list summary --
    let flow_id = CString::new(first["flow"].as_str().expect("flow id string")).expect("ID");
    let found = unsafe { read_json(rillane_ffi::rillane_ffi_flow_json(h, flow_id.as_ptr())) };
    assert_face(&found, face_of(&face, "flow_found"), "flow_found");
    assert_eq!(
        found["found"],
        serde_json::json!(true),
        "a live-face flow must be found"
    );
    let trace = &found["trace"];
    assert_eq!(trace["closed"], serde_json::json!(true));
    assert_eq!(
        trace["events"].as_array().map(Vec::len),
        first["events"].as_u64().map(|n| n as usize),
        "detail event count matches the list summary"
    );
    assert_eq!(
        trace["events"][0]["code"],
        serde_json::json!("session.takeover"),
        "trace's first event is takeover (collector-admission anchor)"
    );

    // -- RIL-083 segment four: association live face — after a real SOCKS5 UDP
    //    round trip the list must contain a closed trace with
    //    origin=association, with association.mapped and reclaimed terminal
    //    codes present (the same exact flows_item face; the semantic split
    //    needs no separate face) --
    let udp_item = {
        let mut found = None;
        for _ in 0..100 {
            let page = unsafe { read_json(rillane_ffi::rillane_ffi_flows_json(h, 0, 50)) };
            found = page["items"]
                .as_array()
                .expect("items array")
                .iter()
                .find(|i| i["origin"] == serde_json::json!("association"))
                .cloned();
            if found
                .as_ref()
                .is_some_and(|i| i["state"] == serde_json::json!("closed"))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        found.expect("once the association face is wired, real traffic must produce a trace — persistent absence means attach_trace_wiring regressed")
    };
    assert_face(&udp_item, face_of(&face, "flows_item"), "flows_item");
    assert_eq!(udp_item["state"], serde_json::json!("closed"));
    assert_eq!(
        udp_item["last_code"],
        serde_json::json!("association.reclaimed"),
        "control connection EOF revocation = reclaimed terminal code"
    );
    assert_eq!(
        udp_item["generation"],
        serde_json::json!("local"),
        "association face generation shares its source with the TCP face"
    );
    assert!(
        udp_item["events"].as_u64().unwrap_or(0) >= 4,
        "association trace should contain at least takeover/plan/mapped/reclaimed: {udp_item}"
    );
    let udp_id = CString::new(udp_item["flow"].as_str().expect("flow id")).expect("ID");
    let udp_found = unsafe { read_json(rillane_ffi::rillane_ffi_flow_json(h, udp_id.as_ptr())) };
    assert_face(&udp_found, face_of(&face, "flow_found"), "flow_found");
    assert_eq!(udp_found["found"], serde_json::json!(true));
    let udp_trace = &udp_found["trace"];
    assert_eq!(
        udp_trace["events"][0]["code"],
        serde_json::json!("session.takeover")
    );
    assert!(
        udp_trace["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|e| e["code"] == serde_json::json!("association.mapped")),
        "the detail trace must contain the mapping-established observation event"
    );
    assert!(
        !udp_trace["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|e| e["code"]
                .as_str()
                .is_some_and(|c| c.starts_with("transfer."))),
        "first-byte measurement is not performed per transfer — no fabricated data"
    );

    // -- face markers after live-face evidence: the pending marker must not
    //    return (removing it is an explicit action) --
    for live_id in ["flows_envelope", "flows_item", "flow_found"] {
        assert_ne!(
            face["faces"][live_id]["verification"], "pending_live_trace_wiring",
            "face {live_id} has live-face evidence (RIL-083 segment two) — the pending marker must not return"
        );
    }

    // -- flow-detail absence shape (live face: collector present, unknown ID =
    //    found:false + body) --
    let absent_id = CString::new("flow-contract-absent").expect("ID");
    let absent = unsafe { read_json(rillane_ffi::rillane_ffi_flow_json(h, absent_id.as_ptr())) };
    assert_face(&absent, face_of(&face, "flow_absent"), "flow_absent");
    assert_eq!(absent["found"], serde_json::json!(false));
    assert_face(
        &absent["absence"],
        face_of(&face, "flow_absence_body"),
        "flow_absence_body",
    );

    unsafe { rillane_ffi::rillane_ffi_stop(h) };
}

/// C header ↔ Rust exported symbol sets are exactly equal (the host bridging
/// compile contract): a header-only declaration = an undefined reference at
/// link time; a missing header declaration = an unreachable export face.
#[test]
fn header_symbols_match_rust_exports() {
    let header = std::fs::read_to_string(repo_root("crates/rillane-ffi/include/rillane_ffi.h"))
        .expect("read rillane_ffi.h");
    let lib =
        std::fs::read_to_string(repo_root("crates/rillane-ffi/src/lib.rs")).expect("read lib.rs");

    let scan = |text: &str| -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        let needle = "rillane_ffi_";
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(pos) = text[i..].find(needle) {
            let start = i + pos;
            let mut end = start + needle.len();
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let name = &text[start..end];
            // Only collect names immediately followed by `(` (declarations /
            // definitions), skipping comments and prose mentions
            let rest = text[end..].trim_start();
            if rest.starts_with('(') {
                names.insert(name.to_string());
            }
            i = end;
        }
        names
    };

    let header_names = scan(&header);
    let export_names = scan(&lib);
    assert!(
        !header_names.is_empty() && !export_names.is_empty(),
        "symbols should be scanned from both sides (scanner itself failed)"
    );
    let header_only: Vec<&String> = header_names.difference(&export_names).collect();
    let export_only: Vec<&String> = export_names.difference(&header_names).collect();
    assert!(
        header_only.is_empty(),
        "header has extra declarations {header_only:?} (undefined-reference face at link time)"
    );
    assert!(
        export_only.is_empty(),
        "header is missing declarations {export_only:?} (export face unreachable — host bridging absent)"
    );
}

/// Comparator self-test: the face misses one real key → this gate must name
/// the failure as an "extra key" (a face lagging behind the actual face would
/// let drift through, so the gate checks it).
#[test]
#[should_panic(expected = "FFI face drift @ stats_json: extra keys [\"tun_fd\"]")]
fn comparator_bites_on_face_lagging_reality() {
    let mut face = load_face();
    face["faces"]["stats_json"]["keys"]
        .as_object_mut()
        .expect("keys")
        .remove("tun_fd");
    // Full-shape stats (what lags is the face, not the actual face — the
    // actual face takes the complete real shape)
    let stats = serde_json::json!({
        "uptime_seconds": 1u64,
        "total_connections": 0u64,
        "active_connections": 0u64,
        "total_bytes_transferred": 0u64,
        "bytes_uploaded": 0u64,
        "bytes_downloaded": 0u64,
        "error_count": 0u64,
        "is_running": true,
        "tun_fd": 0i64,
    });
    assert_face(&stats, face_of(&face, "stats_json"), "stats_json");
}

/// Comparator self-test: the implementation drops one declared key (a dropped
/// key breaks compatibility) → this gate must name the failure as a "missing
/// key" (the face stays frozen; what's dropped is the actual projection —
/// consumers fetching by field name then break).
#[test]
#[should_panic(expected = "FFI face drift @ stats_json: missing keys [\"uptime_seconds\"]")]
fn comparator_bites_on_dropped_key() {
    let face = load_face();
    let stats = serde_json::json!({
        "total_connections": 0u64,
        "active_connections": 0u64,
        "total_bytes_transferred": 0u64,
        "bytes_uploaded": 0u64,
        "bytes_downloaded": 0u64,
        "error_count": 0u64,
        "is_running": true,
        "tun_fd": 0i64,
    });
    assert_face(&stats, face_of(&face, "stats_json"), "stats_json");
}
