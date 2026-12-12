//! Split out of `lib.rs` (large-file split batch
//! 2026-12-10); items moved verbatim, no behavior or API change —
//! `#[cfg(test)] mod tests;` keeps the module path identical.

use super::*;
#[cfg(unix)]
use std::os::fd::IntoRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Minimal config for the FFI test surface (ports come from the rillane-ffi dedicated range to
/// avoid clashes; the runtime does not bind the control surface, api_bind is config-carried only)
fn test_config() -> String {
    r#"
control:
  api_bind: 127.0.0.1:27990
  uds_path: null
  admin_token: test-token
telemetry:
  log_level: warn
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: socks-in
    type: socks5
    bind: 127.0.0.1:27890
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
"#
    .to_string()
}

unsafe fn start_from(yaml: &str) -> *mut FfiHandle {
    unsafe { rillane_ffi_start(yaml.as_ptr().cast::<c_char>(), yaml.len()) }
}

/// Reads the C-string JSON and frees it
unsafe fn read_json(s: *mut c_char) -> serde_json::Value {
    let raw = unsafe { CStr::from_ptr(s) }
        .to_str()
        .expect("returned string should be UTF-8 JSON");
    let v: serde_json::Value =
        serde_json::from_str(raw).expect("returned string should be valid JSON");
    unsafe { rillane_ffi_free_string(s) };
    v
}

#[test]
fn version_matches_cargo_pkg() {
    let v = unsafe { CStr::from_ptr(rillane_ffi_version()) }
        .to_str()
        .expect("version string UTF-8");
    assert_eq!(v, env!("CARGO_PKG_VERSION"));
}

#[test]
fn start_bad_config_sets_last_error_once() {
    let h = unsafe { start_from("control: { not-a-field: true }\n") };
    assert!(h.is_null(), "bad config should return NULL");
    let err = unsafe { rillane_ffi_last_error() };
    assert!(!err.is_null(), "the error should have been recorded");
    let msg = unsafe { CStr::from_ptr(err) }.to_string_lossy().to_string();
    unsafe { rillane_ffi_free_string(err) };
    assert!(!msg.is_empty());
    // Cleared on read: a second read should be NULL
    assert!(unsafe { rillane_ffi_last_error() }.is_null());
}

#[test]
fn start_rejects_null_and_empty() {
    unsafe {
        assert!(rillane_ffi_start(ptr::null(), 8).is_null());
        assert!(!rillane_ffi_last_error().is_null());
        let empty = b"\0";
        assert!(rillane_ffi_start(empty.as_ptr().cast::<c_char>(), 1).is_null());
        rillane_ffi_free_string(rillane_ffi_last_error());
    }
}

#[test]
fn start_stop_roundtrip_with_stats() {
    let yaml = test_config();
    let h = unsafe { start_from(&yaml) };
    assert!(
        !h.is_null(),
        "a valid config should start successfully: {:?}",
        unsafe { rillane_ffi_last_error() }
    );
    unsafe { assert_eq!(rillane_ffi_is_running(h), 1) };

    let stats = unsafe { rillane_ffi_stats_json(h) };
    assert!(!stats.is_null());
    let raw = unsafe { CStr::from_ptr(stats) }
        .to_str()
        .expect("stats UTF-8");
    let v: serde_json::Value = serde_json::from_str(raw).expect("stats should be valid JSON");
    assert_eq!(v["is_running"], serde_json::json!(true));
    assert!(v["uptime_seconds"].is_u64());
    assert_eq!(
        v["tun_fd"],
        serde_json::json!(-1),
        "fd observation is -1 when no TUN is attached"
    );
    unsafe { rillane_ffi_free_string(stats) };

    // The trailing-NUL form (common from Kotlin jstring) should be tolerated too
    let mut yaml_nul = test_config().into_bytes();
    yaml_nul.push(0);
    let h2 = unsafe { rillane_ffi_start(yaml_nul.as_ptr().cast::<c_char>(), yaml_nul.len()) };
    assert!(
        !h2.is_null(),
        "config with a trailing NUL should start successfully"
    );

    unsafe {
        assert_eq!(
            rillane_ffi_tun_start(h, -1),
            -1,
            "an invalid fd should be refused"
        );
        rillane_ffi_free_string(rillane_ffi_last_error());
        assert_eq!(
            rillane_ffi_stop(h),
            0,
            "the first handle should stop cleanly"
        );
        assert_eq!(rillane_ffi_stop(h2), 0);
        assert_eq!(
            rillane_ffi_stop(ptr::null_mut()),
            -1,
            "stopping a null handle should error"
        );
        rillane_ffi_free_string(rillane_ffi_last_error());
    }
}

#[test]
fn stats_and_is_running_on_null_handle() {
    unsafe {
        assert!(rillane_ffi_stats_json(ptr::null()).is_null());
        assert_eq!(rillane_ffi_is_running(ptr::null()), -1);
        rillane_ffi_free_string(rillane_ffi_last_error());
        rillane_ffi_free_string(ptr::null_mut()); // NULL tolerated, no crash
    }
}

#[cfg(unix)]
#[test]
fn tun_start_rejects_bad_fd_and_stop_is_idempotent() {
    let yaml = test_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    unsafe {
        assert_eq!(rillane_ffi_tun_start(ptr::null_mut(), 3), -1);
        rillane_ffi_free_string(rillane_ffi_last_error());
        // stop is idempotent and returns 0 when nothing is attached
        assert_eq!(rillane_ffi_tun_stop(h), 0);
        // A socketpair fd can attach (the real rotation path is covered by tun.rs unit tests;
        // here we only verify attach/detach and handle observation)
        let (a, b) = UnixStream::pair().expect("socketpair");
        drop(a); // Close the test-side half; the rotation thread reads to EOF and exits naturally
        assert_eq!(rillane_ffi_tun_start(h, b.into_raw_fd()), 0);
        std::thread::sleep(Duration::from_millis(500)); // Wait for the EOF wind-down
        assert_eq!(
            (*h).tun_fd.load(Ordering::Relaxed),
            -1,
            "fd observation returns -1 after EOF"
        );
        assert_eq!(rillane_ffi_tun_stop(h), 0);
        assert_eq!(rillane_ffi_stop(h), 0);
    }
}

// ------------------------------------------------------------------
// Query surface (RIL-150): the six-tab data sources - field contract matches
// the control-plane DTO
// ------------------------------------------------------------------

/// Minimal query-surface config: direct egress + empty groups + empty rules (no network.dns
/// block - the DNS-absent shape is accepted under this config)
fn query_config() -> String {
    test_config()
}

#[test]
fn routing_json_reports_mode_groups_and_rule_count() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let v = unsafe { read_json(rillane_ffi_routing_json(h)) };
    assert_eq!(v["schema_version"], 1u32);
    assert_eq!(v["mode"], "rule", "SelectionMode serde snake_case");
    assert_eq!(v["default_node"], "direct-main");
    assert_eq!(v["global_node"], serde_json::Value::Null);
    assert_eq!(v["direct_node"], serde_json::Value::Null);
    assert_eq!(v["groups"], serde_json::json!([]));
    assert_eq!(v["rules_count"], 0u64);
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn nodes_json_reports_egress_names_types_and_empty_subscriptions() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let v = unsafe { read_json(rillane_ffi_nodes_json(h)) };
    assert_eq!(v["schema_version"], 1u32);
    assert_eq!(
        v["groups"],
        serde_json::json!([]),
        "empty group quality reports honestly empty"
    );
    let egress = v["egress"].as_array().expect("egress array");
    assert_eq!(egress.len(), 1);
    assert_eq!(egress[0]["name"], "direct-main");
    assert_eq!(egress[0]["type"], "direct", "EgressConfig tag=type");
    assert_eq!(v["subscriptions"], serde_json::json!([]));
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn probe_nodes_json_rejects_unparseable_target_in_band() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    // Expected user input: an unparseable target is reported inside the
    // envelope for every node, never NULL (the Kotlin side can always parse
    // JSON) -- and no probe traffic is issued
    let target = "not-a-target";
    let v = unsafe {
        read_json(rillane_ffi_probe_nodes_json(
            h,
            target.as_ptr().cast::<c_char>(),
            target.len(),
            1000,
        ))
    };
    assert_eq!(v["schema_version"], 1u32);
    assert_eq!(v["target"], "not-a-target");
    assert_eq!(v["timeout_ms"], 1000u64);
    assert_eq!(v["ok_count"], 0u64);
    let results = v["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1, "the test config has exactly one egress");
    assert_eq!(results[0]["name"], "direct-main");
    assert_eq!(results[0]["ok"], false);
    assert_eq!(results[0]["rtt_ms"], serde_json::Value::Null);
    assert!(
        results[0]["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("probe.target.invalid"),
        "a named invalid target, not a silent failure"
    );
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn probe_nodes_json_rejects_zero_timeout_ms_with_the_url_test_default() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let target = "1.1.1.1:443";
    let v = unsafe {
        read_json(rillane_ffi_probe_nodes_json(
            h,
            target.as_ptr().cast::<c_char>(),
            target.len(),
            0,
        ))
    };
    // 0 means "url-test default", not "fail instantly" -- the envelope must
    // report the default the caller will actually wait for
    assert_eq!(v["timeout_ms"], 5000u64);
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn probe_nodes_json_trims_surrounding_whitespace_in_the_target() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    // A target pasted with stray whitespace must still parse rather than
    // silently report probe.target.invalid. 127.0.0.1:1 is a local
    // connection-refused (no real network path), so the probe round is fast
    // and deterministic either way; the assertion is on the trimmed target.
    let target = "  127.0.0.1:1  ";
    let v = unsafe {
        read_json(rillane_ffi_probe_nodes_json(
            h,
            target.as_ptr().cast::<c_char>(),
            target.len(),
            250,
        ))
    };
    assert_eq!(v["target"], "127.0.0.1:1");
    let results = v["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1);
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn probe_nodes_json_null_handle_is_an_abi_fault() {
    // NULL handle = ABI-level fault: NULL + last_error (not an envelope)
    let target = "1.1.1.1:443";
    let raw = unsafe {
        rillane_ffi_probe_nodes_json(
            ptr::null_mut(),
            target.as_ptr().cast::<c_char>(),
            target.len(),
            1000,
        )
    };
    assert!(raw.is_null());
    let err = unsafe { rillane_ffi_last_error() };
    assert!(!err.is_null());
    unsafe { rillane_ffi_free_string(err) };
}

#[test]
fn probe_nodes_json_null_target_is_an_abi_fault() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let raw = unsafe { rillane_ffi_probe_nodes_json(h, ptr::null(), 0, 1000) };
    assert!(raw.is_null());
    let err = unsafe { rillane_ffi_last_error() };
    assert!(!err.is_null());
    unsafe { rillane_ffi_free_string(err) };
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn dns_json_absent_when_no_dns_block() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let stats = unsafe { read_json(rillane_ffi_dns_stats_json(h)) };
    assert_eq!(
        stats["enabled"], false,
        "missing network.dns block -> honest absence"
    );
    assert_eq!(stats["listen"], serde_json::Value::Null);
    assert_eq!(stats["total_queries"], 0u64);
    let resolvers = unsafe { read_json(rillane_ffi_dns_resolvers_json(h)) };
    assert_eq!(resolvers["enabled"], false);
    assert_eq!(resolvers["domestic"], serde_json::json!([]));
    assert_eq!(resolvers["trusted"], serde_json::json!([]));
    assert_eq!(resolvers["bootstrap"], serde_json::json!([]));
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn flows_json_rejects_zero_limit_with_error_envelope() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    // limit=0 -> a non-NULL error envelope (the Kotlin side can always parse JSON)
    let v = unsafe { read_json(rillane_ffi_flows_json(h, 0, 0)) };
    assert_eq!(v["error"], "query.page.invalid");
    assert_eq!(v["schema_version"], 1u32);
    // Valid pagination -> a complete envelope shape (no business flows in the demo data plane -> empty items)
    let page = unsafe { read_json(rillane_ffi_flows_json(h, 0, 20)) };
    assert_eq!(page["schema_version"], 1u32);
    assert_eq!(page["total_matching"], 0u64);
    assert_eq!(page["offset"], 0u64);
    assert_eq!(page["limit"], 20u64);
    assert_eq!(page["items"], serde_json::json!([]));
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn flow_json_unknown_id_reports_absent_with_collector() {
    let yaml = query_config();
    let h = unsafe { start_from(&yaml) };
    assert!(!h.is_null());
    let id = std::ffi::CString::new("flow-does-not-exist").expect("no NUL");
    let v = unsafe { read_json(rillane_ffi_flow_json(h, id.as_ptr())) };
    assert_eq!(v["found"], false);
    assert!(v["trace"].is_null());
    let absence = &v["absence"];
    assert!(
        absence["code"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "absence must carry a stable code: {absence}"
    );
    assert!(
        absence["collector"]["active_traces"].is_u64(),
        "absence reply carries collector counts (reconcilable)"
    );
    unsafe { assert_eq!(rillane_ffi_stop(h), 0) };
}

#[test]
fn query_fns_reject_null_handle_and_null_flow_id() {
    unsafe {
        assert!(rillane_ffi_routing_json(ptr::null()).is_null());
        assert!(rillane_ffi_nodes_json(ptr::null()).is_null());
        assert!(rillane_ffi_dns_stats_json(ptr::null()).is_null());
        assert!(rillane_ffi_dns_resolvers_json(ptr::null()).is_null());
        assert!(rillane_ffi_flows_json(ptr::null(), 0, 20).is_null());
        assert!(rillane_ffi_flow_json(ptr::null(), c"x".as_ptr()).is_null());
        rillane_ffi_free_string(rillane_ffi_last_error());
        // Valid handle but null flow_id -> NULL + last_error (argument error)
        let yaml = query_config();
        let h = start_from(&yaml);
        assert!(!h.is_null());
        assert!(rillane_ffi_flow_json(h, ptr::null()).is_null());
        rillane_ffi_free_string(rillane_ffi_last_error());
        assert_eq!(rillane_ffi_stop(h), 0);
    }
}

#[test]
fn subscription_preview_parses_bare_uri_list() {
    let payload = "socks5://user:pass@10.0.0.1:1080#edge-a\n\
                       socks5://10.0.0.2:1081#edge-b\n";
    let raw = unsafe {
        rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
    };
    assert!(
        !raw.is_null(),
        "parse outcome is always in-band, never NULL"
    );
    let v = unsafe { read_json(raw) };
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["error"], serde_json::Value::Null);
    assert_eq!(v["node_count"], 2);
    let egress = v["egress"].as_array().expect("egress array");
    let names: Vec<&str> = egress.iter().filter_map(|e| e["name"].as_str()).collect();
    assert_eq!(names, ["edge-a", "edge-b"]);
    assert_eq!(egress[0]["type"], "socks5");
    assert!(
        v["detected"].is_string(),
        "detected subscription type should be reported, got {v}"
    );
}

#[test]
fn subscription_preview_parses_clash_yaml() {
    // detect_type requires both markers to classify as Clash; ClashConfig
    // requires the rules key (same deserializer the real import uses).
    // Raw string, not `\`-newline continuation: that form strips the
    // indentation the YAML block mapping needs.
    let payload = r#"proxies:
  - name: jp-01
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: p@ss
proxy-groups:
  - name: pick
    type: select
    proxies:
      - jp-01
rules: []
"#;
    let raw = unsafe {
        rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
    };
    let v = unsafe { read_json(raw) };
    assert_eq!(
        v["error"],
        serde_json::Value::Null,
        "clash yaml parses: {v}"
    );
    assert_eq!(v["node_count"], 1);
    assert_eq!(v["egress"][0]["name"], "jp-01");
    // The preview reports the normalized Rillane egress type (what the
    // import produces / the runtime nodes face renders), not the Clash
    // spelling
    assert_eq!(v["egress"][0]["type"], "shadowsocks");
}

#[test]
fn subscription_preview_garbage_is_in_band_error() {
    let payload = "this is not a subscription at all\n";
    let raw = unsafe {
        rillane_ffi_subscription_nodes_json(payload.as_ptr().cast::<c_char>(), payload.len())
    };
    assert!(
        !raw.is_null(),
        "garbage paste is user input, still an envelope"
    );
    let v = unsafe { read_json(raw) };
    assert_eq!(v["error"], "subscription.parse.failed");
    assert!(
        v["message"].as_str().is_some_and(|m| !m.is_empty()),
        "the failure should carry the converter's reason: {v}"
    );
    assert_eq!(v["node_count"], 0);
    assert_eq!(v["egress"], serde_json::json!([]));
}

#[test]
fn subscription_preview_null_pointer_is_abi_fault() {
    unsafe {
        assert!(rillane_ffi_subscription_nodes_json(ptr::null(), 0).is_null());
        let err = rillane_ffi_last_error();
        assert!(!err.is_null(), "null content -> NULL + last_error");
        rillane_ffi_free_string(err);
    }
}

// ---- RIL-164 segment three: import persistence (config YAML) ----

fn config_yaml_from_uri_list() -> Vec<u8> {
    b"socks5://u:p@example.com:1080#edge-a\nsocks5://edge-b.example.com:1081#edge-b\n".to_vec()
}

fn config_yaml_from_clash() -> Vec<u8> {
    // `type: ss` is the Clash spelling; the converter reports the normalized
    // Rillane egress type (`shadowsocks`) in the preview envelope.
    br#"
proxies:
  - name: jp-tokyo-01
    type: ss
    server: 198.51.100.7
    port: 8381
    cipher: aes-256-gcm
    password: secret-pass
    udp: true

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - jp-tokyo-01

rules: []
"#
    .to_vec()
}

#[test]
fn config_yaml_persists_uri_list_and_reloads() {
    let payload = config_yaml_from_uri_list();
    unsafe {
        let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
        assert!(!raw.is_null(), "valid payload -> config YAML, not NULL");
        let yaml = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
        rillane_ffi_free_string(raw);
        // the nodes the user previewed are exactly the nodes written
        assert!(yaml.contains("edge-a") && yaml.contains("edge-b"));
        // round-trip through the same face rillane_ffi_start uses
        let back = RillaneConfig::from_str(&yaml, None).expect("config loads back");
        let names: Vec<String> = back.egress.iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec!["edge-a".to_string(), "edge-b".to_string()]);
        assert_eq!(back.routing.default_node, "edge-a");
    }
}

#[test]
fn config_yaml_persists_clash_document() {
    let payload = config_yaml_from_clash();
    unsafe {
        let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
        assert!(!raw.is_null());
        let yaml = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
        rillane_ffi_free_string(raw);
        let back = RillaneConfig::from_str(&yaml, None).expect("clash export loads back");
        assert_eq!(back.egress.len(), 1);
        assert_eq!(back.egress[0].name, "jp-tokyo-01");
        // RIL-016 NodesOnly: the subscription's groups/rules are policy and
        // must not ride along into the local config
        assert!(back.routing.groups.is_empty());
        assert!(back.routing.rules.is_empty());
    }
}

#[test]
fn config_yaml_rejects_garbage_with_last_error() {
    let payload = b"definitely not a subscription".to_vec();
    unsafe {
        let raw = rillane_ffi_subscription_config_yaml(payload.as_ptr().cast(), payload.len());
        assert!(raw.is_null(), "garbage -> NULL, never a half document");
        let err = rillane_ffi_last_error();
        assert!(!err.is_null(), "rejection is named in last_error");
        let msg = std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned();
        rillane_ffi_free_string(err);
        assert!(!msg.is_empty());
    }
}

#[test]
fn config_yaml_null_pointer_is_abi_fault() {
    unsafe {
        assert!(rillane_ffi_subscription_config_yaml(ptr::null(), 0).is_null());
        let err = rillane_ffi_last_error();
        assert!(!err.is_null(), "null content -> NULL + last_error");
        rillane_ffi_free_string(err);
    }
}
