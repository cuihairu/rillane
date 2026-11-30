//! RIL-044 segment three: network-change face contract (locally verifiable
//! face).
//!
//! The pinning method for the core half of the lifecycle clause "network
//! change": `rillane_ffi_network_changed` notifies the core that the host's
//! underlying network has changed; the present semantics = flush the DNS cache
//! (publisher.rs records session draining as the RIL-022/023 consumption-side
//! boundary — network change drains along that same boundary, and must not
//! cut in-flight flows). **Proof of the flush via a real DNS round trip**: the
//! mock upstream reuses the platform crate's own wire-format codec (same dialect
//! as the resolver, zero mismatch surface) — the second query for the same
//! domain goes through the cache (upstream hit count does not grow), and after
//! `network_changed` the third query is back to the upstream (hits +1; had the
//! cache not been invalidated it would stay at the baseline, and the comparator
//! self-test names it). Idempotent and repeatable; an absent DNS block = an
//! honest no-op that still returns 0; NULL handle -1 + a named last_error.
//!
//! Honest boundary: this gate pins the core half (cache-flush behavior + the
//! handle face); the Kotlin half (onAvailable → networkChanged wiring
//! discipline) and the real device switch-over behavior (Wi-Fi ↔ cellular in
//! the field) belong to RIL-046's device batch; not cutting in-flight flows is
//! a named boundary, not a defect. The JNI symbol face is covered by the
//! jni_symbol_face exact-gate (16 methods), and the C header face by the
//! contract_query_face header gate.

use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_platform::network::dns_engine::{
    decode_query, encode_query, encode_response, DnsAnswer, DnsAnswerData,
};
use rillane_platform::network::DnsRecordType;

const CONTROL_PORT: u16 = 27990;
const SOCKS_PORT: u16 = 27600;
const DNS_LISTEN_PORT: u16 = 27710;
const CONTROL_PORT_B: u16 = 27991;
const SOCKS_PORT_B: u16 = 27601;
// Comparator self-test ports (runs in parallel with the main tests; must not share listeners)
const CONTROL_PORT_C: u16 = 27992;
const SOCKS_PORT_C: u16 = 27602;
const DNS_LISTEN_PORT_C: u16 = 27711;

const QNAME: &str = "flush.probe.test.";

fn config_with_dns(mock_port: u16, socks: u16, control: u16, dns_listen: u16) -> String {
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
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
network:
  dns:
    enabled: true
    trusted:
      - 127.0.0.1:{mock_port}
    default_group: trusted
    cache:
      max_entries: 128
      min_ttl: 30
      max_ttl: 600
    listen_port: {dns_listen}
"#
    )
}

/// Minimal config without a network.dns block (used by the no-op face)
fn config_without_dns(socks: u16, control: u16) -> String {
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

/// Mock upstream: answers any A query with 9.9.9.9 (TTL 300), counting arriving
/// queries. Encoding/decoding uses the platform crate's own wire-format
/// functions — the mock and the resolver speak the same dialect.
fn spawn_mock_upstream() -> (u16, Arc<AtomicUsize>) {
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("mock upstream bind");
    let port = sock.local_addr().expect("mock address").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    sock.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("mock read timeout");
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let Ok(q) = decode_query(&buf[..n]) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let reply = encode_response(
                q.id,
                &q.domain,
                q.qtype,
                0,
                &[DnsAnswer {
                    domain: q.domain.clone(),
                    rtype: DnsRecordType::A,
                    ttl: 300,
                    data: DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)),
                }],
            );
            let _ = sock.send_to(&reply, peer);
        }
    });
    (port, hits)
}

/// Sends one A query to the local resolver and waits for the reply (transaction
/// ID match + RCODE 0 + at least one answer). The bounded retry only waits for
/// the listener/upstream to be ready; reports whether the reply was non-empty.
fn dns_query_expect_answer(dns_port: u16) {
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("query-side bind");
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .expect("query read timeout");
    let q = encode_query(0x4321, QNAME, DnsRecordType::A).expect("encode query");
    for _ in 0..40 {
        sock.send_to(&q, ("127.0.0.1", dns_port))
            .expect("send query");
        let mut buf = [0u8; 512];
        if let Ok(n) = sock.recv(&mut buf) {
            if n >= 12
                && buf[0] == 0x43
                && buf[1] == 0x21
                && (buf[2] & 0x80) != 0
                && (buf[3] & 0x0F) == 0
                && u16::from_be_bytes([buf[6], buf[7]]) >= 1
            {
                return;
            }
        }
    }
    panic!("no valid DNS answer within 12s (listener not ready or upstream unreachable)");
}

/// Reads the FFI dns_stats counters (cache_hits / cache_misses)
fn dns_cache_counters(h: *const rillane_ffi::FfiHandle) -> (u64, u64) {
    let raw = unsafe { rillane_ffi::rillane_ffi_dns_stats_json(h) };
    assert!(!raw.is_null(), "dns_stats response is not NULL");
    let s = unsafe { CStr::from_ptr(raw) }.to_str().expect("UTF-8");
    let v: serde_json::Value = serde_json::from_str(s).expect("dns_stats JSON");
    unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    assert_eq!(v["enabled"], true, "a present DNS block should be enabled");
    (
        v["cache_hits"].as_u64().expect("cache_hits"),
        v["cache_misses"].as_u64().expect("cache_misses"),
    )
}

// ---------------------------------------------------------------------------
// Positive face: flush works for real (upstream hit count + dns_stats counters,
// dual evidence) + idempotent + empty state
// ---------------------------------------------------------------------------

/// Flush-behavior proof: the second query goes through the cache (upstream hits
/// don't grow) → network_changed → the third query is back to the upstream
/// (hits +1) → another network_changed → the fourth query is back again
/// (idempotent).
#[test]
fn network_changed_flushes_dns_cache_real_roundtrip() {
    let (mock_port, hits) = spawn_mock_upstream();
    let yaml = config_with_dns(mock_port, SOCKS_PORT, CONTROL_PORT, DNS_LISTEN_PORT);
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(
        !h.is_null(),
        "a present DNS block should start successfully"
    );

    // Warm-up (first query lands in the cache; retries may spawn extra queries —
    // the baseline is read once the answer is stable)
    dns_query_expect_answer(DNS_LISTEN_PORT);
    std::thread::sleep(Duration::from_millis(300));
    let baseline = hits.load(Ordering::SeqCst);
    assert!(
        baseline >= 1,
        "the first query should reach the upstream at least once"
    );

    // Second query: same domain → cache hit, upstream hit count unchanged
    dns_query_expect_answer(DNS_LISTEN_PORT);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        baseline,
        "the second query should go through the cache (upstream hits not grown) — a cache that never engaged makes the flush proof meaningless"
    );
    let (cache_hits, _) = dns_cache_counters(h);
    assert!(cache_hits >= 1, "dns_stats should record a cache hit");

    // Network change → cache flush → third query back to the upstream
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_network_changed(h) }, 0);
    dns_query_expect_answer(DNS_LISTEN_PORT);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        hits.load(Ordering::SeqCst) > baseline,
        "the upstream was not re-queried after the network change — the cache was not invalidated (network_changed did not flush)"
    );

    // Idempotence: another notification + another query → the hit count keeps
    // advancing (stateless, repeatable)
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_network_changed(h) }, 0);
    dns_query_expect_answer(DNS_LISTEN_PORT);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        hits.load(Ordering::SeqCst) > baseline + 1,
        "after a repeated notification the upstream should be queried once more (idempotent flush)"
    );

    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);
}

/// Absent DNS block = honest no-op 0; NULL handle = -1 + a named last_error.
#[test]
fn network_changed_disabled_dns_and_null_handle_fail_named() {
    let yaml = config_without_dns(SOCKS_PORT_B, CONTROL_PORT_B);
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(
        !h.is_null(),
        "starting without a DNS block should work as usual"
    );
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_network_changed(h) },
        0,
        "absent DNS should be an honest no-op 0 (flushing an empty cache is success)"
    );
    // dns_stats same-face corroboration: absent block enabled:false
    let raw = unsafe { rillane_ffi::rillane_ffi_dns_stats_json(h) };
    let s = unsafe { CStr::from_ptr(raw) }.to_str().expect("UTF-8");
    assert!(
        s.contains("\"enabled\":false"),
        "an absent block should be enabled:false"
    );
    unsafe { rillane_ffi::rillane_ffi_free_string(raw) };
    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);

    // NULL handle: -1 + a stable name (must not be confused with success 0)
    assert_eq!(
        unsafe { rillane_ffi::rillane_ffi_network_changed(std::ptr::null()) },
        -1
    );
    let err = last_error();
    assert!(
        err.contains("null handle"),
        "a NULL handle should be named, got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Comparator self-tests
// ---------------------------------------------------------------------------

/// Self-test: querying three times without calling network_changed → the
/// "upstream not re-queried after network change" assertion must bite (the
/// cache is still present = an absent flush is detectable, not a
/// tautologically-true assertion).
#[test]
#[should_panic(expected = "the cache was not invalidated")]
fn comparator_bites_on_missing_flush() {
    let (mock_port, hits) = spawn_mock_upstream();
    let yaml = config_with_dns(mock_port, SOCKS_PORT_C, CONTROL_PORT_C, DNS_LISTEN_PORT_C);
    let h = unsafe { rillane_ffi::rillane_ffi_start(yaml.as_ptr().cast(), yaml.len()) };
    assert!(
        !h.is_null(),
        "a present DNS block should start successfully"
    );

    dns_query_expect_answer(DNS_LISTEN_PORT_C);
    std::thread::sleep(Duration::from_millis(300));
    let baseline = hits.load(Ordering::SeqCst);

    // The second query lands in the cache, then [WITHOUT] notifying a network
    // change, assert directly that a third query is back at the upstream
    dns_query_expect_answer(DNS_LISTEN_PORT_C);
    std::thread::sleep(Duration::from_millis(200));
    dns_query_expect_answer(DNS_LISTEN_PORT_C);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        hits.load(Ordering::SeqCst) > baseline,
        "the upstream was not re-queried after the network change — the cache was not invalidated (network_changed did not flush)"
    );

    assert_eq!(unsafe { rillane_ffi::rillane_ffi_stop(h) }, 0);
}
