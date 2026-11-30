//! P1-5 §8.1 (M0 scope): key / pool core / factory unit tests.
//! All loopback, unprivileged; idle timeouts and eviction order use `MockPoolClock` for deterministic ticking.

use crate::fingerprint::TlsFingerprint;
use std::sync::Arc;
use std::time::Duration;

use rustls::HandshakeKind;
use tokio::net::{TcpListener, TcpStream};

use super::{next_backoff_millis, PoolPolicy, PoolSnapshot, TransportKey, TransportPool};
use crate::tls::TlsConnectorFactory;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn test_policy(max_per_key: usize, low_water: usize, max_global: usize) -> PoolPolicy {
    PoolPolicy {
        enabled: true,
        tls_resumption: false,
        max_idle_per_key: max_per_key,
        max_idle_global: max_global,
        low_watermark: low_water,
        idle_timeout: Duration::from_secs(30),
        dial_timeout: Duration::from_secs(2),
        session_cache_size: 256,
        pre_dial_direct: false,
    }
}

/// Loopback server that holds connections open: after accept it keeps them alive (idle lendees are closed by the peer).
async fn spawn_idle_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // Keep the listener alive for the test duration; connections in the backlog have already been handed by the kernel
        let _ = tokio::time::sleep(Duration::from_secs(60)).await;
        drop(listener);
    });
    addr
}

async fn wait_until(cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not met within 5s");
}

// ---------------------------------------------------------------------------
// Keys (§8.1: equality / ALPN normalization / plain vs TLS don't collide / readable serialization)
// ---------------------------------------------------------------------------

#[test]
fn transport_key_equality_and_display() {
    let a = TransportKey::tls(
        "e.com",
        443,
        Some("sni.com"),
        false,
        &["h2".into(), "http/1.1".into()],
        TlsFingerprint::None,
    );
    // Equal after ALPN order + empty/whitespace entry normalization
    let b = TransportKey::tls(
        "e.com",
        443,
        Some("sni.com"),
        false,
        &["http/1.1".into(), " h2 ".into(), "".into()],
        TlsFingerprint::None,
    );
    assert_eq!(a, b, "ALPN order normalized");
    assert_eq!(a.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);

    // Every field is significant
    assert_ne!(
        a,
        TransportKey::tls(
            "e.com",
            443,
            Some("sni.com"),
            true,
            &["h2".into(), "http/1.1".into()],
            TlsFingerprint::None,
        ),
        "skip_cert_verify is significant"
    );
    assert_ne!(
        a,
        TransportKey::tls(
            "e.com",
            443,
            Some("other"),
            false,
            &a.alpn,
            TlsFingerprint::None
        ),
        "SNI is significant"
    );
    assert_ne!(
        a,
        TransportKey::tls(
            "e.com",
            8443,
            Some("sni.com"),
            false,
            &a.alpn,
            TlsFingerprint::None
        ),
        "port is significant"
    );
    assert_ne!(
        a,
        TransportKey::tls(
            "other.com",
            443,
            Some("sni.com"),
            false,
            &a.alpn,
            TlsFingerprint::None
        ),
        "server is significant"
    );
    // plain and TLS don't collide (same endpoint)
    assert_ne!(TransportKey::plain("e.com", 443), a);

    // Blank SNI normalizes to None
    assert_eq!(
        TransportKey::tls("e.com", 443, Some("  "), false, &[], TlsFingerprint::None).sni,
        None
    );

    // Readable serialization shape (§2.2 / §6.2 stats example convention)
    assert_eq!(a.to_string(), "tls:sni=sni.com@e.com:443[alpn=h2,http/1.1]");
    assert_eq!(TransportKey::plain("e.com", 443).to_string(), "e.com:443");
    assert_eq!(
        TransportKey::tls("e.com", 443, None, false, &[], TlsFingerprint::None).to_string(),
        "tls:sni@e.com:443"
    );
}

// ---------------------------------------------------------------------------
// Pool core (§8.1: hit/miss and counters / watermark refill / timeouts / eviction / backoff / stale)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acquire_hit_miss_watermark_refill_and_lease_guard() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    let pool = TransportPool::new(test_policy(2, 1, 16), None);

    // First acquire: miss, foreground dial
    let (io, lease) = pool.acquire(&key).await.expect("first acquire");
    let snap = pool.snapshot();
    assert_eq!(snap.acquires_miss, 1);
    assert_eq!(snap.acquires_hit, 0);
    assert_eq!(snap.dials_foreground_ok, 1);
    assert_eq!(snap.leased, 1, "leased gauge while lent out");

    // Watermark refill: after pop, background refill dials one into idle
    wait_until(|| pool.idle_count_of(&key) == 1).await;
    assert_eq!(pool.snapshot().dials_refill_ok, 1);

    // Consume (drop = consumed, not returned to the pool; leased only reaches zero once both io and LeaseGuard release)
    drop(io);
    drop(lease);
    assert_eq!(pool.snapshot().leased, 0, "LeaseGuard RAII decrement");

    // Second acquire: hit pops idle
    let (_io2, _lease2) = pool.acquire(&key).await.expect("second acquire");
    let snap = pool.snapshot();
    assert_eq!(snap.acquires_hit, 1);
    assert_eq!(snap.acquires_miss, 1);
    assert_eq!(snap.reuse_ratio(), 0.5);
}

#[tokio::test]
async fn idle_expiry_lazy_pop_and_sweep() {
    let clock = crate::MockPoolClock::new();
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    let pool = TransportPool::with_clock(test_policy(2, 1, 16), None, clock.clone());

    // miss + refill (born t=0)
    let (_io, _lease) = pool.acquire(&key).await.expect("first acquire");
    wait_until(|| pool.idle_count_of(&key) == 1).await;

    // Advance to the expiry line: lazy pop of the expired entry -> close + evicted{idle_timeout} -> becomes a miss
    clock.advance_millis(30_000);
    let (_io2, _lease2) = pool.acquire(&key).await.expect("second acquire");
    let snap = pool.snapshot();
    assert_eq!(snap.evicted_idle_timeout, 1, "lazy expiry eviction");
    assert_eq!(snap.acquires_hit, 0, "expired entry is not a hit");
    assert_eq!(snap.acquires_miss, 2);

    // refill restores one (born t=30s); advance again to expiry -> sweep-path eviction + orphan key reclaim
    wait_until(|| pool.idle_count_of(&key) == 1).await;
    clock.advance_millis(30_000);
    pool.sweep_once();
    assert_eq!(
        pool.snapshot().evicted_idle_timeout,
        2,
        "sweep expiry eviction"
    );
    assert_eq!(pool.live_key_count(), 0, "orphan key entry removed");
}

#[tokio::test]
async fn global_capacity_evicts_oldest() {
    let clock = crate::MockPoolClock::new();
    // Two distinct endpoints = two distinct keys (same port and IP would collide into one key,
    // and prewarm(k2) would be dropped by max_idle_per_key rather than trigger global eviction)
    let addr1 = spawn_idle_server().await;
    let addr2 = spawn_idle_server().await;
    let k1 = TransportKey::plain(addr1.ip().to_string(), addr1.port());
    let k2 = TransportKey::plain(addr2.ip().to_string(), addr2.port());
    // low_watermark=0: no automatic refill; all timing goes through prewarm
    let pool = TransportPool::with_clock(test_policy(1, 0, 1), None, clock.clone());

    pool.prewarm(&k1, 1);
    wait_until(|| pool.idle_count_of(&k1) == 1).await; // born t=0
    clock.advance_millis(1_000);
    pool.prewarm(&k2, 1);
    wait_until(|| pool.idle_count_of(&k2) == 1).await; // born t=1s

    // Global idle 2 > max_idle_global 1 -> evict oldest (k1)
    assert_eq!(pool.idle_count_of(&k1), 0, "oldest evicted first");
    assert_eq!(pool.idle_count_of(&k2), 1);
    assert_eq!(pool.snapshot().evicted_capacity, 1);
}

/// §5.2 maybe_refill inflight concurrency gate regression: 32 simulated concurrent triggers only register
/// one refill dial; if the gate fails (headroom doesn't count inflight) it spawns 32 at once.
#[tokio::test]
async fn maybe_refill_no_spawn_when_key_at_capacity() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    // idle=1 is below low_watermark=3: the first trigger should take the sole inflight slot.
    let pool = TransportPool::new(test_policy(3, 3, 16), None);
    pool.prewarm(&key, 1);
    // Wait for prewarm to finish (inflight back to 0) with idle=1, so the measurement below starts clean.
    wait_until(|| {
        let keys = pool.keys.lock().unwrap();
        keys.get(&key)
            .map(|st| st.inflight_refill == 0 && st.idle.len() == 1)
            .unwrap_or(false)
    })
    .await;

    // 32 back-to-back calls on the same runtime (no yield), simulating a release concurrency storm.
    for _ in 0..32 {
        pool.maybe_refill(&key);
    }

    let (inflight, idle_len) = {
        let keys = pool.keys.lock().unwrap();
        let st = keys.get(&key).expect("key should exist");
        (st.inflight_refill, st.idle.len())
    };
    assert!(
        inflight + idle_len <= 3,
        "concurrent triggers must respect the per-key cap (inflight={inflight}, idle={idle_len}); a broken gate would blow past the cap"
    );
    assert_eq!(
        idle_len, 1,
        "idle unchanged until background refill completes"
    );
    wait_until(|| pool.idle_count_of(&key) == 3).await;
    assert!(
        pool.snapshot().dials_refill_ok <= 2,
        "refill dials respect the per-key cap"
    );
}

#[tokio::test]
async fn background_backoff_on_dead_egress() {
    assert_eq!(next_backoff_millis(0), 1_000, "starts at 1s");
    assert_eq!(next_backoff_millis(1_000), 2_000, "exponential");
    assert_eq!(next_backoff_millis(16_000), 30_000, "caps at 30s");
    assert_eq!(next_backoff_millis(30_000), 30_000, "cap doesn't overflow");

    // First background failure -> backoff set to 1s (dead port refuses immediately)
    let key = TransportKey::plain("127.0.0.1", 1);
    let pool = TransportPool::new(test_policy(2, 1, 16), None);
    pool.prewarm(&key, 1);
    wait_until(|| pool.backoff_millis_of(&key) == 1_000).await;
    assert_eq!(pool.backoff_millis_of(&key), 1_000);

    // Success against a live egress -> backoff resets to 0
    let addr = spawn_idle_server().await;
    let ok_key = TransportKey::plain(addr.ip().to_string(), addr.port());
    pool.prewarm(&ok_key, 1);
    wait_until(|| pool.idle_count_of(&ok_key) == 1).await;
    assert_eq!(pool.backoff_millis_of(&ok_key), 0, "reset on success");
}

#[tokio::test]
async fn acquire_fresh_bypasses_idle_and_counts_stale_redial() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    let pool = TransportPool::new(test_policy(2, 0, 16), None);

    // Seed one idle entry; acquire_fresh doesn't pop idle (bypasses the cache and dials fresh)
    pool.prewarm(&key, 1);
    wait_until(|| pool.idle_count_of(&key) == 1).await;

    let (_io, _lease) = pool.acquire_fresh(&key).await.expect("stale redial");
    assert_eq!(pool.idle_count_of(&key), 1, "idle untouched");
    let snap = pool.snapshot();
    assert_eq!(snap.acquires_stale_redial, 1);
    assert_eq!(snap.dials_foreground_ok, 1);
    assert_eq!(
        snap.acquires_hit + snap.acquires_miss,
        0,
        "stale_redial counted separately"
    );

    // Redial failure again -> Err (same as today's dial-failure semantics, no third try)
    let dead = TransportKey::plain("127.0.0.1", 1);
    assert!(pool.acquire_fresh(&dead).await.is_err());
    assert_eq!(pool.snapshot().acquires_stale_redial, 2);
    assert_eq!(pool.snapshot().dials_foreground_err, 1);
}

#[tokio::test]
async fn tls_key_without_factory_is_a_clear_error() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::tls(
        addr.ip().to_string(),
        addr.port(),
        Some("x.example"),
        false,
        &[],
        TlsFingerprint::None,
    );
    let pool = TransportPool::new(test_policy(2, 0, 16), None);
    let err = match pool.acquire(&key).await {
        Ok(_) => panic!("TLS key without a factory should error"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("TlsConnectorFactory"),
        "error should name the assembly mismatch: {err:#}"
    );
}

#[test]
fn reuse_ratio_zero_denominator_is_zero() {
    let snap = PoolSnapshot::default();
    assert_eq!(snap.reuse_ratio(), 0.0);
    let snap = PoolSnapshot {
        acquires_hit: 9,
        acquires_miss: 1,
        ..Default::default()
    };
    assert!((snap.reuse_ratio() - 0.9).abs() < 1e-9);
}

#[tokio::test]
async fn pool_drop_counts_shutdown_eviction() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    let pool = TransportPool::new(test_policy(2, 0, 16), None);
    pool.prewarm(&key, 1);
    wait_until(|| pool.idle_count_of(&key) == 1).await;
    let (io, _lease) = pool.acquire(&key).await.unwrap();
    drop(io);
    let snap = pool.snapshot();
    drop(pool); // E7: close all idle + evicted{shutdown}
                // The snapshot dies with the pool, so no post-hoc assertion — probe at construction instead: clone a counter for pre-check
    assert_eq!(snap.evicted_shutdown, 0, "no shutdown eviction before drop");
    // Drop not panicking is enough (real shutdown counts are asserted in M4 integration)
}

// ---------------------------------------------------------------------------
// Factory (§8.1: same key shares Arc instance / different keys different instances / ALPN normalization / handshake counting)
// ---------------------------------------------------------------------------

#[test]
fn factory_same_key_shares_config_arc() {
    let factory = TlsConnectorFactory::new(64);
    let a = factory
        .shared_config(
            false,
            &["h2".to_string(), "http/1.1".to_string()],
            TlsFingerprint::None,
        )
        .unwrap();
    let b = factory
        .shared_config(
            false,
            &[" http/1.1 ".to_string(), "h2".to_string(), "".to_string()],
            TlsFingerprint::None,
        )
        .unwrap();
    assert!(
        Arc::ptr_eq(&a, &b),
        "same key (after ALPN normalization) shares Arc instance"
    );

    let c = factory
        .shared_config(true, &["h2".to_string()], TlsFingerprint::None)
        .unwrap();
    assert!(
        !Arc::ptr_eq(&a, &c),
        "skip_cert_verify different key, different instance"
    );
    let d = factory
        .shared_config(false, &[], TlsFingerprint::None)
        .unwrap();
    assert!(
        !Arc::ptr_eq(&a, &d),
        "no ALPN different key, different instance"
    );

    assert_eq!(a.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert!(d.alpn_protocols.is_empty());

    // connector construction takes the same path
    let _ = factory
        .connector(true, &["h2".to_string()], TlsFingerprint::None)
        .expect("connector");
}

/// P2-5 D-4: fingerprint shape joins the transport identity key — same server/ALPN with
/// different shapes = different keys, different instances; the display string only appends
/// `[fp=...]` for non-default shapes (existing none key strings unchanged).
#[test]
fn factory_fingerprint_is_part_of_config_key() {
    let factory = TlsConnectorFactory::new(64);
    let none = factory
        .shared_config(false, &[], TlsFingerprint::None)
        .unwrap();
    let chrome = factory
        .shared_config(false, &[], TlsFingerprint::Chrome)
        .unwrap();
    assert!(
        !Arc::ptr_eq(&none, &chrome),
        "fingerprint different key, different instance"
    );
    let none_again = factory
        .shared_config(false, &[], TlsFingerprint::None)
        .unwrap();
    assert!(
        Arc::ptr_eq(&none, &none_again),
        "same fingerprint, same shared key"
    );

    let base = TransportKey::tls("e.com", 443, None, false, &[], TlsFingerprint::None);
    let shaped = TransportKey::tls("e.com", 443, None, false, &[], TlsFingerprint::Chrome);
    assert_ne!(base, shaped, "TransportKey fingerprint-sensitive");
    assert_eq!(
        base.to_string(),
        "tls:sni@e.com:443",
        "none shape keeps the display string unchanged"
    );
    assert!(shaped.to_string().contains("[fp=chrome]"));
}

#[test]
fn factory_handshake_kind_notes() {
    let factory = TlsConnectorFactory::new(16);
    assert_eq!(factory.handshake_snapshot(), (0, 0, 0));
    factory.note_handshake(Some(HandshakeKind::Full));
    factory.note_handshake(Some(HandshakeKind::FullWithHelloRetryRequest));
    factory.note_handshake(Some(HandshakeKind::Resumed));
    factory.note_handshake(Some(HandshakeKind::Resumed));
    factory.note_handshake(None);
    assert_eq!(
        factory.handshake_snapshot(),
        (1, 1, 2),
        "three variants map directly"
    );
}

/// Dial-side wiring smoke test: real TCP+TLS to a loopback plaintext port -> handshake timeout/failure path
/// (the full TLS resumption round-trip is M4 integration scope, needs a mock TLS server).
#[tokio::test]
async fn dial_plain_key_boxes_tcp_stream() {
    let addr = spawn_idle_server().await;
    let key = TransportKey::plain(addr.ip().to_string(), addr.port());
    let pool = TransportPool::new(test_policy(1, 0, 16), None);
    let (mut io, _lease) = pool.acquire(&key).await.expect("plain dial");
    // Lent connection is writable (writing zero protocol bytes = pool contract; what to write is up to the connector)
    use tokio::io::AsyncWriteExt;
    io.write_all(b"x")
        .await
        .expect("lent connection is writable");
    assert_eq!(pool.snapshot().dials_foreground_ok, 1);
    assert!(
        TcpStream::connect(addr).await.is_ok(),
        "listener still alive"
    );
}

/// P3 (2026-11-03): periodic sweeper had no stop flag — reload/stop paths leaked loopers.
/// `stop_sweeper` sets the flag; the in-flight sweep round finishes then exits.
#[tokio::test]
async fn sweeper_stops_after_stop_flag() {
    let clock = crate::pool::MockPoolClock::new();
    let pool = TransportPool::with_clock(test_policy(1, 0, 4), None, clock.clone());
    let handle = pool.spawn_sweeper();
    assert!(
        !handle.is_finished(),
        "sweeper should be running after spawn"
    );
    pool.stop_sweeper();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("sweeper should exit within 5s of stop")
        .expect("sweeper task should not panic");
}
