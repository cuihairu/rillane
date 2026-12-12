//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): the tests module body, moved verbatim (mod wrapper now lives in mod.rs).

use super::cache::{CacheHit, DnsCache};
use super::*;

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use tokio::sync::oneshot;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
};
use tokio_rustls::rustls::{self};

use crate::network::dns::{
    DnsCacheConfig, DnsConfig, DnsHandler, DnsQuery, DnsRecordData, DnsRecordType, DnsResponseCode,
    DnsServer, DnsServerType,
};

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
// ---------------------------------------------------------------------------

use std::sync::atomic::AtomicUsize;

use super::super::dns::{DnsMode, DnsQueryType, TlsConfig};

fn v4(domain: &str, ip: [u8; 4], ttl: u32) -> DnsAnswer {
    DnsAnswer::a(domain, Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]), ttl)
}

fn base_cfg() -> ResolverConfig {
    ResolverConfig {
        domestic: Vec::new(),
        trusted: Vec::new(),
        rules: Vec::new(),
        default_group: UpstreamGroup::Trusted,
        anti_poison: AntiPoison::Off,
        timeout: Duration::from_millis(400),
        retries: 0,
        cache: Some(DnsCacheConfig::default()),
        tls_skip_verify: false,
        egress_mark: 0,
        bootstrap: Vec::new(),
    }
}

/// Mock upstream: returns (rcode, answers) by domain and counts arriving
/// queries (§7-4/5 data source)
async fn spawn_mock(
    responder: impl Fn(&str) -> (u8, Vec<DnsAnswer>) + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(q) = decode_query(&buf[..n]) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let (rcode, answers) = responder(&q.domain);
            let reply = encode_response(q.id, &q.domain, q.qtype, rcode, &answers);
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    (addr, hits)
}

/// §7-1: query golden bytes (id/flags/qname/qtype by offset; includes
/// normalized lowercase)
#[test]
fn wire_query_golden_bytes() {
    let q = encode_query(0x1234, "Example.COM.", DnsRecordType::A).unwrap();
    let expect: Vec<u8> = [
        &[0x12, 0x34][..],
        &[0x01, 0x00], // RD=1
        &[0x00, 0x01], // QDCOUNT
        &[0x00; 6],
        &[7],
        b"example" as &[u8],
        &[3],
        b"com",
        &[0],
        &[0x00, 0x01], // qtype A
        &[0x00, 0x01], // IN
    ]
    .concat();
    assert_eq!(q, expect);
}

/// §7-1: response decode with compression pointer (golden bytes assembled
/// by hand)
#[test]
fn wire_decode_response_with_compression_ptr() {
    let mut b: Vec<u8> = Vec::new();
    b.extend_from_slice(&0xabcu16.to_be_bytes());
    b.extend_from_slice(&0x8180u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes()); // QD
    b.extend_from_slice(&2u16.to_be_bytes()); // AN
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&[7]);
    b.extend_from_slice(b"example");
    b.extend_from_slice(&[3]);
    b.extend_from_slice(b"com");
    b.extend_from_slice(&[0]);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    // answer1: pointer → offset 12, A 1.2.3.4 ttl 300
    b.extend_from_slice(&0xC00Cu16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&300u32.to_be_bytes());
    b.extend_from_slice(&4u16.to_be_bytes());
    b.extend_from_slice(&[1, 2, 3, 4]);
    // answer2: pointer, AAAA ::1 ttl 60
    b.extend_from_slice(&0xC00Cu16.to_be_bytes());
    b.extend_from_slice(&28u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&60u32.to_be_bytes());
    b.extend_from_slice(&16u16.to_be_bytes());
    b.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    let resp = decode_response(&b).unwrap();
    assert_eq!(resp.id, 0xabc);
    assert_eq!(resp.rcode, 0);
    assert_eq!(resp.answers.len(), 2);
    assert_eq!(
        resp.answers[0].data,
        DnsAnswerData::A(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(resp.answers[0].ttl, 300);
    assert_eq!(
        resp.answers[1].data,
        DnsAnswerData::Aaaa(Ipv6Addr::LOCALHOST)
    );
}

/// §7-1: E5 pointer loop / truncation / QR=0 rejection
#[test]
fn wire_decode_rejects_bad_frames() {
    // short header
    assert!(decode_response(&[0u8; 8]).is_err());
    // QR=0 (query presented as response)
    let mut q = encode_query(1, "a.b", DnsRecordType::A).unwrap();
    assert!(decode_response(&q).is_err());
    // compression pointer self-loop (E5)
    let mut ring = vec![0u8; 12];
    ring[4] = 0;
    ring[5] = 1; // QD=1 to force reading a name
    ring.extend_from_slice(&[0xC0, 0x0C]); // points at itself
    assert!(decode_response(&ring).is_err());
    // rdata out of bounds (rdlen claims 4, only 2 present)
    q[2] = 0x81;
    q[3] = 0x80; // QR=1
    q[6] = 0;
    q[7] = 1; // AN=1
    q.extend_from_slice(&0xC00Cu16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u32.to_be_bytes());
    q.extend_from_slice(&4u16.to_be_bytes());
    q.extend_from_slice(&[1, 2]);
    assert!(decode_response(&q).is_err());
}

/// §7-2: rule hit / first-match-wins / default fallback / normalized
/// storage
#[test]
fn partition_select_order_and_default() {
    let p = DnsPartition::new(
        vec![
            (
                PartitionPattern::Exact("a.b".into()),
                UpstreamGroup::Domestic,
            ),
            (
                PartitionPattern::Suffix(".b".into()),
                UpstreamGroup::Trusted,
            ),
        ],
        UpstreamGroup::Trusted,
    )
    .unwrap();
    assert_eq!(p.select("a.b"), UpstreamGroup::Domestic, "first match wins");
    assert_eq!(p.select("x.b"), UpstreamGroup::Trusted);
    assert_eq!(
        p.select("other.com"),
        UpstreamGroup::Trusted,
        "default fallback"
    );
    let p2 = DnsPartition::new(
        vec![(
            PartitionPattern::Exact("MiXeD.CaSe".into()),
            UpstreamGroup::Domestic,
        )],
        UpstreamGroup::Trusted,
    )
    .unwrap();
    assert_eq!(
        p2.select("mixed.case"),
        UpstreamGroup::Domestic,
        "stored lowercase"
    );
}

/// §5-E1: suffix leading-dot validation + trailing-dot normalization +
/// bare TLD does not match a suffix
#[test]
fn partition_validates_and_normalizes_suffix() {
    assert!(DnsPartition::new(
        vec![(
            PartitionPattern::Suffix("cn".into()),
            UpstreamGroup::Domestic
        )],
        UpstreamGroup::Trusted,
    )
    .is_err());
    assert!(DnsPartition::new(
        vec![(
            PartitionPattern::Exact(String::new()),
            UpstreamGroup::Domestic
        )],
        UpstreamGroup::Trusted,
    )
    .is_err());
    let p = DnsPartition::new(
        vec![(
            PartitionPattern::Suffix(".CN.".into()),
            UpstreamGroup::Domestic,
        )],
        UpstreamGroup::Trusted,
    )
    .unwrap();
    assert_eq!(p.select("www.x.cn"), UpstreamGroup::Domestic);
    assert_eq!(
        p.select("cn"),
        UpstreamGroup::Trusted,
        "bare TLD does not match the .cn suffix"
    );
}

/// §7-3: TTL clamp / ttl=0 not cached / evict oldest / negative cache
/// expiry
#[test]
fn cache_clamp_evict_negative() {
    let cfg = DnsCacheConfig {
        max_entries: 10,
        min_ttl: 60,
        max_ttl: 100,
        enable_negative_cache: true,
        negative_ttl: 30,
        ..DnsCacheConfig::default()
    };
    let now = Instant::now();
    let mut c = DnsCache::new(&cfg);
    let key = ("a.test".to_string(), 1);
    c.insert_positive(key.clone(), &[v4("a.test", [1, 1, 1, 1], 5)], now);
    match c.get(&key, now).unwrap() {
        CacheHit::Positive(a) => assert_eq!(a[0].ttl, 60, "lower clamp"),
        _ => panic!("should hit positive cache"),
    }
    let key2 = ("b.test".to_string(), 1);
    c.insert_positive(key2.clone(), &[v4("b.test", [2, 2, 2, 2], 1000)], now);
    match c.get(&key2, now).unwrap() {
        CacheHit::Positive(a) => assert_eq!(a[0].ttl, 100, "upper clamp"),
        _ => panic!("should hit positive cache"),
    }
    let key0 = ("zero.test".to_string(), 1);
    c.insert_positive(key0.clone(), &[v4("zero.test", [3, 3, 3, 3], 0)], now);
    assert!(c.get(&key0, now).is_none(), "ttl=0 must not be cached");
    let nk = ("nx.test".to_string(), 1);
    c.insert_negative(nk.clone(), now);
    assert!(matches!(c.get(&nk, now), Some(CacheHit::Negative)));
    assert!(
        c.get(&nk, now + Duration::from_secs(31)).is_none(),
        "negative cache should expire"
    );
    // evict oldest (separate small cache max=2)
    let mut small = DnsCache::new(&DnsCacheConfig {
        max_entries: 2,
        ..DnsCacheConfig::default()
    });
    let k1 = ("1".to_string(), 1);
    let k2 = ("2".to_string(), 1);
    let k3 = ("3".to_string(), 1);
    small.insert_positive(k1.clone(), &[v4("1", [1, 1, 1, 1], 300)], now);
    small.insert_positive(k2.clone(), &[v4("2", [2, 2, 2, 2], 300)], now);
    small.insert_positive(k3.clone(), &[v4("3", [3, 3, 3, 3], 300)], now);
    assert!(small.get(&k1, now).is_none(), "oldest should be evicted");
    assert!(small.get(&k2, now).is_some());
    assert!(small.get(&k3, now).is_some());
}

/// §5-E1 construction validation: default / rule-referenced groups /
/// cross_check both groups / timeout
#[test]
fn resolver_config_validates() {
    let err = DnsResolver::new(base_cfg()).unwrap_err();
    assert!(err.to_string().contains("no usable servers"), "{err}");
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp("223.5.5.5:53".parse().unwrap())],
        rules: vec![(
            PartitionPattern::Suffix(".cn".into()),
            UpstreamGroup::Domestic,
        )],
        ..base_cfg()
    };
    let err = DnsResolver::new(cfg).unwrap_err();
    assert!(err.to_string().contains("Domestic"), "{err}");
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp("1.1.1.1:53".parse().unwrap())],
        anti_poison: AntiPoison::CrossCheck,
        ..base_cfg()
    };
    let err = DnsResolver::new(cfg).unwrap_err();
    assert!(err.to_string().contains("cross_check"), "{err}");
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp("1.1.1.1:53".parse().unwrap())],
        timeout: Duration::ZERO,
        ..base_cfg()
    };
    assert!(DnsResolver::new(cfg).is_err());
}

/// §7-3: normalized cache key — second query hit + hit_rate semantics +
/// E4 invalid domain
#[tokio::test]
async fn resolver_normalizes_and_serves_from_cache() {
    let (mock, hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a1 = r.resolve("EXAMPLE.COM.", DnsRecordType::A).await.unwrap();
    assert_eq!(a1[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
    let a2 = r.resolve("example.com", DnsRecordType::A).await.unwrap();
    assert_eq!(a2, a1, "same key after case + trailing-dot normalization");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "second query should hit cache"
    );
    let s = r.stats_snapshot();
    assert_eq!((s.cache_hits, s.cache_misses), (1, 1));
    assert!((s.cache_hit_rate - 0.5).abs() < f64::EPSILON);
    assert_eq!(
        r.resolve("", DnsRecordType::A).await,
        Err(ResolveError::InvalidDomain(String::new()))
    );
    assert_eq!(
        r.resolve("a..b", DnsRecordType::A).await,
        Err(ResolveError::InvalidDomain("a..b".into()))
    );
}

/// P2 deep-audit regression (2026-11-03): concurrent cold-name misses hit
/// upstream only once (singleflight).
/// tokio::join! launches N=8 same-name A queries at once; the upstream
/// arrival count should be 1 (previously all misses would have hammered
/// upstream). All results consistent and non-empty.
#[tokio::test]
async fn resolver_concurrent_cold_miss_singleflight() {
    let (mock, hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let r = Arc::new(DnsResolver::new(cfg).unwrap());
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let rr = r.clone();
        tasks.push(tokio::spawn(async move {
            rr.resolve("singleflight.test", DnsRecordType::A).await
        }));
    }
    for task in tasks {
        let answers = task.await.unwrap().unwrap();
        assert!(!answers.is_empty());
        assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "concurrent cold-name misses should singleflight to a single upstream query"
    );
    // inflight slots should be cleaned up, not leaked.
    assert!(
        r.inflight.lock().await.is_empty(),
        "inflight should be cleaned up after queries complete"
    );
}

/// Review regression (2026-11-03): when the first-query task is
/// cancelled, singleflight slots must self-heal on sender drop; waiters
/// must not hang forever on a dead first querier.
#[tokio::test]
async fn resolver_recovers_when_singleflight_leader_is_cancelled() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (query_tx, query_rx) = oneshot::channel();
    let (response_tx, response_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut query_tx = Some(query_tx);
        let mut response_rx = Some(response_rx);
        let mut buf = vec![0u8; 512];
        let mut first = true;
        loop {
            // A UDP server must not die on one transient socket error: when
            // the cancelled leader's socket goes away, Windows reports the
            // resulting ICMP unreachable as WSAECONNRESET on this server
            // socket's next recv, and a `while let Ok(..)` loop would exit
            // before the follower's retry could be answered (Linux silently
            // drops the ICMP instead).
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::ConnectionReset {
                        continue;
                    }
                    break;
                }
            };
            let Ok(q) = decode_query(&buf[..n]) else {
                continue;
            };
            if first {
                first = false;
                if let Some(tx) = query_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = response_rx.take() {
                    let _ = rx.await;
                }
            }
            let answers = vec![v4(&q.domain, [9, 9, 9, 9], 300)];
            let reply = encode_response(q.id, &q.domain, q.qtype, 0, &answers);
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(addr)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());

    let leader_resolver = resolver.clone();
    let leader = tokio::spawn(async move {
        leader_resolver
            .resolve("cancelled-leader.test", DnsRecordType::A)
            .await
    });
    query_rx.await.unwrap();
    let follower_resolver = resolver.clone();
    let follower = tokio::spawn(async move {
        follower_resolver
            .resolve("cancelled-leader.test", DnsRecordType::A)
            .await
    });
    tokio::task::yield_now().await;
    leader.abort();
    response_tx.send(()).unwrap();

    let answers = tokio::time::timeout(Duration::from_secs(2), follower)
        .await
        .expect("waiter should self-heal from the cancelled first querier")
        .unwrap()
        .unwrap();
    assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
    server.abort();
    assert!(
        resolver.inflight.lock().await.is_empty(),
        "inflight should be cleaned up after self-heal"
    );
}

/// Acceptance criterion 1: rule hit goes domestic, miss goes default
/// (arrival-surface assertion)
#[tokio::test]
async fn resolver_routes_to_selected_group() {
    let (dom, dom_hits) = spawn_mock(|_| (0, vec![v4("x", [6, 6, 6, 6], 300)])).await;
    let (trs, trs_hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
    let cfg = ResolverConfig {
        domestic: vec![DnsUpstream::Udp(dom)],
        trusted: vec![DnsUpstream::Udp(trs)],
        rules: vec![(
            PartitionPattern::Suffix(".cn".into()),
            UpstreamGroup::Domestic,
        )],
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("site.CN", DnsRecordType::A).await.unwrap();
    assert_eq!(
        a[0].data,
        DnsAnswerData::A(Ipv4Addr::new(6, 6, 6, 6)),
        "rule hit goes domestic"
    );
    assert_eq!(dom_hits.load(Ordering::SeqCst), 1);
    assert_eq!(trs_hits.load(Ordering::SeqCst), 0);
    let a = r.resolve("other.com", DnsRecordType::A).await.unwrap();
    assert_eq!(
        a[0].data,
        DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)),
        "miss goes default"
    );
    assert_eq!(dom_hits.load(Ordering::SeqCst), 1);
    assert_eq!(trs_hits.load(Ordering::SeqCst), 1);
    let s = r.stats_snapshot();
    assert_eq!((s.domestic_queries, s.trusted_queries), (1, 1));
}

/// Acceptance criterion 3 (off surface): domestic poisoning results are
/// returned as-is
#[tokio::test]
async fn anti_poison_off_serves_domestic_as_is() {
    let (dom, _) = spawn_mock(|d| {
        let ip = if d == "evil.test" {
            [6, 6, 6, 6]
        } else {
            [7, 7, 7, 7]
        };
        (0, vec![v4(d, ip, 300)])
    })
    .await;
    let (trs, _) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
    let cfg = ResolverConfig {
        domestic: vec![DnsUpstream::Udp(dom)],
        trusted: vec![DnsUpstream::Udp(trs)],
        rules: vec![(
            PartitionPattern::Suffix(".test".into()),
            UpstreamGroup::Domestic,
        )],
        ..base_cfg() // anti_poison = Off
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
    assert_eq!(
        a[0].data,
        DnsAnswerData::A(Ipv4Addr::new(6, 6, 6, 6)),
        "off surface shows domestic results as-is"
    );
    assert_eq!(r.stats_snapshot().pollution_suspected, 0);
}

/// Acceptance criterion 3 (cross_check surface): disagreement takes
/// trusted + counter; agreement takes domestic
#[tokio::test]
async fn anti_poison_cross_check_detects_disagreement() {
    let (dom, _) = spawn_mock(|d| {
        let ip = if d == "agree.test" {
            [7, 7, 7, 7]
        } else {
            [6, 6, 6, 6]
        };
        (0, vec![v4(d, ip, 300)])
    })
    .await;
    let (trs, _) = spawn_mock(|d| {
        let ip = if d == "agree.test" {
            [7, 7, 7, 7]
        } else {
            [9, 9, 9, 9]
        };
        (0, vec![v4(d, ip, 300)])
    })
    .await;
    let cfg = ResolverConfig {
        domestic: vec![DnsUpstream::Udp(dom)],
        trusted: vec![DnsUpstream::Udp(trs)],
        rules: vec![(
            PartitionPattern::Suffix(".test".into()),
            UpstreamGroup::Domestic,
        )],
        anti_poison: AntiPoison::CrossCheck,
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
    assert_eq!(
        a[0].data,
        DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)),
        "disagreement takes trusted (anti-poison)"
    );
    assert_eq!(r.stats_snapshot().pollution_suspected, 1);
    let a = r.resolve("agree.test", DnsRecordType::A).await.unwrap();
    assert_eq!(
        a[0].data,
        DnsAnswerData::A(Ipv4Addr::new(7, 7, 7, 7)),
        "agreement takes domestic (geographically near)"
    );
    assert_eq!(
        r.stats_snapshot().pollution_suspected,
        1,
        "agreement is not counted as disagreement"
    );
}

/// §5-E7: single-side failure takes the successful side, no disagreement
/// counted
#[tokio::test]
async fn cross_check_single_side_failure_takes_success() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let (trs, _) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
    let cfg = ResolverConfig {
        domestic: vec![DnsUpstream::Udp(silent_addr)],
        trusted: vec![DnsUpstream::Udp(trs)],
        rules: vec![(
            PartitionPattern::Suffix(".test".into()),
            UpstreamGroup::Domestic,
        )],
        anti_poison: AntiPoison::CrossCheck,
        timeout: Duration::from_millis(150),
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
    assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
    assert_eq!(r.stats_snapshot().pollution_suspected, 0);
}

/// §5-E2: all upstreams fail (no fallback to system DNS)
#[tokio::test]
async fn resolver_all_upstreams_fail() {
    let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a1 = s1.local_addr().unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a2 = s2.local_addr().unwrap();
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(a1), DnsUpstream::Udp(a2)],
        timeout: Duration::from_millis(80),
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let err = r.resolve("x.com", DnsRecordType::A).await.unwrap_err();
    assert!(matches!(err, ResolveError::UpstreamFailure(_)));
    assert_eq!(r.stats_snapshot().upstream_failures, 1);
}

/// §7-3: NXDOMAIN negative cache hit (upstream count does not increase)
#[tokio::test]
async fn nxdomain_negative_cache_hit() {
    let (mock, hits) = spawn_mock(|_| (3, vec![])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let err = r.resolve("gone.test", DnsRecordType::A).await.unwrap_err();
    assert!(matches!(err, ResolveError::NxDomain(_)));
    let err2 = r.resolve("gone.test", DnsRecordType::A).await.unwrap_err();
    assert!(matches!(err2, ResolveError::NxDomain(_)));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "second query served by negative cache"
    );
    let s = r.stats_snapshot();
    assert_eq!((s.cache_hits, s.cache_misses), (1, 1));
}

/// §7-6: listener end-to-end (real socket query → answer/NXDOMAIN →
/// bridge-close exit)
#[tokio::test]
async fn local_dns_server_end_to_end() {
    let (mock, _) = spawn_mock(|d| {
        if d == "nx.test" {
            (3, vec![])
        } else {
            (0, vec![v4(d, [8, 8, 4, 4], 120)])
        }
    })
    .await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(resolver, "127.0.0.1".parse().unwrap(), port, None, None);
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    // port release has a window — poll sends until an answer arrives
    let mut raw = [0u8; 512];
    let mut got = None;
    for _ in 0..100 {
        let q = encode_query(0x4242, "example.com", DnsRecordType::A).unwrap();
        if cli.send(&q).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        }
        if let Ok(n) = tokio::time::timeout(Duration::from_millis(100), cli.recv(&mut raw)).await {
            got = Some(n.unwrap());
            break;
        }
    }
    let n = got.expect("listener should answer queries");
    let resp = decode_response(&raw[..n]).unwrap();
    assert_eq!(resp.id, 0x4242);
    assert_eq!(resp.rcode, 0);
    assert_eq!(
        resp.answers[0].data,
        DnsAnswerData::A(Ipv4Addr::new(8, 8, 4, 4))
    );
    // NXDOMAIN → rcode 3
    let q = encode_query(0x77, "nx.test", DnsRecordType::A).unwrap();
    cli.send(&q).await.unwrap();
    let n = cli.recv(&mut raw).await.unwrap();
    let resp = decode_response(&raw[..n]).unwrap();
    assert_eq!((resp.id, resp.rcode), (0x77, 3));
    // bridge-close drain
    drop(tx);
    let out = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("serve should exit")
        .unwrap();
    assert!(out.is_ok());
}

/// G1-10 fake-ip: A queries answered with a stable pool-range fake address
/// (no upstream touch); the same domain gets the same address back, and
/// reverse lookup restores the original domain; AAAA goes down the real
/// resolution path as usual (distinguishable via mock upstream count).
#[tokio::test]
async fn fake_ip_dns_answers_and_reverses() {
    let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let table = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        None,
    );
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();

    let query = |id: u16, domain: &str, qtype: DnsRecordType| {
        let domain = domain.to_string();
        let cli = &cli;
        async move {
            let mut raw = [0u8; 512];
            for _ in 0..100 {
                let q = encode_query(id, &domain, qtype).unwrap();
                if cli.send(&q).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut raw)).await
                {
                    return decode_response(&raw[..n]).unwrap();
                }
            }
            panic!("listener did not answer {domain} {qtype:?} in time");
        }
    };

    // A query → pool-range fake address (not the upstream true value),
    // stable repeat, reverse hit
    let resp = query(0x11, "example.com", DnsRecordType::A).await;
    let DnsAnswerData::A(fake) = resp.answers[0].data else {
        panic!("should be an A answer");
    };
    assert_eq!(resp.rcode, 0);
    assert_eq!(resp.answers[0].ttl, 1, "fake address TTL 1");
    assert!(
        table.in_range(&fake),
        "answer should fall in pool range: {fake}"
    );
    assert_ne!(
        fake,
        Ipv4Addr::new(8, 8, 4, 4),
        "must not be the upstream true value"
    );
    assert_eq!(table.reverse(&fake).as_deref(), Some("example.com"));
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "A queries must not touch upstream"
    );

    // same domain again → same fake address
    let again = query(0x12, "example.com", DnsRecordType::A).await;
    let DnsAnswerData::A(fake2) = again.answers[0].data else {
        panic!("should be an A answer");
    };
    assert_eq!(
        fake, fake2,
        "same domain always yields the same fake address"
    );

    // AAAA → real resolution as usual (touches upstream; mock answers A
    // values by domain, so the AAAA query gets no AAAA answer from
    // upstream → the engine replies via the no-answer/failure path; only
    // assert that upstream was reached)
    let _ = query(0x13, "other.test", DnsRecordType::Aaaa).await;
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "AAAA should touch upstream (fake-ip only intercepts A)"
    );

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// RIL-020 resolution context: with the generation source injected, fake-ip
/// allocation writes the current generation into the binding (readable via
/// `reverse_with_context`); not injected = empty generation as explicit
/// absence; pool full and fully pinned → SERVFAIL (no handing out in-use
/// addresses).
#[tokio::test]
async fn fake_ip_alloc_carries_generation_context_and_servfails_when_exhausted() {
    let (mock, _hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    // /30 pool has exactly 4 addresses, easy to fill
    let table = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30").unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let current = Arc::new(std::sync::Mutex::new("gen-live-1".to_string()));
    let gen_src: Arc<dyn Fn() -> String + Send + Sync> = {
        let reader = current.clone();
        Arc::new(move || reader.lock().unwrap().clone())
    };
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        None,
    )
    .with_generation_source(gen_src);
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    // allocate 4 domains (fill the /30 pool); the generation reading
    // should land in the binding
    async fn query(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
        let q = encode_query(id, domain, DnsRecordType::A).unwrap();
        cli.send(&q).await.unwrap();
        let mut raw = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
            .await
            .expect("listener should answer queries")
            .unwrap();
        decode_response(&raw[..n]).unwrap()
    }
    let mut fakes = Vec::new();
    for i in 1..=4 {
        let resp = query(&cli, 0x20 + i, &format!("d{i}.test")).await;
        assert_eq!(resp.rcode, 0, "answers NOERROR before filling");
        let DnsAnswerData::A(ip) = resp.answers[0].data else {
            panic!("should be an A answer");
        };
        fakes.push(ip);
    }
    let ctx = table
        .reverse_with_context(&fakes[0])
        .expect("context should exist");
    assert_eq!(ctx.domain, "d1.test");
    assert_eq!(
        ctx.generation_id, "gen-live-1",
        "generation source reading should land in the binding"
    );

    // pin the whole pool → new domain SERVFAIL (no handing out in-use
    // addresses)
    for ip in &fakes {
        assert!(table.pin(ip), "pin in-use address");
    }
    let resp = query(&cli, 0x30, "overflow.test").await;
    assert_eq!(resp.rcode, 2, "fully pinned exhaustion should be SERVFAIL");
    assert!(resp.answers.is_empty());

    // bridge-close drain
    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// RIL-142 dual-stack answer (acceptance: dual-stack mapping pool): with
/// the v6 pool present, AAAA queries are answered with a stable pool-range
/// fake address (no upstream touch — mock count does not increase; TTL 1;
/// reverse lookup for each family restores the domain; v4 pool behavior
/// coexists with zero diff).
#[tokio::test]
async fn fakeip_v6_pool_answers_aaaa_and_reverse_works() {
    let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let table = Arc::new(
        rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30")
            .unwrap()
            .with_v6_cidr("fd6e:fd93:5d8f::/126")
            .unwrap(),
    );
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        None,
    );
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    async fn query_aaaa(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
        let q = encode_query(id, domain, DnsRecordType::Aaaa).unwrap();
        cli.send(&q).await.unwrap();
        let mut raw = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
            .await
            .expect("listener should answer queries")
            .unwrap();
        decode_response(&raw[..n]).unwrap()
    }

    let r1 = query_aaaa(&cli, 0x41, "v6.test").await;
    assert_eq!(
        r1.rcode, 0,
        "AAAA with the v6 pool present should be NOERROR"
    );
    let DnsAnswerData::Aaaa(ip6) = r1.answers[0].data else {
        panic!("should be an AAAA answer");
    };
    assert_eq!(r1.answers[0].ttl, 1, "fake address TTL 1");
    assert_eq!(r1.answers[0].rtype, DnsRecordType::Aaaa);
    assert!(
        table.in_range_ip(&std::net::IpAddr::V6(ip6)),
        "fake v6 falls in the pool range"
    );
    assert_eq!(
        table.reverse_ip(&std::net::IpAddr::V6(ip6)).as_deref(),
        Some("v6.test"),
        "v6 reverse lookup restores the domain"
    );
    // same domain again → the same fake address (stable); pool path
    // without touching upstream
    let r2 = query_aaaa(&cli, 0x42, "v6.test").await;
    let DnsAnswerData::Aaaa(ip6_again) = r2.answers[0].data else {
        panic!("should be an AAAA answer");
    };
    assert_eq!(
        ip6, ip6_again,
        "same domain AAAA always yields the same fake address"
    );

    // A query goes through the v4 pool (coexists with zero diff); v4
    // reverse lookup is unaffected by the v6 binding
    let qa = encode_query(0x43, "v6.test", DnsRecordType::A).unwrap();
    cli.send(&qa).await.unwrap();
    let mut raw = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
        .await
        .expect("A answer")
        .unwrap();
    let ra = decode_response(&raw[..n]).unwrap();
    let DnsAnswerData::A(ip4) = ra.answers[0].data else {
        panic!("should be an A answer");
    };
    assert!(table.in_range(&ip4), "fake v4 falls in the v4 pool range");
    assert_eq!(table.reverse(&ip4).as_deref(), Some("v6.test"));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no upstream touch at all (A/AAAA both answered from pools)"
    );

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// RIL-142 zero diff for existing setups (acceptance: switching/absent
/// has clear behavior): when the v6 pool is absent (no range6), AAAA
/// queries explicitly fall back to real resolution — the upstream answer
/// is written back as-is, neither a fabricated fake address nor
/// SERVFAIL.
#[tokio::test]
async fn fakeip_v6_absent_falls_back_to_real_resolution() {
    let (mock, hits) = spawn_mock(|d| {
        (
            0,
            vec![DnsAnswer {
                domain: d.to_string(),
                rtype: DnsRecordType::Aaaa,
                ttl: 60,
                data: DnsAnswerData::Aaaa("2001:db8::42".parse().unwrap()),
            }],
        )
    })
    .await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    // v4 pool present, no v6 pool (existing fake-ip surface as-is)
    let table = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        None,
    );
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let q = encode_query(0x51, "real6.test", DnsRecordType::Aaaa).unwrap();
    cli.send(&q).await.unwrap();
    let mut raw = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
        .await
        .expect("listener should answer queries")
        .unwrap();
    let resp = decode_response(&raw[..n]).unwrap();
    assert_eq!(resp.rcode, 0);
    let DnsAnswerData::Aaaa(ip6) = resp.answers[0].data else {
        panic!("should be an AAAA answer");
    };
    assert_eq!(
        ip6,
        "2001:db8::42".parse::<Ipv6Addr>().unwrap(),
        "upstream real answer written back as-is"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "v6 pool absent should touch upstream (real resolution)"
    );
    assert_eq!(table.len(), 0, "AAAA query must not write the v4 pool");

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// RIL-142 exceptions (acceptance: exception surface is explicit): queries
/// matching an exception suffix skip pool allocation and resolve for real
/// (no pool write, upstream touched); non-exception domains are answered
/// with fake addresses as usual.
#[tokio::test]
async fn fakeip_exceptions_skip_pool_allocation() {
    let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 8, 8], 60)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let table = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30").unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        None,
    )
    .with_fake_ip_exceptions(Arc::new(rillane_core::fake_ip::FakeIpExceptions::new(&[
        "except.example".to_string(),
    ])));
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    async fn query_a(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
        let q = encode_query(id, domain, DnsRecordType::A).unwrap();
        cli.send(&q).await.unwrap();
        let mut raw = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
            .await
            .expect("listener should answer queries")
            .unwrap();
        decode_response(&raw[..n]).unwrap()
    }

    // exception subdomain hit → real resolution (upstream answer written
    // back as-is)
    let r = query_a(&cli, 0x61, "a.except.example").await;
    assert_eq!(r.rcode, 0);
    let DnsAnswerData::A(ip) = r.answers[0].data else {
        panic!("should be an A answer");
    };
    assert_eq!(
        ip,
        Ipv4Addr::new(8, 8, 8, 8),
        "exception hit takes real resolution"
    );
    assert!(
        !table.in_range(&ip),
        "exception answer must not fall in the pool range"
    );

    // similar name that is not a full-label match → fake address as usual
    let r = query_a(&cli, 0x62, "notexcept.example").await;
    let DnsAnswerData::A(fake_ip) = r.answers[0].data else {
        panic!("should be an A answer");
    };
    assert!(
        table.in_range(&fake_ip),
        "non-exception gets a fake address as usual"
    );

    // pool allocation only records non-exception domains (exception
    // queries consume nothing)
    assert_eq!(table.len(), 1, "exception domains do not enter the pool");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "only the exception query touches upstream"
    );

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// RIL-020 upstream socket bypass: with egress_mark ≠ 0, UDP upstream
/// queries go through the net_mark connection surface (in CAP-less
/// environments a set_mark failure degrades to a plain socket) — mark
/// global-state serialization per the net_mark test discipline.
#[tokio::test]
async fn resolver_with_egress_mark_still_resolves_via_marked_path() {
    let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [9, 9, 9, 9], 60)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        egress_mark: 0x5E45,
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let answers = resolver
        .resolve("marked.test", DnsRecordType::A)
        .await
        .expect("with mark ≠ 0 (degraded or real) resolution should still succeed");
    assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "upstream should have received the query"
    );
}

/// G2-15 hosts mapping: A/AAAA hits answer directly with the mapped
/// real address (no upstream touch, no fake-ip, TTL 1); a name hit with
/// a mismatched family yields an empty NOERROR without leaking upstream;
/// a miss falls through to the existing paths (A → fake-ip pool range,
/// AAAA → upstream); hosts take priority over fake-ip (domains in the
/// table get the true value, not a fake address).
#[tokio::test]
async fn hosts_answers_before_upstream_and_fake_ip() {
    let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Udp(mock)],
        ..base_cfg()
    };
    let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
    let mut map = std::collections::BTreeMap::new();
    map.insert("mapped.test".to_string(), "10.0.0.9".to_string());
    map.insert("v6only.test".to_string(), "::1".to_string());
    let hosts = Arc::new(rillane_core::hosts::DnsHosts::from_map(&map).unwrap());
    let table = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = LocalDnsServer::new(
        resolver,
        "127.0.0.1".parse().unwrap(),
        port,
        Some(table.clone()),
        Some(hosts),
    );
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(rx));
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();

    let query = |id: u16, domain: &str, qtype: DnsRecordType| {
        let domain = domain.to_string();
        let cli = &cli;
        async move {
            let mut raw = [0u8; 512];
            for _ in 0..100 {
                let q = encode_query(id, &domain, qtype).unwrap();
                if cli.send(&q).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut raw)).await
                {
                    return decode_response(&raw[..n]).unwrap();
                }
            }
            panic!("listener did not answer {domain} {qtype:?} in time");
        }
    };

    // A hit → real mapped address (outside pool range, not the upstream
    // true value), no upstream touch
    let resp = query(0x21, "mapped.test", DnsRecordType::A).await;
    let DnsAnswerData::A(mapped) = resp.answers[0].data else {
        panic!("should be an A answer");
    };
    assert_eq!(resp.rcode, 0);
    assert_eq!(
        mapped,
        Ipv4Addr::new(10, 0, 0, 9),
        "hosts mapping answers with the real value"
    );
    assert_eq!(resp.answers[0].ttl, 1);
    assert!(
        !table.in_range(&mapped),
        "hosts hit does not go through fake-ip"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // name hit with mismatched family (mapped.test is v4 only) → empty
    // NOERROR, no upstream leak
    let resp = query(0x22, "mapped.test", DnsRecordType::Aaaa).await;
    assert_eq!(resp.rcode, 0, "family mismatch should be an empty NOERROR");
    assert!(
        resp.answers.is_empty(),
        "family mismatch should answer no records"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // AAAA hits a v6 entry → answered directly
    let resp = query(0x23, "v6only.test", DnsRecordType::Aaaa).await;
    let DnsAnswerData::Aaaa(v6) = resp.answers[0].data else {
        panic!("should be an AAAA answer");
    };
    assert_eq!(v6, std::net::Ipv6Addr::LOCALHOST);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // off-table domain: A → fake-ip pool range (hosts miss falls back to
    // the existing path)
    let resp = query(0x24, "unknown.test", DnsRecordType::A).await;
    let DnsAnswerData::A(fake) = resp.answers[0].data else {
        panic!("should be an A answer");
    };
    assert!(
        table.in_range(&fake),
        "off-table A should go through the fake-ip pool range: {fake}"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // off-table domain AAAA → upstream (fake-ip only intercepts A; count
    // distinguishable)
    let _ = query(0x25, "unknown.test", DnsRecordType::Aaaa).await;
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "off-table AAAA should touch upstream"
    );

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// §7-7 factory: UDP works / encrypted upstream Err / zero upstreams Err /
/// port 0 Err
#[test]
fn factory_udp_ok_encrypted_err() {
    let dns_cfg = |servers: Vec<DnsServer>, port: u16| DnsConfig {
        mode: DnsMode::Direct,
        servers,
        cache: None,
        filters: vec![],
        enabled: true,
        local_port: port,
        local_address: "127.0.0.1".parse().unwrap(),
        timeout: Duration::from_secs(1),
        retries: 1,
    };
    let udp = DnsServer::new(
        "udp".into(),
        "223.5.5.5:53".parse().unwrap(),
        DnsServerType::Udp,
    );
    let h = EngineDnsHandler::from_dns_config(&dns_cfg(vec![udp], 15353)).unwrap();
    assert_eq!(h.config().local_port, 15353);
    let mut doh = DnsServer::new(
        "doh".into(),
        "1.1.1.1:443".parse().unwrap(),
        DnsServerType::Doh,
    );
    doh.tls_config = Some(TlsConfig::new("cloudflare-dns.com".into()));
    let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![doh], 15353)).unwrap_err();
    assert!(err.to_string().contains("UDP"), "{err}");
    let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![], 15353)).unwrap_err();
    assert!(err.to_string().contains("UDP"), "{err}");
    let udp = DnsServer::new(
        "udp".into(),
        "223.5.5.5:53".parse().unwrap(),
        DnsServerType::Udp,
    );
    let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![udp], 0)).unwrap_err();
    assert!(err.to_string().contains("port"), "{err}");
}

/// DnsHandler bridge: handle_query pass-through + start/stop lifecycle
#[tokio::test]
async fn handler_lifecycle_and_handle_query() {
    let (mock, _) = spawn_mock(|_| (0, vec![v4("x", [1, 0, 0, 1], 60)])).await;
    let dns_cfg = DnsConfig {
        mode: DnsMode::Direct,
        servers: vec![DnsServer::new("udp".into(), mock, DnsServerType::Udp)],
        cache: None,
        filters: vec![],
        enabled: true,
        local_port: 15354,
        local_address: "127.0.0.1".parse().unwrap(),
        timeout: Duration::from_secs(2),
        retries: 0,
    };
    let h = EngineDnsHandler::from_dns_config(&dns_cfg).unwrap();
    let q = DnsQuery {
        id: 7,
        domain: "example.com".into(),
        record_type: DnsRecordType::A,
        query_type: DnsQueryType::Standard,
        client_ip: "127.0.0.1".parse().unwrap(),
        timestamp: Instant::now(),
    };
    let resp = h.handle_query(q).await.unwrap();
    assert_eq!(resp.query_id, 7);
    assert_eq!(resp.response_code, DnsResponseCode::NoError);
    assert_eq!(resp.records.len(), 1);
    assert!(
        matches!(&resp.records[0].data, DnsRecordData::A(ip) if *ip == "1.0.0.1".parse::<Ipv4Addr>().unwrap()),
        "A record data surface: {:?}",
        resp.records[0].data
    );
    h.start().await.unwrap();
    assert!(h.start().await.is_err(), "duplicate start should Err");
    h.stop().await.unwrap();
    h.start().await.unwrap();
    h.stop().await.unwrap();
}

// -------------------------------------------------------------------
// G1-8: encrypted upstreams (DoT RFC 7858 / DoH RFC 8484)
// -------------------------------------------------------------------

/// Upstream string three-form parsing: `ip:port` (UDP) / `tls://`,
/// `dot://` (DoT, default 853) / `https://` (DoH); other forms and
/// invalid values are rejected.
#[test]
fn upstream_parse_forms() {
    assert_eq!(
        DnsUpstream::parse(" 1.2.3.4:53 ").unwrap(),
        DnsUpstream::Udp("1.2.3.4:53".parse().unwrap())
    );
    assert_eq!(
        DnsUpstream::parse("tls://dns.example").unwrap(),
        DnsUpstream::Dot {
            host: "dns.example".into(),
            port: 853,
            sni: "dns.example".into()
        }
    );
    assert_eq!(
        DnsUpstream::parse("dot://dns.example:8853").unwrap(),
        DnsUpstream::Dot {
            host: "dns.example".into(),
            port: 8853,
            sni: "dns.example".into()
        }
    );
    assert_eq!(
        DnsUpstream::parse("https://dns.example/dns-query").unwrap(),
        DnsUpstream::Doh {
            url: "https://dns.example/dns-query".into()
        }
    );
    assert!(DnsUpstream::parse("ftp://x").is_err());
    assert!(DnsUpstream::parse("tls://").is_err());
    assert!(DnsUpstream::parse("https://").is_err());
    assert!(DnsUpstream::parse("1.2.3.4:0").is_err());
    assert!(DnsUpstream::parse("no-address").is_err());
    assert!(DnsUpstream::parse("tls://h:0").is_err());
}

/// Loopback self-signed acceptor (SAN=localhost; used together with
/// tls_skip_verify)
fn loopback_acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen self-signed cert");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("cert PEM parse");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key read");
    let builder = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol version");
    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert assembly"),
    ))
}

/// DoT loopback (RFC 7858): 2-byte big-endian length prefix per message;
/// response id matches the query id.
#[tokio::test]
async fn dot_loopback_roundtrip() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = loopback_acceptor();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut len_buf = [0u8; 2];
        if tls.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
        if tls.read_exact(&mut buf).await.is_err() {
            return;
        }
        let Ok(q) = decode_query(&buf) else {
            return;
        };
        let reply = encode_response(q.id, &q.domain, q.qtype, 0, &[v4("d", [10, 1, 2, 3], 120)]);
        if tls
            .write_all(&(reply.len() as u16).to_be_bytes())
            .await
            .is_err()
        {
            return;
        }
        let _ = tls.write_all(&reply).await;
    });

    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Dot {
            host: "127.0.0.1".into(),
            port,
            sni: "localhost".into(),
        }],
        tls_skip_verify: true,
        egress_mark: 0,
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("dot.test", DnsRecordType::A).await.unwrap();
    assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 1, 2, 3)));
}

/// RIL-144 bootstrap-exclusive surface (acceptance: "prevent resolution
/// dependency cycles and TUN re-capture" + "failure does not silently
/// return to system DNS"): ① a DoT domain host resolves through the
/// bootstrap group to 127.0.0.1 and completes a DoT loopback round-trip
/// (bootstrap declared → exclusive path); ② bootstrap declared but
/// resolution fails → the error names bootstrap — host is localhost,
/// which the system resolver could resolve (if the code silently fell
/// back, the error would not contain the word bootstrap).
#[tokio::test]
async fn dot_domain_host_uses_exclusive_bootstrap() {
    // bootstrap group: UDP mock answers any query as 127.0.0.1
    let (mock, _) = spawn_mock(|_| (0, vec![v4("dot.boot.test", [127, 0, 0, 1], 60)])).await;
    // DoT upstream: domain host + local random-port loopback service
    // (same convention as dot_loopback)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = loopback_acceptor();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut len_buf = [0u8; 2];
        if tls.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
        if tls.read_exact(&mut buf).await.is_err() {
            return;
        }
        let Ok(q) = decode_query(&buf) else {
            return;
        };
        let reply = encode_response(q.id, &q.domain, q.qtype, 0, &[v4("d", [10, 1, 2, 3], 120)]);
        if tls
            .write_all(&(reply.len() as u16).to_be_bytes())
            .await
            .is_err()
        {
            return;
        }
        let _ = tls.write_all(&reply).await;
    });

    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Dot {
            host: "dot.boot.test".into(),
            port,
            sni: "localhost".into(),
        }],
        bootstrap: vec![DnsUpstream::Udp(mock)],
        tls_skip_verify: true,
        egress_mark: 0,
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("boot.test", DnsRecordType::A).await.unwrap();
    assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 1, 2, 3)));
    // snapshot reports as-is: exclusive mode + bootstrap group Display
    let snap = r.resolver_snapshot();
    assert_eq!(snap.bootstrap_mode, "declared-exclusive");
    assert_eq!(snap.bootstrap, vec![format!("udp:{mock}")]);
    assert!(!snap.doh_egress_marked, "DoH gap is always named false");
}

/// RIL-144: bootstrap declared but resolution fails → the query fails
/// and the error names bootstrap (acceptance "failure does not silently
/// return to system DNS" — no silent fallback to the system resolver).
#[tokio::test]
async fn dot_domain_host_bootstrap_failure_is_named() {
    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Dot {
            // localhost is resolvable by the system resolver — a silent
            // fallback would connect to 127.0.0.1:1 (error would not
            // contain the word bootstrap)
            host: "localhost".into(),
            port: 1,
            sni: "localhost".into(),
        }],
        bootstrap: vec![DnsUpstream::Udp("127.0.0.1:1".parse().unwrap())],
        tls_skip_verify: true,
        egress_mark: 0,
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let err = r
        .resolve("x.boot.test", DnsRecordType::A)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("bootstrap"),
        "error should name the bootstrap surface (no silent fallback to the system resolver):{err}"
    );
    // bootstrap not declared = existing behavior (snapshot names
    // system-fallback)
    let cfg2 = ResolverConfig {
        trusted: vec![DnsUpstream::Dot {
            host: "localhost".into(),
            port: 1,
            sni: "localhost".into(),
        }],
        ..base_cfg()
    };
    let r2 = DnsResolver::new(cfg2).unwrap();
    assert_eq!(r2.resolver_snapshot().bootstrap_mode, "system-fallback");
}

/// DoH loopback (RFC 8484 GET): `?dns=` base64url without padding,
/// payload id=0, `application/dns-message`; the response body is the
/// wire message.
#[tokio::test]
async fn doh_loopback_roundtrip() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = loopback_acceptor();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        // read the request until the headers end (\r\n\r\n)
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = match tls.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let path = text.split_whitespace().nth(1).unwrap_or("");
        let b64 = path
            .split("dns=")
            .nth(1)
            .unwrap_or("")
            .split('&')
            .next()
            .unwrap_or("");
        let Ok(wire) = URL_SAFE_NO_PAD.decode(b64) else {
            return;
        };
        let Ok(q) = decode_query(&wire) else {
            return;
        };
        let reply = encode_response(q.id, &q.domain, q.qtype, 0, &[v4("h", [10, 0, 9, 9], 60)]);
        let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
        if tls.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let _ = tls.write_all(&reply).await;
    });

    let cfg = ResolverConfig {
        trusted: vec![DnsUpstream::Doh {
            url: format!("https://127.0.0.1:{port}/dns-query"),
        }],
        tls_skip_verify: true,
        egress_mark: 0,
        ..base_cfg()
    };
    let r = DnsResolver::new(cfg).unwrap();
    let a = r.resolve("doh.test", DnsRecordType::A).await.unwrap();
    assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 0, 9, 9)));
}

/// DoH payload id=0 convention (RFC 8484 §4.1): the first two bytes
/// (id field) of the query packet sent by doh_exchange are 0; contrast
/// with the UDP/DoT path where the id is encoded as-is.
#[test]
fn doh_payload_uses_zero_id() {
    let packet = encode_query(0, "zero.test", DnsRecordType::A).unwrap();
    assert_eq!(&packet[..2], &[0, 0], "DoH payload id must be 0");
    let packet = encode_query(0x4E00, "zero.test", DnsRecordType::A).unwrap();
    assert_eq!(&packet[..2], &[0x4E, 0x00], "UDP/DoT id encoded as-is");
}
