//! RIL-086 part 2: real runtime acceptance of DNS resolution/caching under parallel load on Linux.
//!
//! local UDP mock upstream (real wire-format encode/decode, no external network) plus a real `DnsService`
//! listening locally, verifying the DNS surface under parallelism: ① concurrent queries for the same cold name from many clients use
//! singleflight (one upstream hit, others await the broadcast result, preventing stampede); ② after a hit,
//! a second query uses the cache (upstream counter unchanged, cache_hits grows); ③ `clear_cache`
//! sends later queries back upstream (network change/ops flush takes effect); ④ different domains resolve independently with no cross-answers.
//!
//! Scope: loopback DNS listener plus mock upstream only; no TUN interception, public resolvers, or
//! six-platform real-device matrix - the core 'real websites/QUIC alongside games' scenario remains partial.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_config::{DnsBlockConfig, DnsGroup};
use rillane_platform::network::{
    dns_engine::{
        decode_query, decode_response, encode_query, encode_response, DnsAnswer, DnsAnswerData,
        DnsUpstream,
    },
    DnsRecordType,
};
use rillane_runtime::{dns_block_to_resolver_config, DnsService};
use tokio::net::UdpSocket;

/// mock upstream: real RFC1035 query/response codec, maps domains to A records, and counts
/// received queries (observation anchor for singleflight/cache assertions).
async fn spawn_mock() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("mock bind"));
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = hits.clone();
    let task_sock = sock.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = task_sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(q) = decode_query(&buf[..n]) else {
                continue;
            };
            task_hits.fetch_add(1, Ordering::Relaxed);
            let ip = match q.domain.as_str() {
                "alpha.test" => Ipv4Addr::new(9, 9, 9, 9),
                "beta.test" => Ipv4Addr::new(8, 8, 8, 8),
                _ => Ipv4Addr::new(7, 7, 7, 7),
            };
            let answers = vec![DnsAnswer {
                domain: q.domain.clone(),
                rtype: DnsRecordType::A,
                ttl: 60,
                data: DnsAnswerData::A(ip),
            }];
            let resp = encode_response(q.id, &q.domain, q.qtype, 0, &answers);
            let _ = task_sock.send_to(&resp, peer).await;
        }
    });
    (sock.local_addr().expect("mock address"), hits)
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("probe bind")
        .local_addr()
        .expect("port")
        .port()
}

/// one real UDP query: encode -> local DNS listener -> decode response, returning the A address.
async fn query(listen_port: u16, id: u16, domain: &str) -> Ipv4Addr {
    let cli = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    cli.connect(SocketAddr::from(([127, 0, 0, 1], listen_port)))
        .await
        .expect("connect to local DNS");
    let q = encode_query(id, domain, DnsRecordType::A).expect("query encode");
    let raw = tokio::time::timeout(Duration::from_secs(3), async {
        for _ in 0..100 {
            if cli.send(&q).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            let mut buf = [0u8; 512];
            if let Ok(n) = cli.recv(&mut buf).await {
                return buf[..n].to_vec();
            }
        }
        panic!("no DNS response received");
    })
    .await
    .expect("response within 3s");
    let resp = decode_response(&raw).expect("response decode");
    assert_eq!(resp.id, id, "response ID should match");
    assert_eq!(resp.rcode, 0, "response should succeed");
    let DnsAnswerData::A(ip) = resp.answers[0].data else {
        panic!("expected an A response");
    };
    ip
}

fn service(mock: SocketAddr, port: u16) -> DnsService {
    let block: DnsBlockConfig = serde_yaml::from_str(
        "default_group: trusted\ntrusted: ['127.0.0.1:53']\ncache: { max_entries: 64 }",
    )
    .expect("block parse");
    let mut cfg = dns_block_to_resolver_config(&block, &[]).expect("convert");
    assert_eq!(block.default_group, DnsGroup::Trusted);
    cfg.trusted = vec![DnsUpstream::Udp(mock)];
    let resolver =
        Arc::new(rillane_platform::network::DnsResolver::new(cfg).expect("resolver assembly"));
    DnsService::new(
        resolver,
        SocketAddr::from(([127, 0, 0, 1], port)),
        None,
        None,
    )
}

/// end-to-end parallel DNS surface: cold-name singleflight -> cache -> flush -> back to upstream.
#[tokio::test]
async fn dns_parallel_queries_cache_and_flush() {
    let (mock, hits) = spawn_mock().await;
    let port = free_udp_port();
    let svc = service(mock, port);
    svc.start().await.expect("start DNS listener");

    // eight clients query the same cold name simultaneously: singleflight should merge into one upstream query.
    let clients = (0..8u16).map(|i| query(port, 0x1000 + i, "alpha.test"));
    let results = futures::future::join_all(clients).await;
    for ip in &results {
        assert_eq!(
            *ip,
            Ipv4Addr::new(9, 9, 9, 9),
            "concurrent queries should get the same correct A record"
        );
    }
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "concurrent cold name should hit upstream once (singleflight prevents stampede)"
    );
    let snap = svc.stats_snapshot();
    assert_eq!(snap.total_queries, 8, "all eight queries should be counted");
    assert_eq!(snap.upstream_failures, 0, "zero upstream failures");

    // cache hit: querying the same domain again leaves the upstream count unchanged and grows cache_hits.
    let before = snap.cache_hits;
    assert_eq!(
        query(port, 0x2000, "alpha.test").await,
        Ipv4Addr::new(9, 9, 9, 9)
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "cache hit must not touch upstream"
    );
    assert!(
        svc.stats_snapshot().cache_hits > before,
        "cache hit should be counted"
    );

    // different domains resolve independently: one upstream hit each, no cross-answers.
    assert_eq!(
        query(port, 0x2001, "beta.test").await,
        Ipv4Addr::new(8, 8, 8, 8)
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        2,
        "the second cold name should hit upstream independently"
    );

    // after flushing the cache, the same domain goes back upstream (network change/ops path takes effect).
    svc.clear_cache();
    assert_eq!(
        query(port, 0x2002, "alpha.test").await,
        Ipv4Addr::new(9, 9, 9, 9)
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        3,
        "after clear_cache the query should return upstream (cache invalidated)"
    );

    svc.stop().await.expect("final stop");
}
