//! Parallel load performance comparison (RIL-089 / same node, circuit and load on Linux): three workloads on
//! the same runtime instance, the same routing (default direct) and the same loopback circuit — game small
//! packets alone / web throughput alone / both co-running; each round prints p50/p95, jitter, effective loss,
//! TTFB, throughput, process CPU/RSS and the repeat count (numbers go into `docs/parallel-load.md`). The
//! scheduling-policy comparison (fair scheduling vs first-come-first-served) is done deterministically at the
//! decision layer — an honest scope until the egress send loop is wired (RIL-025 boundary note); fallback and
//! no-benefit conditions are reported alongside the comparison. The test pins only conservative upper bounds to
//! prevent regressions (catching starvation and unbounded residency), not tiny cross-machine differences.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rillane_config::{
    ControlConfig, EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
    RoutingConfig, TelemetryConfig, UdpConfig,
};
use rillane_core::{
    FairScheduler, Grant, QualityMetric, QualitySample, SampleSource, ScenarioProfile,
    ScenarioScorer, ScheduleShape, ScoreInputs, StayReason, SwitchDecision, TrafficClass,
};
use rillane_runtime::{Runtime, RuntimeBuilder, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------
// Load shape (comparison load definition: all three arms share one shape)
// ---------------------------------------------------------------------------

/// Game small-packet session count (same shape for parallel/alone arms)
const GAME_SESSIONS: usize = 4;
/// Round trips per session (RTT sample count)
const GAME_PINGS: usize = 200;
/// Game small-packet size (bytes)
const PING_BYTES: usize = 100;
/// Web throughput session count
const WEB_SESSIONS: usize = 4;
/// Bytes per session (total echoed)
const WEB_BYTES: u64 = 2 * 1024 * 1024;
/// Web read/write chunk
const WEB_CHUNK: usize = 64 * 1024;
/// Repeat rounds for the parallel arm
const ROUNDS: usize = 5;

// ---------------------------------------------------------------------------
// Runtime assembly (same discipline as RIL-095 takeover acceptance)
// ---------------------------------------------------------------------------

/// Serialize the bind surface for parallel tests (probe port → release → the rebind window is not stolen by parallel tests)
static BIND_GUARD: Mutex<()> = Mutex::const_new(());

/// Probe a free port and release it immediately (used inside the rebind window)
fn free_bind() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    format!("127.0.0.1:{}", l.local_addr().expect("port").port())
}

/// Loopback echo service ("real target"): echoes received TCP payload chunk by chunk (small packets echoed
/// one by one = game ping-pong; large streams echoed back = web downloads)
async fn spawn_echo_server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo listener");
    let port = l.local_addr().expect("port").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; WEB_CHUNK];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Runnable config shell (loopback SOCKS5 ingress + single direct egress + default route)
fn bench_runtime_config(socks_bind: String) -> RillaneConfig {
    RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: TelemetryConfig {
            log_level: "warn".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "bench-socks".to_string(),
            spec: IngressConfig::Socks5 {
                bind: socks_bind,
                auth: None,
                udp_enabled: Some(false),
            },
        }],
        egress: vec![EgressDescriptor {
            name: "local-direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: RoutingConfig {
            default_node: "local-direct".to_string(),
            ..RoutingConfig::default()
        },
        udp: UdpConfig {
            enabled: false,
            ..Default::default()
        },
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    }
}

/// Assemble and start the runtime (with the guard-serialized bind window)
async fn start_bench_runtime() -> (String, u16, u16, Arc<Runtime>) {
    let _guard = BIND_GUARD.lock().await;
    let socks_bind = free_bind();
    let game_port = spawn_echo_server().await;
    let web_port = spawn_echo_server().await;
    let runtime = Arc::new(
        RuntimeBuilder::new(bench_runtime_config(socks_bind.clone()))
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("runtime assembly"),
    );
    let _tasks = runtime.start().await.expect("start");
    drop(_guard);
    (socks_bind, game_port, web_port, runtime)
}

/// SOCKS5 no-auth CONNECT establishes a data channel to the target (one handshake, shared by many round trips)
async fn socks5_channel(bind: &str, target_port: u16) -> tokio::net::TcpStream {
    tokio::time::timeout(Duration::from_secs(10), async move {
        // The ingress bind in start() happens asynchronously — retry while waiting for the listener to be ready
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut s = None;
        while s.is_none() {
            match tokio::net::TcpStream::connect(bind).await {
                Ok(stream) => s = Some(stream),
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(e) => panic!("connect {bind} failed: {e}"),
            }
        }
        let mut s = s.expect("connect ingress");
        s.write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("method negotiation");
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.expect("method reply");
        assert_eq!(method[1], 0x00, "no-auth should be selected");
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req).await.expect("CONNECT request");
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.expect("CONNECT reply");
        assert_eq!(
            reply[1], 0x00,
            "CONNECT should succeed (loopback direct connection)"
        );
        s
    })
    .await
    .expect("channel established within 10s")
}

// ---------------------------------------------------------------------------
// Load arms: game small packets / web throughput
// ---------------------------------------------------------------------------

/// One game session: ping-pong packet by packet, returning (rtt_µs samples, effective loss count).
/// Payload is verified per packet (wrong echoed content also counts as loss).
async fn game_session(bind: String, target_port: u16, pings: usize) -> (Vec<u64>, usize) {
    let mut s = socks5_channel(&bind, target_port).await;
    let mut rtts = Vec::with_capacity(pings);
    let mut loss = 0usize;
    for i in 0..pings {
        let payload: Vec<u8> = (0..PING_BYTES).map(|k| (i + k) as u8).collect();
        let t0 = Instant::now();
        let echo = tokio::time::timeout(Duration::from_secs(5), async {
            s.write_all(&payload).await.expect("ping send");
            let mut back = vec![0u8; PING_BYTES];
            s.read_exact(&mut back).await.expect("ping readback");
            back
        })
        .await;
        match echo {
            Ok(back) if back == payload => rtts.push(t0.elapsed().as_micros() as u64),
            Ok(_) => loss += 1, // content mismatch — effective loss
            Err(_) => {
                loss += 1; // timeout — effective loss
                break; // chain is no longer trustworthy; cut losses for this session
            }
        }
    }
    (rtts, loss)
}

/// Game arm: parallel sessions aggregate RTT samples and attempt counts
async fn run_game_arm(
    bind: &str,
    port: u16,
    sessions: usize,
    pings: usize,
) -> (Vec<u64>, usize, usize) {
    let mut handles = Vec::new();
    for _ in 0..sessions {
        let owned = bind.to_string();
        handles.push(tokio::spawn(game_session(owned, port, pings)));
    }
    let mut rtts = Vec::new();
    let mut loss = 0usize;
    for h in handles {
        let (r, l) = h.await.expect("game session joined");
        rtts.extend(r);
        loss += l;
    }
    let attempts = sessions * pings;
    (rtts, loss, attempts)
}

/// One web session: write the full payload + streamed readback, returning (TTFB ms, MiB/s, bytes read back).
async fn web_session(bind: String, target_port: u16, total: u64) -> (f64, f64, u64) {
    let s = socks5_channel(&bind, target_port).await;
    let (mut rd, mut wr) = tokio::io::split(s);
    // The writer runs as a separate task — writing and reading concurrently avoids a buffering deadlock from writing everything before reading
    let writer = tokio::spawn(async move {
        let chunk = vec![0xA5u8; WEB_CHUNK];
        let mut left = total;
        while left > 0 {
            let n = left.min(WEB_CHUNK as u64) as usize;
            wr.write_all(&chunk[..n]).await.expect("write");
            left -= n as u64;
        }
    });
    let started = Instant::now();
    let mut got = 0u64;
    let mut ttfb_ms = 0.0f64;
    let mut buf = vec![0u8; WEB_CHUNK];
    while got < total {
        let n = tokio::time::timeout(
            Duration::from_secs(30),
            rd.read(&mut buf[..((total - got) as usize).min(WEB_CHUNK)]),
        )
        .await
        .expect("readback completed within 30s")
        .expect("readback");
        if n == 0 {
            panic!("peer closed early");
        }
        if got == 0 {
            ttfb_ms = started.elapsed().as_secs_f64() * 1e3;
        }
        got += n as u64;
    }
    writer.await.expect("writer joined");
    let secs = started.elapsed().as_secs_f64();
    let mib_s = (total as f64 / (1024.0 * 1024.0)) / secs;
    (ttfb_ms, mib_s, got)
}

/// Web arm: parallel sessions aggregated one by one
async fn run_web_arm(bind: &str, port: u16, sessions: usize, total: u64) -> Vec<(f64, f64, u64)> {
    let mut handles = Vec::new();
    for _ in 0..sessions {
        let owned = bind.to_string();
        handles.push(tokio::spawn(web_session(owned, port, total)));
    }
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.expect("web session joined"));
    }
    out
}

// ---------------------------------------------------------------------------
// Measurement surface
// ---------------------------------------------------------------------------

fn percentile(mut xs: Vec<u64>, p: f64) -> u64 {
    xs.sort_unstable();
    let idx = ((xs.len() as f64 - 1.0) * p).round() as usize;
    xs.get(idx).copied().unwrap_or(0)
}

/// Jitter: mean absolute difference between adjacent samples (ms units)
fn jitter_ms(rtts_us: &[u64]) -> f64 {
    if rtts_us.len() < 2 {
        return 0.0;
    }
    let sum: u64 = rtts_us.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
    sum as f64 / (rtts_us.len() - 1) as f64 / 1e3
}

/// Process CPU ticks (CLK_TCK=100 units; utime+stime; returns 0 on non-Linux)
fn cpu_ticks() -> u64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // rest[0]=state (column 3) — utime is column 14 → idx 11, stime column 15 → idx 12
    fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        + fields
            .get(12)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
}

/// Resident memory (KiB; Linux /proc/self/statm; 0 = not measured on other platforms)
fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map(|pages| pages * 4096 / 1024)
        .unwrap_or(0)
}

fn game_stats(rtts: &[u64]) -> (f64, f64, f64) {
    (
        percentile(rtts.to_vec(), 0.50) as f64 / 1e3,
        percentile(rtts.to_vec(), 0.95) as f64 / 1e3,
        jitter_ms(rtts),
    )
}

// ---------------------------------------------------------------------------
// End-to-end comparison (same instance / same route / same loopback circuit)
// ---------------------------------------------------------------------------

/// Three-arm comparison: game alone / web alone / co-running (ROUNDS repeated rounds).
/// Co-running = one instance carrying both workloads at once — bounded game tail latency, no web starvation,
/// no effective loss per packet, bounded residency. All comparison numbers are printed (p50/p95, jitter,
/// effective loss, TTFB, throughput, CPU/RSS, rounds); assertions only pin conservative upper bounds.
#[tokio::test]
async fn parallel_load_arms_measured_with_bounds() {
    let (bind, game_port, web_port, runtime) = start_bench_runtime().await;
    let rss0 = rss_kb();

    // —— Arm 1: game small packets alone (baseline)——
    let (alone_rtts, alone_loss, alone_attempts) =
        run_game_arm(&bind, game_port, GAME_SESSIONS, GAME_PINGS).await;
    let (a_p50, a_p95, a_jit) = game_stats(&alone_rtts);

    // —— Arm 2: web throughput alone (baseline)——
    let alone_web = run_web_arm(&bind, web_port, WEB_SESSIONS, WEB_BYTES).await;

    // —— Arm 3: co-running (ROUNDS repeated rounds)——
    let cpu0 = cpu_ticks();
    let wall = Instant::now();
    let mut rounds: Vec<(f64, f64, f64, usize, usize, f64, f64)> = Vec::new();
    for _ in 0..ROUNDS {
        let g = run_game_arm(&bind, game_port, GAME_SESSIONS, GAME_PINGS);
        let w = run_web_arm(&bind, web_port, WEB_SESSIONS, WEB_BYTES);
        let (g, w) = tokio::join!(g, w);
        let (rtts, loss, attempts) = g;
        let (p50, p95, jit) = game_stats(&rtts);
        let ttfb_p50 = percentile(
            w.iter().map(|x| (x.0 * 1e3) as u64).collect::<Vec<_>>(),
            0.50,
        ) as f64
            / 1e3;
        let thr_min = w.iter().map(|x| x.1).fold(f64::INFINITY, f64::min);
        let web_loss = w.iter().filter(|x| x.2 != WEB_BYTES).count();
        rounds.push((p50, p95, jit, loss + web_loss, attempts, ttfb_p50, thr_min));
    }
    let wall_secs = wall.elapsed().as_secs_f64();
    let cpu_pct = if cpu_ticks() > 0 {
        (cpu_ticks() - cpu0) as f64 * 10.0 / (wall_secs * 1e3) * 100.0
    } else {
        0.0
    };
    let rss_delta = rss_kb().saturating_sub(rss0);

    // —— Print the full comparison table (numbers go into docs/parallel-load.md)——
    println!("---- RIL-089 parallel load (debug build, this machine) ----");
    println!(
        "arm/round       game-p50(ms) game-p95(ms) jitter(ms) loss/attempts web-ttfb-p50(ms) web-MiB/s(min)"
    );
    println!(
        "game-alone      {a_p50:>11.3} {a_p95:>12.3} {a_jit:>10.3} {alone_loss}/{alone_attempts}               -               -"
    );
    for (i, r) in alone_web.iter().enumerate() {
        println!(
            "web-alone[{i}]              -            -          -             -        {:>10.3}      {:>8.1}",
            r.0, r.1
        );
    }
    for (i, r) in rounds.iter().enumerate() {
        println!(
            "parallel[{i}]     {:>11.3} {:>12.3} {:>10.3} {}/{:>9}        {:>10.3}      {:>8.1}",
            r.0, r.1, r.2, r.3, r.4, r.5, r.6
        );
    }
    println!(
        "cpu over parallel phase: {cpu_pct:.1}% (core-equivalent, CLK_TCK=100); wall {wall_secs:.2}s; rss-delta {rss_delta} KiB"
    );
    println!(
        "rounds={ROUNDS} game-samples/round={} web-bytes/round={}B",
        GAME_SESSIONS * GAME_PINGS,
        WEB_SESSIONS as u64 * WEB_BYTES
    );

    // —— Conservative upper bounds (order-of-magnitude differences that should hold on any machine; starvation/unbounded residency must fail the test)——
    assert_eq!(alone_loss, 0, "zero effective loss in the game-alone arm");
    assert_eq!(
        alone_rtts.len(),
        alone_attempts,
        "sample count matches attempt count"
    );
    for x in &alone_web {
        assert_eq!(x.2, WEB_BYTES, "web-alone arm echoes byte for byte");
    }
    for r in &rounds {
        assert_eq!(r.3, 0, "zero effective loss in the parallel arm (timeouts/truncation/content mismatches all count as loss)");
        assert!(
            r.1 < 1_000.0,
            "game p95 bounded under parallel load (starvation guard; measured {}ms)",
            r.1
        );
        assert!(
            r.6 >= 1.0,
            "web throughput not starved under parallel load (≥1 MiB/s per session; measured {} MiB/s)",
            r.6
        );
        assert!(r.5.is_finite(), "TTFB is finite");
    }
    assert!(
        rss_delta < 128 * 1024,
        "residency bounded (<128 MiB; measured {rss_delta} KiB)"
    );
    runtime.stop().await.expect("stop");
}

// ---------------------------------------------------------------------------
// Scheduling-policy comparison (deterministic replay — an honest scope until the egress send loop is wired)
// ---------------------------------------------------------------------------

/// Replay scheduling shape: 16 KiB round window, latency budget 3 KiB (clamped to [1 KiB, 8 KiB])
fn replay_shape() -> ScheduleShape {
    ScheduleShape {
        round_bytes: 16_384,
        latency_budget_bytes: 3_072,
        latency_budget_min: 1_024,
        latency_budget_max: 8_192,
    }
}

/// Round tick (replay time unit: 5 ms per round)
const REPLAY_ROUND_MS: u64 = 5;

/// Load shape: one 64 KiB ongoing download (in flight at t=0) + one 100 B game packet per round
/// (arriving at t=k*5ms) — a decision-layer microcosm of co-running workloads
fn arrivals_mixed() -> Vec<(u64, TrafficClass, u64)> {
    let mut v = vec![(0, TrafficClass::Throughput, 64 * 1024)];
    for k in 0..50u64 {
        v.push((k * REPLAY_ROUND_MS, TrafficClass::Latency, 100));
    }
    v.sort_by_key(|(t, _, _)| *t);
    v
}

/// FIFO comparison server (first-come-first-served, same round window, no class priority — the fallback
/// baseline for fair scheduling)
fn fifo_round(queue: &mut VecDeque<(TrafficClass, u64, u64)>, now_ms: u64) -> Vec<Grant> {
    let mut grants = Vec::new();
    let mut cap = replay_shape().round_bytes;
    while cap > 0 {
        let Some(front) = queue.front_mut() else {
            break;
        };
        let take = front.1.min(cap);
        grants.push(Grant {
            request_id: 0,
            class: front.0,
            bytes: take,
            wait_ms: now_ms.saturating_sub(front.2),
        });
        cap -= take;
        if take == front.1 {
            queue.pop_front();
        } else {
            front.1 -= take;
        }
    }
    grants
}

/// Replay an arrival sequence, returning (latency-class wait samples, bytes served per round, round the
/// throughput request completes) — fair and FIFO share the same driver loop
fn replay(
    arrivals: &[(u64, TrafficClass, u64)],
    fair: bool,
) -> (Vec<u64>, Vec<u64>, Option<usize>) {
    let mut sched = FairScheduler::new(replay_shape()).expect("valid shape");
    let mut queue: VecDeque<(TrafficClass, u64, u64)> = VecDeque::new();
    let mut next = 0usize;
    let mut game_waits = Vec::new();
    let mut per_round = Vec::new();
    let mut throughput_done_round = None;
    let mut throughput_left = arrivals
        .iter()
        .filter(|(_, c, _)| *c == TrafficClass::Throughput)
        .map(|(_, _, b)| b)
        .sum::<u64>();
    let total = arrivals.iter().map(|(_, _, b)| b).sum::<u64>();
    let mut served_total = 0u64;
    let mut t = 0u64;
    let mut round = 0usize;
    while served_total < total {
        while next < arrivals.len() && arrivals[next].0 <= t {
            let (at, class, bytes) = arrivals[next];
            if fair {
                let _ = sched.push(class, bytes, at).expect("valid request");
            } else {
                queue.push_back((class, bytes, at));
            }
            next += 1;
        }
        let grants = if fair {
            sched.serve_round(t)
        } else {
            fifo_round(&mut queue, t)
        };
        let mut served = 0u64;
        for g in &grants {
            served += g.bytes;
            if g.class == TrafficClass::Latency {
                game_waits.push(g.wait_ms);
            } else {
                throughput_left = throughput_left.saturating_sub(g.bytes);
                if throughput_left == 0 && throughput_done_round.is_none() {
                    throughput_done_round = Some(round);
                }
            }
        }
        per_round.push(served);
        served_total += served;
        t += REPLAY_ROUND_MS;
        round += 1;
        assert!(
            round < 10_000,
            "replay did not converge — driver loop is wrong"
        );
    }
    (game_waits, per_round, throughput_done_round)
}

/// Scheduling-policy comparison and condition report: with a download in flight, fair scheduling pins game
/// tail latency within one round (the FIFO baseline's tail latency grows as packets queue behind download
/// chunks); fallback condition = with no latency-class traffic, fair scheduling degrades to exactly FIFO round
/// by round (work-conserving, no benefit and no cost difference); no-benefit condition = when game RTT already
/// meets its target the budget lowers automatically (no over-reservation for latency class); scenario-switch
/// fallback = insufficient samples or no candidates always stay with the incumbent (no blind switching on
/// missing data).
#[test]
fn scheduling_policy_replay_reports_conditions() {
    // —— Comparison: co-running shape (download in flight + packet each round)——
    let arrivals = arrivals_mixed();
    let (fair_waits, fair_rounds, fair_done) = replay(&arrivals, true);
    let (fifo_waits, fifo_rounds_log, fifo_done) = replay(&arrivals, false);
    let fair_p95 = percentile(fair_waits.clone(), 0.95);
    let fifo_p95 = percentile(fifo_waits.clone(), 0.95);
    println!("---- RIL-089 scheduling replay (deterministic) ----");
    println!(
        "shape: round={}B latency-budget={}B",
        replay_shape().round_bytes,
        replay_shape().latency_budget_bytes
    );
    println!(
        "game wait p50/p95(ms): fair {}/{}  fifo {}/{}",
        percentile(fair_waits.clone(), 0.50),
        fair_p95,
        percentile(fifo_waits.clone(), 0.50),
        fifo_p95
    );
    println!(
        "download done round: fair {fair_done:?}  fifo {fifo_done:?}; rounds served: fair {} fifo {}",
        fair_rounds.len(),
        fifo_rounds_log.len()
    );
    assert!(
        !fair_waits.is_empty() && !fifo_waits.is_empty(),
        "game packets are present in the replay load"
    );
    assert!(
        fair_p95 <= REPLAY_ROUND_MS,
        "fair scheduling: game tail latency pinned within one round (measured {fair_p95}ms)"
    );
    assert!(
        fifo_p95 >= REPLAY_ROUND_MS,
        "FIFO baseline: small packets queue behind download chunks (measured {fifo_p95}ms) — the comparison gap is real"
    );
    assert!(
        fair_done.unwrap() <= fifo_done.unwrap() + 2,
        "throughput-class deficit is bounded (fair scheduling does not consume the whole round)"
    );

    // —— Fallback condition: no latency-class traffic → fair scheduling matches FIFO round by round ——
    let solo = vec![(0u64, TrafficClass::Throughput, 64 * 1024u64)];
    let (fair_solo_waits, fair_solo_rounds, fair_solo_done) = replay(&solo, true);
    let (_, fifo_solo_rounds, fifo_solo_done) = replay(&solo, false);
    assert!(
        fair_solo_waits.is_empty(),
        "with no latency traffic fair scheduling issues no spurious latency grants"
    );
    assert_eq!(
        fair_solo_rounds, fifo_solo_rounds,
        "fallback condition holds: fair scheduling degrades to work-conserving FIFO (identical service each round)"
    );
    assert_eq!(
        fair_solo_done, fifo_solo_done,
        "throughput completion round matches"
    );

    // —— No-benefit condition: game RTT already meets target → budget lowers automatically (no over-reservation for latency class)——
    let mut sched = FairScheduler::new(replay_shape()).expect("valid shape");
    let init = sched.latency_budget();
    let mut applied_sum = 0i64;
    while sched.latency_budget() > replay_shape().latency_budget_min {
        let applied = sched.adapt_latency_budget(10, 200, 256); // 10*2 < 200 → lower
        assert!(
            applied < 0,
            "budget only lowers when the target is met: {applied}"
        );
        applied_sum += applied;
    }
    assert_eq!(
        sched.latency_budget(),
        replay_shape().latency_budget_min,
        "lowering clamped at the lower bound"
    );
    assert_eq!(
        applied_sum,
        replay_shape().latency_budget_min as i64 - init as i64,
        "step sizes are auditable (sum of applied steps = final - initial)"
    );
    let over = sched.adapt_latency_budget(1_000, 200, 256); // over target → raise
    assert!(over > 0, "budget raised when over target: {over}");

    // —— Scenario-switch fallback: missing data stays with the incumbent (no blind switching)——
    let scorer = ScenarioScorer::new(ScenarioProfile::gaming("game")).expect("valid profile");
    let thin = ScoreInputs::new(
        "node-a",
        vec![QualitySample::latency(
            QualityMetric::RttMs,
            SampleSource::Probe,
            "node-a",
            40,
            60,
            1, // < min_samples_per_metric(3) — insufficient samples
            1_000,
            60_000,
        )],
    );
    assert!(
        scorer.score(&thin, 1_000).score.is_none(),
        "no fake score when samples are insufficient"
    );
    // Check order matches the implementation: incumbent score unknown → no candidates → candidate score unknown; all three stay put
    match scorer.prefer("node-a", &thin, &[], None, 1_000) {
        SwitchDecision::Stay {
            reason: StayReason::CurrentScoreUnknown,
        } => {}
        other => panic!("unknown incumbent score should stay: {other:?}"),
    }
    let full = ScoreInputs::new(
        "node-a",
        (0..3)
            .map(|_| {
                QualitySample::latency(
                    QualityMetric::RttMs,
                    SampleSource::Probe,
                    "node-a",
                    40,
                    60,
                    1,
                    1_000,
                    60_000,
                )
            })
            .collect(),
    );
    assert!(
        scorer.score(&full, 1_000).score.is_some(),
        "a score is available with enough samples"
    );
    match scorer.prefer("node-a", &full, &[], None, 1_000) {
        SwitchDecision::Stay {
            reason: StayReason::NoCandidates,
        } => {}
        other => panic!("no candidates should stay with incumbent: {other:?}"),
    }
    let thin_b = ScoreInputs::new(
        "node-b",
        vec![QualitySample::latency(
            QualityMetric::RttMs,
            SampleSource::Probe,
            "node-b",
            20,
            30,
            1, // insufficient samples — candidate score unknown
            1_000,
            60_000,
        )],
    );
    match scorer.prefer("node-a", &full, &[thin_b], None, 1_000) {
        SwitchDecision::Stay {
            reason: StayReason::CandidateScoreUnknown,
        } => {}
        other => panic!("unknown candidate score should stay (no blind switch): {other:?}"),
    }
    println!(
        "conditions: fallback=fair→FIFO when no latency traffic; no-benefit=budget auto-lowers when game meets target; switch stays put on missing data"
    );
}
