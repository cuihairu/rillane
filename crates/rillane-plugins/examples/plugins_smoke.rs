//! P3-2 acceptance walkthrough (plugin-loader.md §4.2): loads the two example artifacts
//! in `plugins/output/`, demonstrating rate limiting (deny after bucket drain) and
//! content filtering (deny on banned keyword / allow + replay for clean payloads).
//!
//! ```bash
//! plugins/build.sh && cargo run -p rillane-plugins --example plugins_smoke
//! ```
//!
//! If the artifacts are missing the example exits with a build-path hint (this example
//! is a manual acceptance vehicle, not part of the CI matrix).

use std::{path::PathBuf, time::SystemTime, time::UNIX_EPOCH};

use rillane_core::{Flow, FlowId, FlowMiddleware, FlowTarget, TargetProto};
use rillane_plugins::PluginLoadOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn output_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/output")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

async fn flow_with(payload: &[u8]) -> (Flow, tokio::io::DuplexStream) {
    let (mut test_side, io) = tokio::io::duplex(4096);
    if !payload.is_empty() {
        test_side.write_all(payload).await.unwrap();
    }
    (
        Flow {
            id: FlowId::default(),
            target: FlowTarget {
                host: "example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(io),
            metadata: Default::default(),
        },
        test_side,
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let dir = output_dir();
    let rate_path = dir.join("rate_limit.wasm");
    let filter_path = dir.join("content_filter.wasm");
    for p in [&rate_path, &filter_path] {
        if !p.exists() {
            anyhow::bail!("missing artifact {:?} — run plugins/build.sh first", p);
        }
    }
    // Load via the concrete type (stats observation surface); for the trait-object
    // form of direct loading from a path, see load_plugin
    let load = |p: &PathBuf| -> anyhow::Result<_> {
        let bytes = std::fs::read(p)?;
        rillane_plugins::load_plugin_from_bytes(&bytes, PluginLoadOptions::default())
    };

    // ---- Rate limiting: capacity 3 -> deny from the 4th flow, note visible
    // (half of acceptance check 1) ----
    let rate = load(&rate_path)?;
    println!("loaded: {rate:?}");
    for i in 1..=4 {
        let (flow, _side) = flow_with(b"x").await;
        match rate.handle(flow).await {
            Ok(_) => println!("flow {i}: allow"),
            Err(e) => println!("flow {i}: deny ({e})"),
        }
    }
    let rate_stats = rate.stats();
    println!("rate-limit stats: {rate_stats:?}");
    anyhow::ensure!(
        rate_stats.denied >= 1,
        "rate-limit plugin should deny (bucket empty)"
    );

    // ---- Content filtering: deny on banned keyword / allow + first-chunk replay
    // for clean payloads ----
    let filter = load(&filter_path)?;
    println!("loaded: {filter:?}");
    let (flow, _side) = flow_with(b"GET /wp-admin/setup.php HTTP/1.1").await;
    let err = filter
        .handle(flow)
        .await
        .expect_err("banned keyword should deny");
    println!("banned: deny ({err})");

    let (flow, mut side) = flow_with(b"GET /index.html HTTP/1.1").await;
    let flow = filter
        .handle(flow)
        .await
        .expect("clean payload should allow");
    let mut io = flow.io;
    let mut buf = vec![0u8; "GET /index.html HTTP/1.1".len()];
    io.read_exact(&mut buf).await?;
    println!(
        "clean: allow + replay intact ({:?})",
        String::from_utf8_lossy(&buf)
    );
    anyhow::ensure!(
        &buf == b"GET /index.html HTTP/1.1",
        "first-chunk replay should be intact"
    );
    side.write_all(b"live").await?;
    let mut live = [0u8; 4];
    io.read_exact(&mut live).await?;
    anyhow::ensure!(&live == b"live", "should pass through after replay");
    drop(io);

    let filter_stats = filter.stats();
    println!("content-filter stats: {filter_stats:?}");
    anyhow::ensure!(filter_stats.denied >= 1, "content filter should deny");
    anyhow::ensure!(
        filter_stats.calls >= 2,
        "content filter should adjudicate at least twice"
    );

    println!(
        "now_ms = {} (host-injected clock; rate-limit refill advances by it)",
        now_ms()
    );
    println!("plugins_smoke: all assertions passed");
    Ok(())
}
