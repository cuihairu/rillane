use super::*;
use rillane_core::udp::relay::UdpRelay;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

use rillane_mesh::{MeshRegistry, NodeRecord, NodeRole};

mod config_tls;
mod data_plane;
mod envelope;
mod udp_env;
mod udp_gate;

fn pad_env_fixture() -> MeshEnvelope {
    MeshEnvelope::new(
        "flow-1".into(),
        "example.com".into(),
        443,
        vec!["relay1".into(), "exit1".into()],
    )
}

fn fixed_spec(target: usize) -> rillane_core::PaddingSpec {
    rillane_core::PaddingSpec {
        mode: rillane_core::PaddingMode::Fixed,
        target,
        buckets: vec![],
        min: 0,
        max: 0,
        max_overhead_ratio: 0.5,
    }
}

fn udp_env_sample(host: &str, mode: UdpPathMode, dir: UdpDir) -> UdpEnvelope {
    UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir,
        flow_id: [0x0a; 16],
        target_host: host.to_string(),
        target_port: 4433,
        path_mode: mode,
        hop_index: 3,
        seq: 0,
        seq_present: false,
        path: match mode {
            UdpPathMode::Full => vec!["relay-1".into(), "exit-1".into()],
            UdpPathMode::Cached => vec![],
        },
        payload: vec![1, 2, 3, 0xFF],
    }
}

fn udp_flow_id(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn udp_cache_entry(prev_port: u16) -> FlowCacheEntry {
    FlowCacheEntry {
        next_hop: Some(("next-hop".into(), "127.0.0.1:9000".parse().unwrap())),
        prev: format!("127.0.0.1:{prev_port}").parse().unwrap(),
        expiry: Instant::now() + Duration::from_secs(60),
    }
}

/// relay test scaffold: registers relay1(Relay) + exit1(Exit→next_addr), returns the relay
/// plane with a plaintext UDP face attached (shared by the direct-handle tests).
fn udp_relay_plane(next_addr: SocketAddr) -> MeshDataPlane {
    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    registry
        .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, next_addr))
        .unwrap();
    MeshDataPlane::new("relay1".into(), registry)
        .with_udp(MeshUdpGate::new(true))
        .unwrap()
}

/// Poll until the async plane counters land (incremented synchronously inside the serve task,
/// visible within a short window after injection).
async fn wait_for(mut f: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Read the downlink reply (5s timeout — same window as T2; the helper sidesteps the
/// "closure returning a future borrowing its arguments" lifetime issue).
async fn recv_downlink(relay: &Arc<dyn UdpRelay>, rbuf: &mut [u8]) -> usize {
    let rt = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(rbuf))
        .await
        .expect("should receive a downlink reply")
        .unwrap();
    rt.1
}

/// P3-5 R2: write_frame short-write progress pinned — the mock writes at most `cap` bytes per call;
/// asserts the vectored loop advances until the full `[len][payload]` is collected.
struct ShortWriter {
    cap: usize,
    written: Vec<u8>,
    calls: usize,
}

impl ShortWriter {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            written: Vec::new(),
            calls: 0,
        }
    }
}

impl tokio::io::AsyncWrite for ShortWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.calls += 1;
        let n = buf.len().min(self.cap);
        self.written.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.calls += 1;
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        let n = total.min(self.cap);
        let mut rem = n;
        for b in bufs {
            if rem == 0 {
                break;
            }
            let take = b.len().min(rem);
            self.written.extend_from_slice(&b[..take]);
            rem -= take;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
