//! Shaping policy engine and middleware (obfuscation-timing-shaping.md §2-D2/D3/D4)
//!
//! `ShapingMiddleware` writes the `rillane.obfs.shaping` annotation, then wraps
//! `flow.io` in a `PacedIo` — before every `AsyncWrite` it sleeps until the
//! grid point "start + k×interval + jitter(k)", flattening burst traffic shapes.
//! The read direction is not wrapped (D2: read side is not normalized).

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use rillane_core::{Flow, FlowId, FlowMiddleware, ShapingSpec};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{ANN_ROUTE_EGRESS, ANN_ROUTE_KIND};

/// Annotation key: `rillane.obfs.shaping` = interval_ms grid interval (observability).
pub const ANN_OBFS_SHAPING: &str = "rillane.obfs.shaping";

/// Shaping policy selector (same shape as PadSelector/TimingSelector).
pub type ShapingSelector = Box<dyn Fn(&str, Option<&str>) -> bool + Send + Sync>;

/// Shaping policy middleware.
pub struct ShapingMiddleware {
    spec: ShapingSpec,
    selector: ShapingSelector,
}

impl ShapingMiddleware {
    pub fn new(spec: ShapingSpec, selector: ShapingSelector) -> Self {
        Self { spec, selector }
    }
}

/// Grid-point decision (§7-4 pure function): the target offset of the k-th
/// write = k×interval_ms + jitter(k) (jitter ∈ [0, jitter_ms], deterministic
/// hash roll; capping with max_delay_ms bounds the maximum per-hop wait —
/// note: this function returns the **target offset**; the caller-side PacedIo
/// converts it into a sleep duration and caps again).
pub fn decide_shaping_offset(spec: &ShapingSpec, flow_id: &FlowId, k: u64) -> u64 {
    let jitter = if spec.jitter_ms == 0 {
        0
    } else {
        // When jitter_ms=u64::MAX, +1 wraps to 0 → % 0 panics (validate allows
        // jitter_ms=interval_ms=u64::MAX); checked_add saturates at full value to
        // % u64::MAX, range [0, u64::MAX-1], semantics unchanged and no panic.
        range_hash(flow_id, k) % spec.jitter_ms.saturating_add(1)
    };
    // k×interval + jitter can overflow (interval/jitter allow u64::MAX); saturating
    // add then cap: bounded range, no panic.
    (k.saturating_mul(spec.interval_ms))
        .saturating_add(jitter)
        .min(u64::MAX / 2)
}

/// Deterministic randomness source (same family as padding §2.2: FNV-1a + splitmix64).
fn range_hash(flow_id: &FlowId, seq: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in flow_id.as_uuid().as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= seq;
    let mut z = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Write-side grid-normalizing wrapper: base Instant + seq counter; sleeps before
/// each poll_write. Implementation detail — during sleep it suspends via
/// `pending: Option<JoinHandle<()>>` (returns Poll::Pending, woken by the tokio
/// sleep waker), never blocking a runtime thread.
pub struct PacedIo<T> {
    inner: T,
    spec: ShapingSpec,
    flow_id: FlowId,
    seq: u64,
    start: Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<T> PacedIo<T> {
    pub fn new(inner: T, spec: ShapingSpec, flow_id: FlowId) -> Self {
        Self {
            inner,
            spec,
            flow_id,
            seq: 0,
            start: Instant::now(),
            sleep: None,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PacedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PacedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // First entry (or after the previous sleep completed): decide per grid whether to sleep
        if self.sleep.is_none() {
            let target = decide_shaping_offset(&self.spec, &self.flow_id, self.seq);
            let elapsed = self.start.elapsed().as_millis() as u64;
            if target > elapsed {
                // Single-wait cap hard gate (D4): one write blocks at most max_delay_ms
                let wait = (target - elapsed).min(self.spec.max_delay_ms);
                if wait > 0 {
                    self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(wait))));
                }
            }
        }
        if let Some(fut) = &mut self.sleep {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.sleep = None,
            }
        }
        let n = match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(n) => n,
            Poll::Pending => return Poll::Pending,
        };
        self.seq += 1;
        Poll::Ready(n)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[async_trait]
impl FlowMiddleware for ShapingMiddleware {
    fn name(&self) -> &'static str {
        "shaping"
    }

    async fn handle(&self, mut flow: Flow) -> Result<Flow> {
        let selected = {
            let ann = &flow.metadata.annotations;
            let kind = ann.get(ANN_ROUTE_KIND).map(String::as_str).unwrap_or("");
            let egress = ann.get(ANN_ROUTE_EGRESS).map(String::as_str);
            (self.selector)(kind, egress)
        };
        if selected {
            flow.metadata.annotations.insert(
                ANN_OBFS_SHAPING.to_string(),
                self.spec.interval_ms.to_string(),
            );
            // wrap io: covers the blanket IoStream — PacedIo satisfies AsyncRead+Write+Unpin+Send+Sync
            let inner = std::mem::replace(&mut flow.io, Box::new(tokio::io::duplex(1).0));
            flow.io = Box::new(PacedIo::new(inner, self.spec.clone(), flow.id));
        }
        Ok(flow)
    }
}

#[cfg(test)]
mod tests {
    use rillane_core::{Flow, FlowId, FlowTarget, ShapingMode, TargetProto};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn spec() -> ShapingSpec {
        ShapingSpec {
            mode: ShapingMode::Interval,
            interval_ms: 20,
            jitter_ms: 0,
            max_delay_ms: 60,
        }
    }

    fn flow() -> Flow {
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(tokio::io::duplex(1024).0),
            metadata: Default::default(),
        }
    }

    /// Construct a PacedIo plus a background reader (prevents buffer backpressure).
    fn paced_pair(
        spec: ShapingSpec,
    ) -> (
        PacedIo<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<()>,
    ) {
        let (a, mut b) = tokio::io::duplex(1024);
        let _reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                match b.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        (PacedIo::new(a, spec, FlowId::new()), _reader)
    }

    /// §7-4: grid decision = k×interval (when jitter=0) + jitter ∈ [0, jitter_ms];
    /// deterministic for the same flow_id.
    #[test]
    fn shaping_offset_grid_and_deterministic() {
        let id = FlowId::new();
        let s = spec();
        assert_eq!(decide_shaping_offset(&s, &id, 0), 0);
        assert_eq!(decide_shaping_offset(&s, &id, 3), 60);

        let with_jitter = ShapingSpec {
            jitter_ms: 5,
            ..spec()
        };
        for k in 0..8 {
            let a = decide_shaping_offset(&with_jitter, &id, k);
            let b = decide_shaping_offset(&with_jitter, &id, k);
            assert_eq!(a, b, "same flow_id and k always yield the same value");
            assert!(a >= k * 20, "offset ≥ k×interval: k={k} a={a}");
            assert!(a <= k * 20 + 5, "offset ≤ k×interval+jitter: k={k} a={a}");
        }
    }

    /// With jitter_ms=interval_ms=u64::MAX the old code's `jitter_ms + 1` wrapped
    /// to 0 → `% 0` panic (config validate allows the combination, no upper-bound
    /// check); after the fix `checked_add(1).unwrap_or(u64::MAX)` yields range
    /// [0, u64::MAX-1] with no panic.
    #[test]
    fn shaping_offset_max_jitter_does_not_panic() {
        let id = FlowId::new();
        let s = ShapingSpec {
            interval_ms: u64::MAX,
            jitter_ms: u64::MAX,
            max_delay_ms: u64::MAX,
            ..spec()
        };
        for k in [0u64, 1, 1000, u64::MAX / 2] {
            let off = decide_shaping_offset(&s, &id, k);
            // k*interval can wrap (saturating_mul) but must not panic; range bounded.
            assert!(
                off <= u64::MAX / 2,
                "offset should be capped: k={k} got {off}"
            );
        }
    }

    /// §7-4: real PacedIo timing — 3 burst writes, grid spacing stretches total
    /// elapsed time, cap gate provides the upper bound.
    #[tokio::test]
    async fn paced_io_spaces_writes_to_grid() {
        let (mut paced, _reader) = paced_pair(spec());
        let t0 = Instant::now();
        paced.write_all(b"a").await.unwrap();
        paced.write_all(b"b").await.unwrap();
        paced.write_all(b"c").await.unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(15),
            "two grid intervals (writes 2/3 each wait ~interval) should stretch elapsed: {elapsed:?}"
        );
        assert!(
            elapsed <= Duration::from_millis(500),
            "finishes within cap: {elapsed:?}"
        );
    }

    /// §7-4: middleware handle writes the annotation and io is wrapped in PacedIo
    /// (subsequent writes are delayed).
    #[tokio::test]
    async fn middleware_wraps_io_and_annotates() {
        let mw = ShapingMiddleware::new(spec(), Box::new(|_, _| true));
        // Before wrapping: raw duplex end; after handle: flow.io should be PacedIo
        let (a, mut b) = tokio::io::duplex(1024);
        let _reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                match b.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let mut f = flow();
        f.io = Box::new(a);
        let f = mw.handle(f).await.unwrap();
        assert_eq!(
            f.metadata
                .annotations
                .get(ANN_OBFS_SHAPING)
                .map(String::as_str),
            Some("20")
        );
        let mut io = f.io;
        let t0 = Instant::now();
        io.write_all(b"x").await.unwrap();
        io.write_all(b"y").await.unwrap();
        let el = t0.elapsed();
        assert!(
            el >= Duration::from_millis(15),
            "second write should be delayed by the grid: {el:?}"
        );
    }
}
