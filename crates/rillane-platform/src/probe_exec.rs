//! Real probe executor (RIL-061 runtime wiring surface): local I/O
//! implementation of [`ProbeExecutor`] — three measurement kinds: DNS
//! resolution / TCP connect / UDP echo. Cancellation cooperates via token
//! (entry checkpoint + per-packet checkpoints for multi-packet echo);
//! timeouts are enforced by the service layer (self-bounded waits inside the
//! deadline).
//!
//! Honesty boundaries:
//! - [`ProbeTarget::ProxyHandshake`] returns [`CODE_PROBE_UNSUPPORTED`] —
//!   the core `EgressConnector` is a flow-level forward surface with no
//!   "dial a given address and measure the handshake" shape; faking a
//!   synthetic flow would pollute business accounting and still fail to
//!   measure handshake RTT, so explicit non-support is preferred (the config
//!   surface likewise does not register handshake targets).
//! - UDP echo requires a real echo peer: no response is reported honestly as
//!   replies=0 / rtt=None, no RTT is invented (RIL-059 semantics).
//! - Measurements cover only local RTT and counts to the registered target —
//!   no "provider internal path" inference of any kind
//!   (debug-and-mcp.md §3: do not infer provider internals).

use std::net::IpAddr;
use std::time::Instant;

use rillane_core::probe::CancelToken;
use rillane_core::{
    ProbeExecError, ProbeExecutor, ProbeOutcome, ProbeTarget, CODE_PROBE_CANCELLED,
};

/// UDP echo packet count (fixed small sample — loss rate is computable from
/// the counts, and the sample size is honestly visible)
const UDP_ECHO_PROBES: u32 = 3;

/// Per-packet reply wait cap (ms): doubly bounded by the job deadline — the
/// smaller of the two wins. With a non-echoing peer each probe slot consumes
/// at most this much.
const UDP_ECHO_REPLY_WAIT_MS: u64 = 400;

/// Local real probe executor (stateless — measurements share nothing)
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalProbeExecutor;

impl LocalProbeExecutor {
    pub fn new() -> Self {
        Self
    }
}

/// Cancellation checkpoint: a set token cooperatively exits (stable code
/// [`CODE_PROBE_CANCELLED`])
fn checkpoint(cancel: &CancelToken) -> Result<(), ProbeExecError> {
    if cancel.is_cancelled() {
        return Err(ProbeExecError {
            code: CODE_PROBE_CANCELLED,
            detail: "cancelled at checkpoint".into(),
        });
    }
    Ok(())
}

/// Elapsed milliseconds (measured; rounded down to ms, can be 0 on loopback:
/// 0 is a real measurement, not a missing one)
fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[async_trait::async_trait]
impl ProbeExecutor for LocalProbeExecutor {
    async fn run(
        &self,
        target: &ProbeTarget,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        checkpoint(cancel)?;
        match target {
            ProbeTarget::Dns { host } => self.probe_dns(host).await,
            ProbeTarget::Connect { addr } => self.probe_connect(*addr).await,
            ProbeTarget::ProxyHandshake { .. } => Err(ProbeExecError::unsupported(
                "proxy handshake executor not wired: egress connector is a flow-level \
                 forward surface without a dial-and-measure shape",
            )),
            ProbeTarget::UdpEcho { addr, payload_len } => {
                self.probe_udp_echo(*addr, *payload_len, deadline, cancel)
                    .await
            }
        }
    }
}

impl LocalProbeExecutor {
    /// DNS resolution: system resolver (getaddrinfo) + measured RTT.
    /// Resolved addresses are deduplicated keeping order (A/AAAA mixed dual
    /// stack reported as observed).
    async fn probe_dns(&self, host: &str) -> Result<ProbeOutcome, ProbeExecError> {
        let start = Instant::now();
        let addrs = tokio::net::lookup_host((host, 0u16))
            .await
            .map_err(|e| ProbeExecError::failed(format!("dns resolve failed: {e}")))?;
        let mut resolved: Vec<IpAddr> = Vec::new();
        for a in addrs {
            if !resolved.contains(&a.ip()) {
                resolved.push(a.ip());
            }
        }
        Ok(ProbeOutcome::Dns {
            resolved,
            rtt_ms: Some(elapsed_ms(start)),
        })
    }

    /// TCP connect: measured connect RTT (done once the handshake succeeds —
    /// no business payload)
    async fn probe_connect(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        let start = Instant::now();
        tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| ProbeExecError::failed(format!("tcp connect failed: {e}")))?;
        Ok(ProbeOutcome::Connect {
            rtt_ms: elapsed_ms(start),
        })
    }

    /// UDP echo: a fixed [`UDP_ECHO_PROBES`] packets (payload [marker, seq,
    /// 0...] — replies are recognized as this probe's response by equal
    /// length plus matching marker/seq, so cross-talk is not miscounted).
    /// RTT is the measured value of the first successful reply; no replies
    /// at all -> rtt=None (no invented numbers).
    /// Bytes used = packets x payload (budget accounting on both legs).
    async fn probe_udp_echo(
        &self,
        addr: std::net::SocketAddr,
        payload_len: usize,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<ProbeOutcome, ProbeExecError> {
        let bind: std::net::SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("constant address")
        } else {
            "[::]:0".parse().expect("constant address")
        };
        let socket = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|e| ProbeExecError::failed(format!("udp bind failed: {e}")))?;
        socket
            .connect(addr)
            .await
            .map_err(|e| ProbeExecError::failed(format!("udp connect failed: {e}")))?;

        let mut sent: u32 = 0;
        let mut replies: u32 = 0;
        let mut rtt_ms: Option<u64> = None;
        let mut buf = vec![0u8; payload_len.max(2)];
        for seq in 0u8..UDP_ECHO_PROBES as u8 {
            checkpoint(cancel)?;
            // First payload byte marker + second byte sequence (reply
            // recognition); when payload_len is 0/1 the payload cannot hold
            // the marker — send the minimum 2 bytes and account honestly
            let wire_len = payload_len.max(2);
            buf[0] = b'R';
            buf[1] = seq;
            socket
                .send(&buf[..wire_len])
                .await
                .map_err(|e| ProbeExecError::failed(format!("udp send failed: {e}")))?;
            sent += 1;

            // Per-packet wait: doubly bounded by the echo wait cap and the
            // job deadline
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(std::time::Duration::from_millis(UDP_ECHO_REPLY_WAIT_MS));
            let start = Instant::now();
            match tokio::time::timeout(wait, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if n == wire_len && buf[0] == b'R' && buf[1] == seq {
                        replies += 1;
                        if rtt_ms.is_none() {
                            rtt_ms = Some(elapsed_ms(start));
                        }
                    }
                    // A non-matching datagram does not count as a reply
                    // (same-port cross-talk does not skew loss)
                }
                Ok(Err(e)) => {
                    return Err(ProbeExecError::failed(format!("udp recv failed: {e}")));
                }
                Err(_) => {} // this packet timed out: count as loss, continue with the next
            }
        }
        Ok(ProbeOutcome::UdpEcho {
            sent,
            replies,
            payload_len,
            rtt_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::CODE_PROBE_UNSUPPORTED;
    use std::net::SocketAddr;

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
    }

    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(10)
    }

    fn token() -> CancelToken {
        CancelToken::default()
    }

    #[tokio::test]
    async fn connect_measures_loopback_rtt() {
        let listener = tokio::net::TcpListener::bind(loopback(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        // A half-open listener waiting on accept does not affect connect
        // success — measuring the connect itself
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        let outcome = LocalProbeExecutor
            .run(&ProbeTarget::Connect { addr }, far_deadline(), &token())
            .await
            .unwrap();
        match outcome {
            ProbeOutcome::Connect { rtt_ms } => {
                // Sub-millisecond loopback connects are common — 0 is a real
                // measurement, not a missing one
                assert!(
                    rtt_ms <= 5_000,
                    "loopback connect should not take seconds: {rtt_ms}"
                );
            }
            other => panic!("expected a connect measurement, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_refused_is_failed_with_stable_code() {
        // Closed port: kernel returns RST -> connect fails -> stable code
        // exec.failed
        let addr = loopback(1); // port 1 needs privileges to listen; normally closed
        let err = LocalProbeExecutor
            .run(&ProbeTarget::Connect { addr }, far_deadline(), &token())
            .await
            .unwrap_err();
        assert_eq!(err.code, rillane_core::CODE_PROBE_EXEC_FAILED);
        assert!(err.detail.contains("tcp connect failed"));
    }

    #[tokio::test]
    async fn udp_echo_counts_replies_and_measures_rtt() {
        let socket = tokio::net::UdpSocket::bind(loopback(0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        // Real echo: send the payload back verbatim
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        let outcome = LocalProbeExecutor
            .run(
                &ProbeTarget::UdpEcho {
                    addr,
                    payload_len: 64,
                },
                far_deadline(),
                &token(),
            )
            .await
            .unwrap();
        match outcome {
            ProbeOutcome::UdpEcho {
                sent,
                replies,
                payload_len,
                rtt_ms,
            } => {
                assert_eq!((sent, replies, payload_len), (3, 3, 64));
                assert!(rtt_ms.is_some(), "a reply must yield a measured RTT");
            }
            other => panic!("expected a udp echo measurement, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn udp_echo_without_peer_reports_loss_explicitly() {
        // Bind but do not echo: all three packets lost -> replies=0 /
        // rtt=None (no invented numbers)
        let socket = tokio::net::UdpSocket::bind(loopback(0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let outcome = LocalProbeExecutor
            .run(
                &ProbeTarget::UdpEcho {
                    addr,
                    payload_len: 32,
                },
                far_deadline(),
                &token(),
            )
            .await
            .unwrap();
        match outcome {
            ProbeOutcome::UdpEcho {
                sent,
                replies,
                payload_len,
                rtt_ms,
            } => {
                assert_eq!((sent, replies, payload_len), (3, 0, 32));
                assert_eq!(rtt_ms, None, "no reply means no fabricated RTT");
            }
            other => panic!("expected a udp echo measurement, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn udp_echo_budget_bytes_are_payload_times_packets() {
        // Pin the budget accounting: 3 packets x 64B = 192B (measurement
        // byte surface is honest)
        let socket = tokio::net::UdpSocket::bind(loopback(0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        let outcome = LocalProbeExecutor
            .run(
                &ProbeTarget::UdpEcho {
                    addr,
                    payload_len: 64,
                },
                far_deadline(),
                &token(),
            )
            .await
            .unwrap();
        assert_eq!(outcome.bytes_used(), 192);
    }

    #[tokio::test]
    async fn cancelled_at_entry_fails_fast_without_io() {
        let cancel = token();
        cancel.cancel();
        let err = LocalProbeExecutor
            .run(
                &ProbeTarget::Connect { addr: loopback(1) },
                far_deadline(),
                &cancel,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_CANCELLED);
    }

    #[tokio::test]
    async fn cancelled_mid_echo_stops_at_checkpoint() {
        // Peer does not echo (each packet uses the full wait window) -> the
        // second packet's checkpoint sees the set token and exits
        let socket = tokio::net::UdpSocket::bind(loopback(0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let cancel = token();
        let exec = LocalProbeExecutor;
        let deadline = far_deadline();
        let task_token = cancel.clone();
        let handle = tokio::spawn(async move {
            exec.run(
                &ProbeTarget::UdpEcho {
                    addr,
                    payload_len: 16,
                },
                deadline,
                &task_token,
            )
            .await
        });
        // Set the token once the first packet is inside its wait window
        // (400ms) — the cooperative checkpoint should exit before the next
        // packet
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        cancel.cancel();
        let err = handle.await.unwrap().unwrap_err();
        assert_eq!(err.code, CODE_PROBE_CANCELLED);
    }

    #[tokio::test]
    async fn proxy_handshake_is_explicitly_unsupported() {
        let target = ProbeTarget::ProxyHandshake {
            egress: "direct".into(),
            addr: loopback(1),
        };
        let err = LocalProbeExecutor
            .run(&target, far_deadline(), &token())
            .await
            .unwrap_err();
        assert_eq!(err.code, CODE_PROBE_UNSUPPORTED);
    }

    #[tokio::test]
    async fn dns_resolves_localhost() {
        let outcome = LocalProbeExecutor
            .run(
                &ProbeTarget::Dns {
                    host: "localhost".into(),
                },
                far_deadline(),
                &token(),
            )
            .await
            .unwrap();
        match outcome {
            ProbeOutcome::Dns { resolved, rtt_ms } => {
                assert!(
                    !resolved.is_empty(),
                    "localhost should resolve to at least a loopback address"
                );
                assert!(
                    rtt_ms.is_some(),
                    "a completed resolution must have a measured RTT"
                );
            }
            other => panic!("expected a dns measurement, got {other:?}"),
        }
    }
}
