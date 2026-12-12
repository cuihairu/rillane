//! Outbound fwmark (networking.md §2, correct solution half 1 for the direct
//! egress self-loop blind spot).
//!
//! TUN include routes pull rillane's own direct outbound traffic back into the
//! TUN (auto-bypass excludes the capture surface but cannot fix the kernel
//! routing surface) — marking the outbound TCP socket with `SO_MARK` plus the
//! matching `ip rule fwmark` escape rule (half 2: rillane-platform
//! LinuxRouteManager, batch 3 R3) achieves the escape.
//!
//! **Default 0 = no mark** (zero difference); `set_egress_fwmark` is called
//! once at startup. A non-zero mark whose `SO_MARK` setup fails (missing
//! CAP_NET_ADMIN / non-Linux) → downgrade to a plain direct connection (warn
//! once, behavior identical to the default — the escape feature never blows
//! up startup).

#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
#[cfg(all(test, target_os = "linux"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::net::TcpStream;

static EGRESS_FWMARK: AtomicU32 = AtomicU32::new(0);
// In-flight accounting exists to observe the racing dialer, which only runs on
// Linux (see `connect_one`); elsewhere these would be dead code.
#[cfg(all(test, target_os = "linux"))]
static ACTIVE_CONNECTS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux"))]
static CONNECT_GATES: std::sync::Mutex<
    Vec<(std::net::SocketAddr, std::sync::Arc<tokio::sync::Notify>)>,
> = std::sync::Mutex::new(Vec::new());
#[cfg(target_os = "linux")]
static MARK_DOWNGRADE_WARNED: AtomicBool = AtomicBool::new(false);

/// Set the outbound fwmark (0 = do not mark; once at startup, resettable in
/// tests).
pub fn set_egress_fwmark(mark: u32) {
    EGRESS_FWMARK.store(mark, Ordering::Relaxed);
}

/// Current outbound fwmark (0 = not marked).
pub fn egress_fwmark() -> u32 {
    EGRESS_FWMARK.load(Ordering::Relaxed)
}

/// Downgrade warning for a failed SO_MARK setup (once per process; shared by
/// TCP/UDP with identical semantics: escaping requires CAP_NET_ADMIN, and
/// downgrading never lets the escape feature blow things up).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn warn_mark_downgrade(error: std::io::Error) {
    #[cfg(target_os = "linux")]
    {
        if MARK_DOWNGRADE_WARNED
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            tracing::warn!(
                error = %error,
                "SO_MARK setup failed, downgrading to a plain socket (escape requires CAP_NET_ADMIN)"
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = error;
}

/// Unified entry for outbound UDP sockets (RIL-020 DNS upstream bypass
/// surface): binds the local address and applies SO_MARK per the
/// [`egress_fwmark`] discipline — under TUN include routes, DNS upstream
/// queries are not pulled back into the tunnel (the socket-side landing that
/// keeps DNS out of the proxy loop).
///
/// - `mark == 0` or non-Linux: plain bind (zero behavioral difference);
/// - `mark != 0` (Linux): create socket with socket2 → `set_mark` → bind;
///   a failed set_mark (missing CAP_NET_ADMIN) → warn once and downgrade to
///   a plain bind;
/// - Returns a std socket (already nonblocking; the caller adopts it via
///   `tokio::from_std`).
pub fn bind_udp_marked(
    bind: std::net::SocketAddr,
    mark: u32,
) -> std::io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    if mark != 0 {
        let domain = if bind.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        if let Err(e) = sock.set_mark(mark) {
            drop(sock);
            warn_mark_downgrade(e);
        } else {
            sock.bind(&bind.into())?;
            return Ok(sock.into());
        }
    }
    let _ = mark;
    let sock = std::net::UdpSocket::bind(bind)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Single-address outbound TCP connection with an explicit mark (RIL-020: DNS
/// DoT upstream bypass surface).
///
/// - `mark == 0` or non-Linux: `TcpStream::connect` (zero difference);
/// - `mark != 0` (Linux): connect with SO_MARK (a failed set_mark warns once
///   and downgrades to a plain connect; semantics aligned with the
///   [`connect_tcp`] single-candidate path, including EINPROGRESS
///   convergence).
#[cfg(target_os = "linux")]
pub async fn connect_tcp_marked(
    addr: std::net::SocketAddr,
    mark: u32,
) -> std::io::Result<TcpStream> {
    if mark == 0 {
        return TcpStream::connect(addr).await;
    }
    connect_addr_marked(addr, mark).await
}

/// Non-Linux: no SO_MARK surface, plain connection (downgrade semantics,
/// behavior identical to mark 0).
#[cfg(not(target_os = "linux"))]
pub async fn connect_tcp_marked(
    addr: std::net::SocketAddr,
    _mark: u32,
) -> std::io::Result<TcpStream> {
    TcpStream::connect(addr).await
}

/// Unified entry for outbound TCP connections (shared by the direct/proxy
/// connectors and the mesh dialing surface).
///
/// - Resolution: `std::net::ToSocketAddrs` on `spawn_blocking`;
///   `A: Send + 'static` (borrowing call sites must clone);
/// - Multiple candidates: RFC 8305 Happy Eyeballs race ([`order_candidates`]
///   ordering + [`connect_racing`] staggered concurrency); a single candidate
///   connects directly (no spawn overhead, same behavior as before);
/// - `egress_fwmark() == 0`: `TcpStream::connect`;
/// - `mark != 0` (Linux): create socket with socket2 → `set_mark` →
///   nonblocking connect → register with tokio → wait for writable →
///   `take_error` convergence (semantics aligned with `connect().await`,
///   including propagation of async errors like ECONNREFUSED);
/// - Failed `set_mark` (no CAP_NET_ADMIN): warn once, then downgrade that
///   address to a direct connection.
pub async fn connect_tcp<A>(addr: A) -> std::io::Result<TcpStream>
where
    A: std::net::ToSocketAddrs + Send + 'static,
    A::Iter: Send,
{
    let addrs = tokio::task::spawn_blocking(move || addr.to_socket_addrs())
        .await
        .map_err(std::io::Error::other)??;
    let mut candidates: Vec<std::net::SocketAddr> = addrs.collect();
    if candidates.len() <= 1 {
        // Single/no candidate: original semantics (no benefit from racing,
        // avoid spawn overhead)
        return match candidates.pop() {
            Some(a) => connect_one(a).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no address resolved",
            )),
        };
    }
    connect_racing(order_candidates(candidates)).await
}

/// RFC 8305 §5 candidate ordering: IPv6 first, dual-stack interleaved
/// (v6[0], v4[0], v6[1], v4[1]…); single-stack keeps resolution order.
fn order_candidates(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let (v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6());
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut it6 = v6.into_iter();
    let mut it4 = v4.into_iter();
    loop {
        match (it6.next(), it4.next()) {
            (Some(a6), Some(a4)) => {
                ordered.push(a6);
                ordered.push(a4);
            }
            (Some(a6), None) => {
                ordered.push(a6);
                ordered.extend(it6);
                break;
            }
            (None, Some(a4)) => {
                ordered.push(a4);
                ordered.extend(it4);
                break;
            }
            (None, None) => break,
        }
    }
    ordered
}

/// Stagger interval between adjacent candidates (RFC 8305 §5 suggests 250ms).
const HEAD_START: std::time::Duration = std::time::Duration::from_millis(250);

/// Happy Eyeballs racing connection (≥2 candidates): the first candidate is
/// started immediately; later candidates fill in staggered by `HEAD_START`,
/// or immediately when any in-flight candidate fails (no waiting for the
/// stagger); the first to succeed wins and is returned, while the remaining
/// in-flight tasks are cancelled via `abort` (sockets dropped with the
/// cancellation, no handshake held).
async fn connect_racing(candidates: Vec<std::net::SocketAddr>) -> std::io::Result<TcpStream> {
    let total = candidates.len();
    debug_assert!(total >= 2);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<TcpStream>>(total);
    let mut pending = candidates.into_iter();
    let mut started = 0usize;
    let mut finished = 0usize;
    let mut in_flight: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(total);
    // Next stagger time (scheduled as soon as the first starts; no longer
    // updated once candidates are exhausted)
    let mut next_at;

    // Start the first candidate immediately
    let first = pending.next().expect("race has candidates");
    let tx_first = tx.clone();
    let h = tokio::spawn(async move {
        let _ = tx_first.send(connect_one(first).await).await;
    });
    in_flight.push(h);
    started += 1;
    next_at = tokio::time::Instant::now() + HEAD_START;

    loop {
        tokio::select! {
            // Stagger time reached → launch next candidate
            _ = tokio::time::sleep_until(next_at), if started < total => {
                if let Some(a) = pending.next() {
                    let tx = tx.clone();
                    let h = tokio::spawn(async move {
                        let _ = tx.send(connect_one(a).await).await;
                    });
                    in_flight.push(h);
                    started += 1;
                    if started < total {
                        next_at = tokio::time::Instant::now() + HEAD_START;
                    }
                }
            }
            // Any candidate produced a result: a success wins outright; a
            // failure launches the next immediately (no stagger wait); total
            // failure converges on the last error
            Some(res) = rx.recv() => {
                finished += 1;
                match res {
                    Ok(s) => {
                        // Winner: abort the still-in-flight losing candidates
                        // (their dials/handshakes are cancelled and resources
                        // released with the tasks).
                        for h in in_flight {
                            h.abort();
                        }
                        return Ok(s);
                    }
                    Err(e) => {
                        if started < total {
                            if let Some(a) = pending.next() {
                                let tx = tx.clone();
                                let h = tokio::spawn(async move {
                                    let _ = tx.send(connect_one(a).await).await;
                                });
                                in_flight.push(h);
                                started += 1;
                                if started < total {
                                    next_at = tokio::time::Instant::now() + HEAD_START;
                                }
                            }
                        }
                        if finished == total {
                            return Err(e);
                        }
                    }
                }
            }
        }
    }
}

/// Single-address connection: a non-zero mark uses the SO_MARK surface;
/// otherwise (and on non-Linux) a plain connection is used.
#[cfg(target_os = "linux")]
async fn connect_one(addr: std::net::SocketAddr) -> std::io::Result<TcpStream> {
    #[cfg(test)]
    let _active = ActiveConnectGuard::new();
    #[cfg(test)]
    gate_wait(addr).await;
    connect_tcp_marked(addr, egress_fwmark()).await
}

// Test-only gates for the racing dialer. They are consumed exclusively by the
// Linux `connect_one`, so on other platforms they would be dead code.
#[cfg(all(test, target_os = "linux"))]
async fn gate_wait(addr: std::net::SocketAddr) {
    let notify = {
        let gates = CONNECT_GATES.lock().unwrap_or_else(|e| e.into_inner());
        gates
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(_, n)| n.clone())
    };
    if let Some(notify) = notify {
        notify.notified().await;
    }
}

#[cfg(all(test, target_os = "linux"))]
fn gate_set(addr: std::net::SocketAddr, notify: std::sync::Arc<tokio::sync::Notify>) {
    CONNECT_GATES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((addr, notify));
}

#[cfg(all(test, target_os = "linux"))]
fn gate_clear() {
    CONNECT_GATES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[cfg(all(test, target_os = "linux"))]
struct ActiveConnectGuard;

#[cfg(all(test, target_os = "linux"))]
impl ActiveConnectGuard {
    fn new() -> Self {
        ACTIVE_CONNECTS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for ActiveConnectGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(not(target_os = "linux"))]
async fn connect_one(addr: std::net::SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect(addr).await
}

#[cfg(target_os = "linux")]
async fn connect_addr_marked(addr: std::net::SocketAddr, mark: u32) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    if let Err(e) = sock.set_mark(mark) {
        drop(sock);
        warn_mark_downgrade(e);
        return TcpStream::connect(addr).await;
    }
    // Nonblocking connect: in-progress and immediate success/failure all
    // converge on the wait below; immediate failures (e.g. ECONNREFUSED)
    // bubble from connect. Linux always returns EINPROGRESS(115) — on stable
    // kind() maps to InProgress (an unnameable variant) rather than
    // WouldBlock, so convergence must use the raw error code; otherwise every
    // connection in an environment where set_mark works would misreport
    // (runner trace: code 115 bubbled up)
    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    // Wait for connection completion (aligned with connect().await semantics),
    // then harvest the async error. Writable may fire before the handshake
    // settles (kernel/timing differences); take_error returning InProgress
    // means "not settled" — keep waiting for the next writable event instead
    // of bubbling a failure.
    loop {
        stream.writable().await?;
        match stream.take_error()? {
            // EINPROGRESS: handshake not settled, wait for the next writable
            // event before collecting again
            Some(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => continue,
            Some(e) => return Err(e),
            None => return Ok(stream),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serialize the mark global state: egress_fwmark is a process-level
    /// singleton, and parallel tests rewriting each other would test the plain
    /// path as a marked path (runner trace: a readable test panicked without
    /// resetting, and the same process's zero_mark/downgrades all fell with
    /// it). Every `set_egress_fwmark` caller takes the lock first;
    /// poison-tolerant (an earlier test's panic does not sink later tests).
    fn mark_lock() -> std::sync::MutexGuard<'static, ()> {
        static MARK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        MARK_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn set_get_roundtrip_and_reset() {
        let _lk = mark_lock();
        set_egress_fwmark(0);
        assert_eq!(egress_fwmark(), 0, "default 0 means no mark");
        set_egress_fwmark(0x5E45);
        assert_eq!(egress_fwmark(), 0x5E45);
        set_egress_fwmark(0);
    }

    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// The mark=0 path is equivalent to TcpStream::connect (loopback echo
    /// write/read works).
    #[tokio::test]
    async fn zero_mark_connects_like_plain() {
        let _lk = mark_lock();
        set_egress_fwmark(0);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let mut client = connect_tcp(addr)
            .await
            .expect("default path should connect");
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.await.unwrap();
    }

    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// A non-zero mark without CAP_NET_ADMIN (the usual test environment) →
    /// downgrade to a direct connection, which still succeeds.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn marked_connect_downgrades_without_cap() {
        let _lk = mark_lock();
        set_egress_fwmark(0x5E45);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2];
            s.read_exact(&mut buf).await.unwrap();
        });
        // root (CAP_NET_ADMIN available) → mark really applied; ordinary user
        // → downgrade. Both states must connect
        let mut client = connect_tcp(addr)
            .await
            .expect("downgrade or real mark should both connect");
        client.write_all(b"ok").await.unwrap();
        server.await.unwrap();
        set_egress_fwmark(0);
    }

    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// The mark-effective surface read back (root guard + direct probe):
    /// SO_MARK getsockopt is readable only by privileged processes; capability
    /// is tested with a setsockopt probe rather than CapEff — seccomp/the
    /// permission surface can still block SO_MARK even with the cap present
    /// (runner trace: CapEff bit 12 set, read-back always 0, spurious reds);
    /// probe failure → the downgrade path is already covered above; probe
    /// success → hard-assert the read-back.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn marked_connect_sets_mark_readable_as_root() {
        let _lk = mark_lock();
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: root required to verify SO_MARK read-back");
            return;
        }
        let probe = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        );
        let probe = match probe {
            Ok(p) => p,
            Err(e) => {
                eprintln!("skipped: cannot create probe socket ({e})");
                return;
            }
        };
        if let Err(e) = probe.set_mark(0x5E45) {
            eprintln!(
                "skipped: environment lacks SO_MARK support ({e}), downgrade path covered above"
            );
            return;
        }
        drop(probe);
        set_egress_fwmark(0x5E45);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.read_exact(&mut [0u8; 2]).await;
        });
        let mut stream = connect_tcp(addr)
            .await
            .expect("root should really apply the mark");
        // Reverse check: read back SO_MARK on the local connection socket
        let sock = socket2::SockRef::from(&stream);
        let got = sock.mark().expect("root should read SO_MARK successfully");
        assert_eq!(got, 0x5E45, "SO_MARK should be effective");
        stream.write_all(b"ok").await.unwrap();
        server.await.unwrap();
        set_egress_fwmark(0);
    }

    /// RFC 8305 §5 ordering: IPv6 first, dual-stack interleaved, single-stack
    /// order preserved.
    #[test]
    fn order_candidates_interleaves_v6_first() {
        let v6a: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: std::net::SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v4a: std::net::SocketAddr = "192.0.2.10:443".parse().unwrap();
        let v4b: std::net::SocketAddr = "192.0.2.11:443".parse().unwrap();

        assert_eq!(
            order_candidates(vec![v4a, v6a, v4b, v6b]),
            vec![v6a, v4a, v6b, v4b],
            "dual-stack interleaved: v6 first"
        );
        assert_eq!(
            order_candidates(vec![v4b, v4a]),
            vec![v4b, v4a],
            "single-stack v4 keeps resolution order"
        );
        assert_eq!(
            order_candidates(vec![v6b, v6a]),
            vec![v6b, v6a],
            "single-stack v6 keeps resolution order"
        );
    }

    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// Racing: the first candidate fails fast (loopback :1 refuses) → the
    /// second is launched immediately → the second's loopback echo wins
    /// (failure acceleration semantics, no waiting for the HEAD_START
    /// stagger).
    #[tokio::test]
    async fn racing_second_candidate_wins_on_first_failure() {
        let _lk = mark_lock();
        set_egress_fwmark(0);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let refused: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let mut c = connect_racing(vec![refused, echo_addr])
            .await
            .expect("second candidate should win");
        c.write_all(b"hey").await.unwrap();
        let mut buf = [0u8; 3];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hey");
        server.await.unwrap();
    }

    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// Racing: every candidate fails → converge on last_err (Err propagated,
    /// no hang).
    #[tokio::test]
    async fn racing_all_fail_returns_error() {
        let _lk = mark_lock();
        set_egress_fwmark(0);
        let refused_a: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let refused_b: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        let err = connect_racing(vec![refused_a, refused_b])
            .await
            .expect_err("total failure should return Err");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::await_holding_lock)] // the test deliberately holds the lock across await to serialize mark global state
    /// P3 (2026-11-03): after a winner emerges, losing in-flight candidates
    /// should be aborted (no handshake/socket still held). Both candidates
    /// hang on gates: release the echo first (it wins); by then the second is
    /// genuinely in flight (not merely unlaunched due to the 250ms stagger).
    /// After the winner returns and before releasing the second, assert the
    /// in-flight count reaches zero — without abort, the second stays hanging
    /// (count 1) and the assertion goes red, distinguishing abort from no
    /// abort.
    #[tokio::test]
    async fn racing_winner_aborts_in_flight_losers() {
        let _lk = mark_lock();
        set_egress_fwmark(0);
        gate_clear();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        // The second candidate is a loopback address with no listener →
        // connect fails immediately with ECONNREFUSED; it hangs on its gate
        // until after the winner returns, ensuring it was genuinely in flight
        // at the moment of winning.
        let hang: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let echo_gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let hang_gate = std::sync::Arc::new(tokio::sync::Notify::new());
        gate_set(echo_addr, echo_gate.clone());
        gate_set(hang, hang_gate.clone());
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            let _ = s.read_exact(&mut buf).await;
        });
        let racing = tokio::spawn(connect_racing(vec![echo_addr, hang]));
        // Wait for the second candidate to launch too (in flight after the
        // 250ms stagger); both candidates hang on gates.
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        assert_eq!(
            ACTIVE_CONNECTS.load(Ordering::SeqCst),
            2,
            "both candidates should be launched and hanging on gates"
        );
        // Release the first → wins → aborts the loser.
        echo_gate.notify_waiters();
        let c = tokio::time::timeout(std::time::Duration::from_secs(5), racing)
            .await
            .expect("first-candidate win should return within 5s")
            .expect("first candidate should win")
            .expect("first candidate should win");
        drop(c);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Key assertion: before releasing the second candidate, the in-flight
        // count must reach zero — without abort the second stays hanging.
        assert_eq!(
            ACTIVE_CONNECTS.load(Ordering::SeqCst),
            0,
            "losing in-flight candidate should be aborted; connection count back to zero"
        );
        hang_gate.notify_waiters();
        server.abort();
        gate_clear();
    }

    /// RIL-020 DNS upstream bypass surface: mark=0 is a plain bind with zero
    /// behavioral difference; send/receive works.
    #[tokio::test]
    async fn bind_udp_marked_zero_mark_is_plain_usable() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = server.local_addr().unwrap();
        let bound = bind_udp_marked("127.0.0.1:0".parse().unwrap(), 0)
            .expect("mark 0 plain bind should succeed");
        let client = tokio::net::UdpSocket::from_std(bound).unwrap();
        client.send_to(b"ping", peer).await.unwrap();
        let mut buf = [0u8; 4];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    /// RIL-020: a non-zero mark must still bind successfully and be usable —
    /// with root/CAP the mark is really applied, otherwise downgrade to a
    /// plain bind (both states usable; resolution never blown up by the
    /// escape surface).
    #[test]
    fn bind_udp_marked_nonzero_usable_in_both_modes() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = server.local_addr().unwrap();
        let bound = bind_udp_marked("127.0.0.1:0".parse().unwrap(), 0x5E45)
            .expect("downgrade or real mark should both bind successfully");
        bound.send_to(b"ok", peer).expect("send usable");
        let mut buf = [0u8; 2];
        let (n, _) = server.recv_from(&mut buf).expect("peer can receive");
        assert_eq!(&buf[..n], b"ok");
    }

    /// RIL-020: connect_tcp_marked with mark=0 is equivalent to a plain
    /// connection (loopback echo).
    #[tokio::test]
    async fn connect_tcp_marked_zero_mark_plain_usable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let mut c = connect_tcp_marked(addr, 0)
            .await
            .expect("mark 0 plain connection should succeed");
        c.write_all(b"hey").await.unwrap();
        let mut buf = [0u8; 3];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hey");
        server.await.unwrap();
    }

    /// RIL-020: connect_tcp_marked with a non-zero mark connects (root really
    /// applies the mark / no CAP downgrades — both states connect; the SO_MARK
    /// read-back assertion is covered by marked_connect_
    /// sets_mark_readable_as_root, only usability is pinned here).
    #[tokio::test]
    async fn connect_tcp_marked_nonzero_usable_in_both_modes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2];
            let _ = s.read_exact(&mut buf).await;
        });
        let mut c = connect_tcp_marked(addr, 0x5E45)
            .await
            .expect("downgrade or real mark should both connect");
        c.write_all(b"go").await.unwrap();
        server.await.unwrap();
    }
}
