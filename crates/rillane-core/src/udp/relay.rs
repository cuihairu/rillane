//! UDP relay contract: byte-level `UdpRelay` on the egress side, with the
//! session table side unifying send/recv/metrics/error classification
//! (udp-relay-path.md §4: the forwarder belongs to the table side; egress
//! stays a "pure pipe").

use crate::{FlowContext, FlowTarget, RouteDecision};
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

/// Downlink packet in the upstream → client direction (target needed to
/// wrap the inbound SOCKS5 UDP header)
#[derive(Debug, Clone)]
pub struct DownlinkPacket {
    pub target: FlowTarget,
    pub data: Bytes,
}

/// Byte-level handle for an outbound UDP association (udp-dataplane.md §1.2).
#[async_trait]
pub trait UdpRelay: Send + Sync {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()>;
    /// Block waiting for the next upstream datagram (called from the forwarder task)
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)>;
}

/// The egress UDP connector selects its carrier by the sticky routing
/// decision (udp-relay-path.md §3.4): the decision's final node picks which
/// egress connector is used, keeping the same session stuck at one exit.
pub struct RoutingUdpConnector {
    by_node: Mutex<HashMap<String, Arc<dyn EgressUdpConnector>>>,
}

impl RoutingUdpConnector {
    pub fn new() -> Self {
        Self {
            by_node: Mutex::new(HashMap::new()),
        }
    }

    /// Register node → connector (filled once at build time, read-only at runtime)
    pub fn register(&self, node: String, connector: Arc<dyn EgressUdpConnector>) {
        self.by_node.lock().unwrap().insert(node, connector);
    }

    pub fn registered_nodes(&self) -> Vec<String> {
        self.by_node.lock().unwrap().keys().cloned().collect()
    }
}

impl Default for RoutingUdpConnector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EgressUdpConnector for RoutingUdpConnector {
    fn name(&self) -> &str {
        "routing"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let node = decision.final_node();
        let connector = self
            .by_node
            .lock()
            .unwrap()
            .get(&node)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("node {node} has no registered UDP egress connector (capability-table scan should have caught this at build time)")
            })?;
        connector.associate(ctx, decision).await
    }
}

/// Local connected-socket implementation for direct egress
/// (udp-relay-path.md §3.2 + RIL-154): both dialing and runtime fall back
/// address by address in resolution order — the first successful connect wins;
/// at runtime, on a connection-class kernel error (refused/unreachable: the
/// kernel has judged the datagram undeliverable to the peer port), switch in
/// order to the next resolved address; if all fail, report the full attempt
/// list in an explicit error, never a silent black hole. UDP connect mostly
/// only checks routing (a bad address can still connect when a default route
/// exists), so the black-hole surface shows up via send/recv errors at
/// runtime — hence fallback is hooked at both send and recv.
pub struct LocalRelay {
    target: FlowTarget,
    /// Full address list in resolution order (fallback cursor bound; order is
    /// the getaddrinfo/RFC 6724 order)
    addrs: Vec<SocketAddr>,
    state: Mutex<RelayState>,
}

struct RelayState {
    socket: Arc<UdpSocket>,
    /// Index of the currently active address in `addrs` (only advances on a
    /// successful fallback)
    active: usize,
    /// Last successfully sent datagram and the address index at which it was
    /// sent: on downlink fallback, if that index is ≤ the fallen-back index,
    /// resend it — the kernel has judged it undeliverable to the peer port
    /// (refused/unreachable is conclusive evidence), so resending is not a
    /// duplicate delivery. Index pairing rules out mistakenly resending a
    /// datagram already sent normally on the new address during a concurrent
    /// fallback.
    last_sent: Option<(usize, Arc<Vec<u8>>)>,
    /// Explicit error after all addresses are exhausted (sticky: later
    /// sends/recvs return the same error, never a silent black hole)
    exhausted: Option<String>,
    /// Per-attempt log (dial connect failures + runtime fallback failures),
    /// reported with the explicit error on exhaustion
    attempts: Vec<(SocketAddr, String)>,
}

/// Explicit exhaustion error text: names the target plus a per-address
/// attempt list. io error text naturally contains refused/unreachable →
/// classify_failure still classifies as Timeout (§3.2 mapping preserved).
fn exhaustion_text(target: &FlowTarget, attempts: &[(SocketAddr, String)], head: &str) -> String {
    let list = attempts
        .iter()
        .enumerate()
        .map(|(i, (addr, err))| format!("[{i}] {addr}: {err}"))
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "{head}: target {}:{} — all {} resolved addresses failed: {list}",
        target.host,
        target.port,
        attempts.len()
    )
}

/// Connection-class kernel errors (RIL-154 fallback triggers): on a connected
/// UDP socket these come from the ICMP return path (peer port unreachable /
/// network unreachable), so the datagram is definitely undelivered. Windows'
/// WSAECONNRESET surfaces as ConnectionReset and is included here too.
fn is_connection_class(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::NetworkDown
    )
}

/// Create and connect a single-address dial matching the address family (bind
/// family follows the address, same approach as §3.2)
async fn dial_one(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(addr).await?;
    Ok(socket)
}

impl LocalRelay {
    /// Resolve the target and dial (RIL-154): connect to resolved addresses in
    /// order, first success wins; on total failure, an explicit error carries
    /// the attempt list.
    pub async fn connect(target: &FlowTarget) -> Result<Self> {
        let addrs = resolve_all(&target.host, target.port).await?;
        Self::connect_addrs(target, addrs).await
    }

    /// Dial with a given address list (injection point for resolve_all: tests
    /// pin address order to reproduce the RFC 6724 first-address layout
    /// without depending on hosts-file ordering)
    pub(crate) async fn connect_addrs(target: &FlowTarget, addrs: Vec<SocketAddr>) -> Result<Self> {
        if addrs.is_empty() {
            anyhow::bail!(
                "failed to resolve target {}:{} (no addresses returned)",
                target.host,
                target.port
            );
        }
        let mut attempts: Vec<(SocketAddr, String)> = Vec::new();
        for (i, addr) in addrs.iter().enumerate() {
            match dial_one(*addr).await {
                Ok(socket) => {
                    return Ok(Self {
                        target: target.clone(),
                        addrs,
                        state: Mutex::new(RelayState {
                            socket: Arc::new(socket),
                            active: i,
                            last_sent: None,
                            exhausted: None,
                            attempts,
                        }),
                    });
                }
                Err(e) => attempts.push((*addr, format!("{e:#}"))),
            }
        }
        anyhow::bail!(
            "{}",
            exhaustion_text(target, &attempts, "egress dial failed")
        )
    }

    /// Current active upstream address (observable: stickiness and fallback
    /// position are visible)
    pub fn active_addr(&self) -> SocketAddr {
        let st = self.state.lock().unwrap();
        self.addrs[st.active]
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.state.lock().unwrap().socket.local_addr()?)
    }

    /// Fall back in order after a connection-class error (RIL-154): advance
    /// `active` to the first connectable address after `act`; return
    /// (socket, whether a switch happened) — switch means this call advanced
    /// `active` from `act` to a new address, letting the caller resend the
    /// undelivered datagram; all exhausted → Err (sticky explicit error).
    /// When the uplink send and downlink recv tasks trigger concurrently,
    /// advance by CAS: only swap the socket if `active` is still `act`; the
    /// loser (its error came from an already-replaced old socket) reuses the
    /// winner's result and does not count as a switch.
    async fn recover(&self, act: usize, cause: &std::io::Error) -> Result<(Arc<UdpSocket>, bool)> {
        loop {
            {
                let st = self.state.lock().unwrap();
                if st.active > act {
                    return Ok((Arc::clone(&st.socket), false));
                }
                if let Some(text) = &st.exhausted {
                    anyhow::bail!("{text}");
                }
            }
            let mut attempts: Vec<(SocketAddr, String)> =
                vec![(self.addrs[act], format!("{cause:#}"))];
            let mut found: Option<(usize, Arc<UdpSocket>)> = None;
            for (i, addr) in self.addrs.iter().enumerate().skip(act + 1) {
                match dial_one(*addr).await {
                    Ok(socket) => {
                        found = Some((i, Arc::new(socket)));
                        break;
                    }
                    Err(e) => attempts.push((*addr, format!("{e:#}"))),
                }
            }
            let mut st = self.state.lock().unwrap();
            st.attempts.extend(attempts);
            match found {
                Some((i, socket)) if st.active == act => {
                    st.socket = Arc::clone(&socket);
                    st.active = i;
                    return Ok((socket, true));
                }
                Some(_) => {} // another task advanced: drop this socket, reuse current
                None if st.active == act => {
                    // All exhausted: sticky explicit error (still carries the
                    // full attempt list after exhaustion). The text keeps the
                    // keywords classify_failure matches ("resolved" → resolve,
                    // io "refused"), so classification is unchanged.
                    let text = exhaustion_text(
                        &self.target,
                        &st.attempts,
                        "egress UDP fallback resolution exhausted",
                    );
                    st.exhausted = Some(text.clone());
                    anyhow::bail!("{text}");
                }
                None => {} // another task advanced: recheck at loop top
            }
        }
    }
}

/// Resolve all target addresses (RIL-154): preserve order, deduplicate, and
/// hand them to the caller for per-address dial fallback — never take just
/// the first address (which would black-hole when it is unreachable)
pub(crate) async fn resolve_all(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let mut addrs = Vec::new();
    for addr in tokio::net::lookup_host((host, port)).await? {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// Direct egress connector (udp-relay-path.md §3.2): one local UDP socket per
/// target; send errors containing ConnectionRefused are classified Timeout
/// (§3.6), with the mapping kept for idle reclamation.
pub struct DirectUdpConnector;

#[async_trait]
impl EgressUdpConnector for DirectUdpConnector {
    fn name(&self) -> &str {
        "direct"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        Ok(Arc::new(LocalRelay::connect(&ctx.target).await?))
    }
}

#[async_trait]
impl UdpRelay for LocalRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        // Already connected: the target is the construction-time target (the
        // target parameter is kept to unify the trait signature)
        if let Some(text) = self.state.lock().unwrap().exhausted.clone() {
            anyhow::bail!("{text}");
        }
        loop {
            let (socket, act) = {
                let st = self.state.lock().unwrap();
                (Arc::clone(&st.socket), st.active)
            };
            match socket.send(buf).await {
                Ok(_) => {
                    self.state.lock().unwrap().last_sent = Some((act, Arc::new(buf.to_vec())));
                    return Ok(());
                }
                // connection class: datagram definitely undelivered → fall
                // back in order and resend this datagram
                Err(e) if is_connection_class(&e) => {
                    self.recover(act, &e).await?;
                }
                Err(e) => return Err(anyhow::Error::from(e)),
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        if let Some(text) = self.state.lock().unwrap().exhausted.clone() {
            anyhow::bail!("{text}");
        }
        loop {
            let (socket, act) = {
                let st = self.state.lock().unwrap();
                (Arc::clone(&st.socket), st.active)
            };
            match socket.recv(buf).await {
                Ok(n) => return Ok((self.target.clone(), n)),
                Err(e) if is_connection_class(&e) => {
                    let (socket, switched) = self.recover(act, &e).await?;
                    // Downlink fallback (only on a real switch): the error
                    // means a sent datagram was judged undeliverable by the
                    // kernel (refused/unreachable); if the last send happened
                    // at the fallen-back address (index pairing), resend it so
                    // the uplink is not silently lost. If the resend hits
                    // another connection-class error, the pending error on the
                    // next recv exposes it and fallback continues — here we
                    // neither swallow nor amplify errors.
                    if switched {
                        let last = self.state.lock().unwrap().last_sent.clone();
                        if let Some((sent_at, last)) = last {
                            if sent_at <= act {
                                let _ = socket.send(&last).await;
                            }
                        }
                    }
                }
                Err(e) => return Err(anyhow::Error::from(e)),
            }
        }
    }
}

impl fmt::Debug for LocalRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// Reject egress UDP (G0-5 UDP surface, review finding 2026-11-04): the
/// reject semantics are silent drop, not a build-time failure — aligned with
/// TCP `RejectFlowOutput` cutting the stream, so ad/blacklist targets can
/// block UDP without blocking the whole build. Associate returns a drop-only
/// relay.
pub struct RejectUdpConnector;

#[async_trait]
impl EgressUdpConnector for RejectUdpConnector {
    fn name(&self) -> &str {
        "reject"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        Ok(Arc::new(RejectUdpRelay { target: ctx.target }))
    }
}

/// Reject egress UDP relay: `send_to` swallows packets (uplink counts Sent),
/// `recv_from` stays pending forever (no downlink source; the downlink task
/// only exits on cancellation).
pub struct RejectUdpRelay {
    target: FlowTarget,
}

#[async_trait]
impl UdpRelay for RejectUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, _buf: &[u8]) -> Result<()> {
        Ok(())
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        std::future::pending().await
    }
}

impl fmt::Debug for RejectUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RejectUdpRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// Programmable relay for tests: send failures can be injected; downlink data
/// is injected via the returned mpsc sender.
pub struct MockUdpRelay {
    target: FlowTarget,
    state: Mutex<MockState>,
    /// recv holds the lock across await, so use tokio Mutex (async_trait's
    /// Send future bound)
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

struct MockState {
    sends: Vec<(FlowTarget, Vec<u8>)>,
    /// Some(message) = inject a send failure; the message's wording decides
    /// the classify_failure category
    fail_msg: Option<String>,
}

impl MockUdpRelay {
    pub fn new(target: FlowTarget) -> (Arc<Self>, mpsc::Sender<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(16);
        let relay = Arc::new(Self {
            target,
            state: Mutex::new(MockState {
                sends: Vec::new(),
                fail_msg: None,
            }),
            rx: AsyncMutex::new(rx),
        });
        (relay, tx)
    }

    /// Inject a Connection-class failure (default)
    pub fn fail_sends(&self, on: bool) {
        self.fail_with(on.then(|| "mock send failure".to_string()));
    }

    /// Inject a Route-class failure (message contains "route")
    pub fn fail_route(&self, on: bool) {
        self.fail_with(on.then(|| "mock route failure".to_string()));
    }

    /// Inject a Timeout-class failure (message contains "timeout")
    pub fn fail_timeout(&self, on: bool) {
        self.fail_with(on.then(|| "mock timeout failure".to_string()));
    }

    /// Inject an arbitrary failure message (wording decides the
    /// classify_failure category, e.g. wg's "MTU exceeded"/"allowed_ips"
    /// keywords)
    pub fn fail_with(&self, msg: Option<String>) {
        self.state.lock().unwrap().fail_msg = msg;
    }

    pub fn clear_failures(&self) {
        self.state.lock().unwrap().fail_msg = None;
    }

    pub fn send_count(&self) -> usize {
        self.state.lock().unwrap().sends.len()
    }
}

#[async_trait]
impl UdpRelay for MockUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if let Some(msg) = s.fail_msg.clone() {
            anyhow::bail!("{msg}");
        }
        s.sends.push((target.clone(), buf.to_vec()));
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut guard = self.rx.lock().await;
        let data = guard.recv().await;
        drop(guard);
        match data {
            Some(d) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok((self.target.clone(), n))
            }
            None => anyhow::bail!("mock relay closed"),
        }
    }
}

impl fmt::Debug for MockUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockUdpRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// Egress UDP connector (udp-dataplane.md §1.2 / udp-relay-path.md §3).
/// One target per association; implementations guarantee no state is cached
/// for reuse across targets.
#[async_trait]
pub trait EgressUdpConnector: Send + Sync {
    fn name(&self) -> &str;
    /// UDP capability flag: used by the capability-table scan
    /// (udp-relay-path.md §3.1) at build time
    fn udp_capable(&self) -> bool {
        true
    }
    /// Associate an egress relay; `decision` is the session's sticky routing
    /// decision (relay-path §3.4) — implementations pick the carrier by its
    /// final node and do not re-route (sticky semantics)
    async fn associate(
        &self,
        ctx: FlowContext,
        decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlowId, RouteDecision, TargetProto};
    use std::time::Duration;

    /// Echo peer: binds 127.0.0.1 on a random port and echoes every datagram
    /// back to its source address
    async fn spawn_udp_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("echo UDP bind");
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], src).await;
            }
        });
        addr
    }

    /// Grab a UDP port nobody is listening on (bind then drop) — sending to it
    /// yields port unreachable.
    ///
    /// Linux-only: its sole caller is the `#[cfg(target_os = "linux")]`
    /// exhaustion test below (that test pins the Linux ICMP wording), so
    /// elsewhere this helper would be dead code.
    #[cfg(target_os = "linux")]
    fn reserve_dead_udp_port() -> u16 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("placeholder bind");
        let p = s.local_addr().unwrap().port();
        drop(s);
        p
    }

    fn udp_target(host: &str, port: u16) -> FlowTarget {
        FlowTarget {
            host: host.into(),
            port,
            proto: TargetProto::Udp,
        }
    }

    /// Reject UDP surface (G0-5, review finding 2026-11-04): associate
    /// succeeds and returns a drop-only relay; `send_to` swallows packets
    /// (Ok), `recv_from` stays pending forever — uplink counts Sent, downlink
    /// has no source so nothing is sent erroneously, aligned with TCP
    /// `RejectFlowOutput` stream-cut semantics.
    #[tokio::test]
    async fn reject_udp_connector_drops_sends_and_never_recvs() {
        let connector = RejectUdpConnector;
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "ads.example.com".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            metadata: Default::default(),
        };
        let decision = RouteDecision::direct("block-ads".into());
        let relay = connector
            .associate(ctx, &decision)
            .await
            .expect("reject associate should succeed");

        // send_to swallows the packet (silent drop)
        relay
            .send_to(
                &FlowTarget {
                    host: "ads.example.com".into(),
                    port: 53,
                    proto: TargetProto::Udp,
                },
                &[1, 2, 3],
            )
            .await
            .expect("reject swallow should be Ok");

        // recv_from stays pending forever: a timeout-bounded select confirms
        // no data is produced
        let mut buf = [0u8; 8];
        let recv = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            relay.recv_from(&mut buf),
        )
        .await;
        assert!(
            recv.is_err(),
            "reject downlink should have no data (timeout)"
        );
    }

    /// RIL-154 dialing: the first successful connect is used, with an
    /// end-to-end round trip on the same relay
    #[tokio::test]
    async fn dial_uses_first_connectable_address_and_roundtrips() {
        let echo = spawn_udp_echo().await;
        let target = udp_target("dial-first.example.test", echo.port());
        let relay = LocalRelay::connect_addrs(&target, vec![echo])
            .await
            .expect("first connectable address should be used");
        assert_eq!(
            relay.active_addr(),
            echo,
            "first connect success is the active address"
        );

        relay.send_to(&target, b"ping").await.expect("uplink");
        let mut buf = [0u8; 16];
        let (_, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("round trip should not time out")
            .expect("downlink");
        assert_eq!(&buf[..n], b"ping");
    }

    /// RIL-154 dial fallback: a connect-failing address is skipped and logged,
    /// and the next address takes over; total failure → explicit error with
    /// the attempt list (address + per-attempt reason)
    ///
    /// Linux-only: the "dead" address is a broadcast address, which a Linux
    /// UDP `connect` rejects with `EACCES` (no `SO_BROADCAST`) but Windows
    /// accepts, so the fallback premise does not hold off Linux.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dial_falls_back_past_failed_connect_and_lists_attempts() {
        let echo = spawn_udp_echo().await;
        let target = udp_target("dial-fallback.example.test", echo.port());
        let dead = SocketAddr::from(([255, 255, 255, 255], 9)); // broadcast address: connect refused

        let relay = LocalRelay::connect_addrs(&target, vec![dead, echo])
            .await
            .expect("first-address connect failure should fall back to the second");
        assert_eq!(
            relay.active_addr(),
            echo,
            "active address should be the first connectable one"
        );

        let err = LocalRelay::connect_addrs(&target, vec![dead])
            .await
            .expect_err("total connect failure should error explicitly");
        let text = format!("{err:#}");
        assert!(
            text.contains("egress dial failed"),
            "exhaustion error should name the header: {text}"
        );
        assert!(
            text.contains(&dead.to_string()),
            "attempt list should include the failed address: {text}"
        );
        assert!(
            text.contains("all 1 resolved addresses failed"),
            "attempt list should carry the count: {text}"
        );
    }

    /// RIL-154 event reproduction: resolution order puts ::1 first (RFC 6724
    /// / hosts `::1 localhost` layout) while the peer only listens on
    /// 127.0.0.1 — the runtime refused return path triggers ordered fallback
    /// plus resend, so a localhost-level round trip no longer depends on the
    /// hosts layout; on machines without an IPv6 stack the first-address
    /// connect fails straight down to v4 and this test passes the same way
    /// (deterministic for both layouts).
    #[tokio::test]
    async fn rollover_heals_first_address_blackhole() {
        let echo = spawn_udp_echo().await;
        let v6_first = SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], echo.port())); // [::1]
        let target = udp_target("rollover.example.test", echo.port());
        let relay = LocalRelay::connect_addrs(&target, vec![v6_first, echo])
            .await
            .expect("dial should fall back in order");

        relay
            .send_to(&target, b"blackhole-probe")
            .await
            .expect("uplink (first-address black hole is exposed via the downlink error surface)");
        let mut buf = [0u8; 64];
        let (_, n) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .expect("round trip after fallback must not time out (never a silent black hole)")
            .expect("downlink should be delivered via the fallback path");
        assert_eq!(
            &buf[..n],
            b"blackhole-probe",
            "resent datagram should round trip"
        );
        assert_eq!(
            relay.active_addr(),
            echo,
            "active address should have switched to the reachable one"
        );
    }

    /// RIL-154 exhaustion: all resolved addresses are refused at runtime →
    /// explicit error carrying the full attempt list (address + reason +
    /// count), and sticky — later sends/recvs return the same error, with no
    /// silent black hole anywhere (bounded verification does not hang).
    ///
    /// Linux-only: the assertion pins the Linux ICMP unreachable wording
    /// ("refused"); Windows reports the same condition as
    /// `WSAECONNRESET` ("远程主机强迫关闭了一个现有的连接"), so the exact-text
    /// check is genuinely platform-specific.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rollover_exhaustion_is_explicit_with_attempt_list_and_sticky() {
        let p1 = reserve_dead_udp_port();
        let p2 = reserve_dead_udp_port();
        let a1 = SocketAddr::from(([127, 0, 0, 1], p1));
        let a2 = SocketAddr::from(([127, 0, 0, 1], p2));
        let target = udp_target("exhaust.example.test", 9999);
        let relay = LocalRelay::connect_addrs(&target, vec![a1, a2])
            .await
            .expect("connect still succeeds on an unbound port (UDP connect only checks routing)");

        relay
            .send_to(&target, b"q")
            .await
            .expect("first-address send surface should be Ok");
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .expect("exhaustion must error explicitly rather than hang")
            .expect_err("all-addresses refused should exhaust to an explicit error");
        let text = format!("{err:#}");
        assert!(
            text.contains("egress UDP fallback resolution exhausted"),
            "exhaustion error should name the header: {text}"
        );
        assert!(
            text.contains(&a1.to_string()),
            "list should include the first address: {text}"
        );
        assert!(
            text.contains(&a2.to_string()),
            "list should include the second address: {text}"
        );
        assert!(
            text.contains("refused"),
            "io text 'refused' is preserved (classify_failure maps it to Timeout): {text}"
        );
        assert!(
            text.contains("all 2 resolved addresses failed"),
            "list should carry the full count: {text}"
        );

        // sticky: after exhaustion, sends/recvs return the same explicit
        // error directly, no more black-hole hang
        let err2 = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("sticky error should return immediately")
            .expect_err("recv should error explicitly after exhaustion");
        assert_eq!(
            format!("{err2:#}"),
            text,
            "sticky error keeps the same wording"
        );
        let send_err = tokio::time::timeout(Duration::from_secs(2), relay.send_to(&target, b"x"))
            .await
            .expect("sticky error should return immediately")
            .expect_err("send should error explicitly after exhaustion");
        assert_eq!(
            format!("{send_err:#}"),
            text,
            "sticky error keeps the same wording"
        );
    }

    /// RIL-154 acceptance surface: a real resolution entry point (localhost,
    /// dual-stack resolution) end to end, without depending on which address
    /// the hosts file puts first — when the first address is unreachable,
    /// runtime fallback takes over.
    #[tokio::test]
    async fn localhost_resolution_roundtrip_is_layout_independent() {
        let echo = spawn_udp_echo().await;
        let target = udp_target("localhost", echo.port());
        let relay = LocalRelay::connect(&target)
            .await
            .expect("localhost resolution dial should succeed");
        assert!(
            !relay.active_addr().ip().is_unspecified(),
            "active address should be a concrete resolved address"
        );

        relay
            .send_to(&target, b"layout-free")
            .await
            .expect("uplink");
        let mut buf = [0u8; 32];
        let (_, n) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .expect("localhost-level round trip must not depend on hosts layout (never a silent black hole)")
            .expect("downlink");
        assert_eq!(&buf[..n], b"layout-free");
    }
}
