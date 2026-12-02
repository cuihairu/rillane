//! TUN TCP user-space termination stack (tun-dataplane.md §2.4 / §2.9, T4)
//!
//! Model (§2.4): a single smoltcp `Interface` (phy = packet-queue adapter)
//! carries all connections — smoltcp plays the "peer" for local applications
//! (answering SYN-ACK/ACK/window), and an application's SYN is an active
//! incoming connection. **Each connection owns exactly one handle**: smoltcp
//! passive open requires `listen` first, and "one TcpSocket per TCP 5-tuple"
//! is implemented as port-listener handle spawning — on the first SYN a
//! listener is created for the destination port (unique per port); once the
//! SYN binds, that handle becomes the connection socket for that 5-tuple, and
//! the same port **immediately re-spawns a fresh listener** for the next SYN;
//! the listener table only holds handles with `state == Listen`, and a handle
//! is always in exactly one of flow table / listener table / retiring list
//! with mutually exclusive transitions (see [`StackInner`]).
//!
//! Driving (§2.9 single poll drive point + event-driven, no separate timer
//! tasks):
//! - Uplink: run loop reads packets → [`TunTcpStack::ingest`] (feed phy queue
//!   and one `iface.poll`) → downlink segments produced by poll are written to
//!   tun by the run loop;
//! - Downlink injection: egress writes [`SmolTcpStream`] → data enters the
//!   socket send buffer → `kick` (`tokio::sync::Notify`) wakes the run loop
//!   for one more poll to emit segments;
//! - Timed advancement (retransmission / delayed ACK / close-state settling):
//!   reuses the run loop's existing sweep period for extra polls;
//! - Wakers: [`SmolTcpStream`]'s AsyncRead/AsyncWrite registers a tokio waker
//!   when the socket cannot be satisfied immediately (smoltcp
//!   `register_*_waker`, cfg async); after poll advances the state the
//!   corresponding task is woken — no busy polling.
//!
//! Handoff (§2.4): handshake complete (Established) →
//! `Flow{id, target, io: SmolTcpStream, metadata(+process annotations)}` →
//! `output.forward(decision, flow)`; the decision comes from the flow's first
//! SYN sticky cache ([`TcpFlow::decision`]); when the cache has no entry
//! (joined after a mid-run rillane restart), routing falls back at the
//! handoff point.
//!
//! Deviations from the design doc during implementation (§6 scope, noted):
//! - Listener handle spawning replaces the literal "pre-create per 5-tuple" —
//!   smoltcp has no per-5-tuple pre-binding API; listen + re-spawn is
//!   semantically equivalent (handle ownership is unique);
//! - Nagle disabled (low-latency face; game long-lived connections are
//!   sensitive, same as the §2.4 keep-alive disabled policy);
//! - `max_flows` limits new connection admission the same way (SYNs dropped
//!   over the limit, preventing unbounded SYN flood growth).

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    task::{Context as TaskContext, Poll as TaskPoll},
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use rillane_core::RouteDecision;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, SocketBuffer, State},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tracing::debug;

use crate::tun_process::ProcessInfo;

/// Buffer lower bound (§2.4: buffers sized as tun MTU−40−20; guarantees a
/// usable window for very small MTUs)
const MIN_SOCKET_BUF: usize = 512;

/// TCP flow key (app/server halves of the 5-tuple — a full key, same as the UDP face)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    /// Local application side (first SYN source = attribution/annotation face)
    pub app: SocketAddr,
    /// Target server side (first SYN destination = FlowTarget face)
    pub server: SocketAddr,
}

/// TCP flow entry (registered on the first SYN; the handle belongs to exactly
/// one connection while in the flow table)
struct TcpFlow {
    key: TcpFlowKey,
    /// First SYN sticky route decision (None = no entry, route falls back at
    /// Established handoff)
    decision: Option<RouteDecision>,
    /// First SYN process attribution (always None when has_process_rules=false)
    process: Option<ProcessInfo>,
    /// Already handed off (set on Established detection, prevents duplicate
    /// handoffs)
    handed_off: bool,
    /// Last activity (SYN registration / handoff detection / bridge read-write
    /// renewal; sweep reclaims by this)
    last_active: Instant,
}

/// Established and awaiting handoff (detected by the run loop from the stack →
/// TunIngress goes through the route/forward face)
pub struct EstablishedTcp {
    pub handle: SocketHandle,
    pub key: TcpFlowKey,
    pub decision: Option<RouteDecision>,
    pub process: Option<ProcessInfo>,
}

/// Output of one poll: downlink segments (→ run loop writes tun) + new handoff list
#[derive(Default)]
pub struct TcpOutcome {
    pub tx_packets: Vec<Bytes>,
    pub established: Vec<EstablishedTcp>,
}

/// phy adapter (§2.9: packet queue → smoltcp RxToken/TxToken; during TxToken
/// outgoing segments accumulate and are dequeued by the caller in an await
/// context — TxToken::consume is a synchronous callback and cannot write tun directly)
struct TunPhy {
    rx: VecDeque<Bytes>,
    tx: VecDeque<Bytes>,
    caps: DeviceCapabilities,
}

struct PhyRxToken {
    data: Bytes,
}

impl RxToken for PhyRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.data)
    }
}

struct PhyTxToken<'a> {
    tx: &'a mut VecDeque<Bytes>,
}

impl TxToken for PhyTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.tx.push_back(Bytes::from(buf));
        r
    }
}

impl Device for TunPhy {
    type RxToken<'a>
        = PhyRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = PhyTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let data = self.rx.pop_front()?;
        Some((PhyRxToken { data }, PhyTxToken { tx: &mut self.tx }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PhyTxToken { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.caps.clone()
    }
}

/// Stack internal state (short-held single std mutex — fully synchronous,
/// never across await; shared by the bridge face and the run loop)
///
/// Handle three-state mutually exclusive transitions:
/// - `listeners`: port → listening handle (only holds `state == Listen` —
///   removed immediately on leaving Listen)
/// - `flows`: handle → flow entry (SYN registered; handed_off set on
///   Established detection; after the entry is removed the handle moves to
///   `retiring`)
/// - `retiring`: closed handles awaiting settling (slow convergence where the
///   peer does not ACK FIN is cleared across sweep periods; `!is_open()`
///   removes it from the SocketSet — only the GC exit removes handles,
///   preventing dangling ones)
struct StackInner {
    iface: Interface,
    device: TunPhy,
    sockets: SocketSet<'static>,
    listeners: HashMap<u16, SocketHandle>,
    flows: HashMap<SocketHandle, TcpFlow>,
    retiring: Vec<SocketHandle>,
    /// Per-socket send/recv buffers (§2.4 tun MTU−40−20, lower bound floor)
    buf_size: usize,
}

impl StackInner {
    /// Port-listener spawning: reuse an existing listener; otherwise create
    /// one (unique listening handle per port)
    fn add_listener(&mut self, port: u16) -> Result<SocketHandle> {
        if let Some(h) = self.listeners.get(&port) {
            return Ok(*h);
        }
        let mut s = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; self.buf_size]),
            SocketBuffer::new(vec![0u8; self.buf_size]),
        );
        // Game low-latency face: small writes emit segments immediately;
        // keep-alive stays at the smoltcp default (disabled, §2.4)
        s.set_nagle_enabled(false);
        s.listen(port)
            .map_err(|e| anyhow!("TCP listen({port}) failed: {e:?}"))?;
        let h = self.sockets.add(s);
        self.listeners.insert(port, h);
        Ok(h)
    }

    /// Remove entry + close socket + enter the retiring list (handle validity
    /// precondition: the entry existed before removal — the "had" check guards
    /// against a dangling get_mut from "sweep acts first + GC already settled")
    fn teardown_handle(&mut self, handle: SocketHandle) -> bool {
        let had = self.flows.remove(&handle).is_some();
        if self.retiring.contains(&handle) || !had {
            return false;
        }
        let s = self.sockets.get_mut::<tcp::Socket>(handle);
        if s.is_open() {
            s.close();
        }
        self.retiring.push(handle);
        true
    }
}

/// Single poll drive point (§2.9): ingested packets and timers advance once →
/// listener-departure detection → Established handoff detection → retiring
/// settling → outgoing segments dequeue
fn run_locked(inner: &mut StackInner) -> TcpOutcome {
    inner
        .iface
        .poll(SmolInstant::now(), &mut inner.device, &mut inner.sockets);

    // ① Listening handle leaves Listen → becomes a connection (rebuild missing
    // entries from endpoints) + immediately re-spawn the listener on the same port
    let departed: Vec<(u16, SocketHandle)> = inner
        .listeners
        .iter()
        .filter(|(_, h)| inner.sockets.get::<tcp::Socket>(**h).state() != State::Listen)
        .map(|(p, h)| (*p, *h))
        .collect();
    for (port, h) in departed {
        inner.listeners.remove(&port);
        if let Err(e) = inner.add_listener(port) {
            debug!(target: "rillane::tun", port, error = %e, "TCP listener re-spawn failed (this port cannot accept new connections for now)");
        }
        if inner.flows.contains_key(&h) {
            continue; // first SYN already registered (normal path)
        }
        // Joined mid-stream (rillane restart / first SYN entry missing): rebuild
        // the entry from the connection endpoints with a missing decision
        // → fallback routing at Established handoff (reverse fallback of the
        // §2.4 sticky cache)
        let (local, remote) = {
            let s = inner.sockets.get::<tcp::Socket>(h);
            (s.local_endpoint(), s.remote_endpoint())
        };
        if let (Some(local), Some(remote)) = (local, remote) {
            let (local, remote): (SocketAddr, SocketAddr) = (local.into(), remote.into());
            inner.flows.insert(
                h,
                TcpFlow {
                    key: TcpFlowKey {
                        app: remote,
                        server: local,
                    },
                    decision: None,
                    process: None,
                    handed_off: true,
                    last_active: Instant::now(),
                },
            );
        } else {
            // Abnormal-state handle without endpoints: retire immediately
            let s = inner.sockets.get_mut::<tcp::Socket>(h);
            if s.is_open() {
                s.close();
            }
            if !inner.retiring.contains(&h) {
                inner.retiring.push(h);
            }
        }
    }

    // ② Established not yet handed off → handoff list (detected once per handle)
    let now = Instant::now();
    let mut established = Vec::new();
    for (h, f) in inner.flows.iter_mut() {
        if !f.handed_off && inner.sockets.get::<tcp::Socket>(*h).state() == State::Established {
            f.handed_off = true;
            f.last_active = now;
            established.push(EstablishedTcp {
                handle: *h,
                key: f.key,
                decision: f.decision.clone(),
                process: f.process.clone(),
            });
        }
    }

    // ③ Retiring handles settle (!is_open covers Closed/TimeWait — the GC's
    // only removal exit)
    let mut keep = Vec::with_capacity(inner.retiring.len());
    for h in std::mem::take(&mut inner.retiring) {
        if inner.sockets.get::<tcp::Socket>(h).is_open() {
            keep.push(h);
        } else {
            inner.sockets.remove(h);
        }
    }
    inner.retiring = keep;

    // ④ Dequeue outgoing segments (caller writes tun or the test channel)
    let mut tx_packets = Vec::new();
    while let Some(p) = inner.device.tx.pop_front() {
        tx_packets.push(p);
    }
    TcpOutcome {
        tx_packets,
        established,
    }
}

/// TUN TCP user-space stack (§2.4/§2.9): shared handle holder for the run
/// loop and the forwarding bridge face ([`SmolTcpStream`])
pub struct TunTcpStack {
    inner: StdMutex<StackInner>,
    kick: Notify,
}

impl TunTcpStack {
    /// Create the stack (pure user space — does not touch the TUN device;
    /// I/O happens in the TunIngress run loop)
    ///
    /// `local`: the tun local (address, prefix) — return routing checks this
    /// (application source addresses are on-link); `0.0.0.0/0` is always added
    /// as a fallback (any application source address is reachable; the stack
    /// only replies toward the client direction).
    pub fn new(local: Option<(Ipv4Addr, u8)>, mtu: u16) -> Self {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip; // TUN IFF_NO_PI: pure IP medium, no Ethernet header
        caps.max_transmission_unit = usize::from(mtu);
        let mut device = TunPhy {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            caps,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        // ISN random seed (prevents port/sequence collisions — strongly
        // recommended by the Config docs)
        config.random_seed = uuid::Uuid::new_v4().as_u128() as u64;
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        // AnyIP: TUN uplink destinations = applications' original connection
        // targets (any public address) → all must be treated as packets
        // received locally (has_ip_addr any_ip is always true; §2.4 application
        // SYN is an active incoming connection)
        iface.set_any_ip(true);
        iface.update_ip_addrs(|ips| {
            if let Some((addr, prefix)) = local {
                let _ = ips.push(IpCidr::new(
                    IpAddress::from(std::net::IpAddr::V4(addr)),
                    prefix,
                ));
            }
            let _ = ips.push(IpCidr::new(IpAddress::v4(0, 0, 0, 0), 0));
        });
        let buf_size = usize::from(mtu).saturating_sub(40 + 20).max(MIN_SOCKET_BUF);
        Self {
            inner: StdMutex::new(StackInner {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                listeners: HashMap::new(),
                flows: HashMap::new(),
                retiring: Vec::new(),
                buf_size,
            }),
            kick: Notify::new(),
        }
    }

    /// Downlink injection wake face (§2.9: after SmolTcpStream writes, wake the
    /// run loop for an extra poll)
    pub fn kick_notify(&self) -> &Notify {
        &self.kick
    }

    /// Number of active TCP flows (one source of T5 rillane_tun_flows_active)
    pub fn active_count(&self) -> usize {
        self.inner.lock().unwrap().flows.len()
    }

    /// Does the 5-tuple already have an entry? (SYN retransmission detection —
    /// decision remains sticky, no re-routing)
    pub fn has_flow(&self, key: &TcpFlowKey) -> bool {
        self.inner
            .lock()
            .unwrap()
            .flows
            .values()
            .any(|f| f.key == *key)
    }

    /// Ingest the first SYN: listener spawning + sticky decision registration +
    /// feed packet + poll (§2.4: decision comes from the first SYN)
    pub fn ingest_syn(
        &self,
        pkt: Bytes,
        key: TcpFlowKey,
        decision: RouteDecision,
        process: Option<ProcessInfo>,
    ) -> Result<TcpOutcome> {
        let mut inner = self.inner.lock().unwrap();
        let h = inner.add_listener(key.server.port())?;
        inner.flows.insert(
            h,
            TcpFlow {
                key,
                decision: Some(decision),
                process,
                handed_off: false,
                last_active: Instant::now(),
            },
        );
        inner.device.rx.push_back(pkt);
        Ok(run_locked(&mut inner))
    }

    /// Ingest a regular packet (SYN retransmission / mid-handshake / joined
    /// mid-stream): defensively ensure the destination port has a listener —
    /// connections that cannot be established (no first SYN cache) are closed
    /// by smoltcp replying with RST per RFC
    pub fn ingest(&self, pkt: Bytes, server_port: u16) -> Result<TcpOutcome> {
        let mut inner = self.inner.lock().unwrap();
        inner.add_listener(server_port)?;
        inner.device.rx.push_back(pkt);
        Ok(run_locked(&mut inner))
    }

    /// Extra poll (run loop TcpKick/Sweep arms; direct test drive shares the path)
    pub fn drive(&self) -> TcpOutcome {
        let mut inner = self.inner.lock().unwrap();
        run_locked(&mut inner)
    }

    /// Idle sweep: remove aged-out entries + close sockets (the bridge face
    /// of a handed-off connection exits on EOF, and the forward task's
    /// teardown then settles the handle via retire)
    pub fn sweep(&self, idle: Duration) -> u64 {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        let expired: Vec<SocketHandle> = inner
            .flows
            .iter()
            .filter(|(_, f)| now.saturating_duration_since(f.last_active) >= idle)
            .map(|(h, _)| *h)
            .collect();
        let n = expired.len() as u64;
        for h in expired {
            if inner.teardown_handle(h) {
                debug!(target: "rillane::tun", handle = ?h, "TCP flow idle expiration reclaimed");
            }
        }
        n
    }

    /// Handoff aborted (fallback routing failed / output not injected): remove
    /// the entry + close the socket (application side receives FIN/RST)
    pub fn abort(&self, handle: SocketHandle) {
        let mut inner = self.inner.lock().unwrap();
        inner.teardown_handle(handle);
        self.kick.notify_one(); // close segments need a poll to dequeue
    }

    /// Forward task teardown: remove entry + close socket + retire handle (the
    /// bridge face has died with the Flow)
    pub fn retire(&self, handle: SocketHandle) {
        let mut inner = self.inner.lock().unwrap();
        inner.teardown_handle(handle);
        self.kick.notify_one();
    }

    /// Non-blocking peek of the first segment of the receive buffer (G0-3
    /// sniff): does not consume data, returns a copy of the currently
    /// readable bytes (≤`max`). Empty when the flow is torn down / no data.
    /// Used at the Established handoff point to read the first TLS/HTTP
    /// packets for domain extraction (data stays in the socket buffer, forward
    /// reads as usual).
    pub fn peek_socket(&self, handle: SocketHandle, max: usize) -> Vec<u8> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.flows.contains_key(&handle) {
            return Vec::new();
        }
        let s = inner.sockets.get_mut::<tcp::Socket>(handle);
        let mut buf = vec![0u8; max];
        match s.peek_slice(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                buf
            }
            Err(_) => Vec::new(),
        }
    }

    /// Asynchronously wait for the first packet to arrive before peeking (G0-3
    /// sniff handoff race): the real TLS ClientHello often arrives only in a
    /// separate segment after Established detection. Peek non-blocking first;
    /// if empty, sleep briefly and retry (arriving data is driven into the
    /// buffer by run-loop kick polls, where peek can see it), until `wait`
    /// is exhausted. Does not consume data; returns empty when the flow is
    /// torn down.
    pub async fn peek_socket_with_wait(
        &self,
        handle: SocketHandle,
        max: usize,
        wait: Duration,
    ) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let buf = self.peek_socket(handle, max);
            if !buf.is_empty() || tokio::time::Instant::now() >= deadline {
                return buf;
            }
            // Step-size cap: subdivide the wait window into retries, balancing
            // low latency and no spinning.
            let step = std::cmp::min(wait / 6, Duration::from_millis(20));
            tokio::time::sleep(step).await;
        }
    }

    /// Teardown: full close (application connections exit on EOF; the device is
    /// about to be destroyed so no more segments are emitted)
    pub fn shutdown_all(&self) {
        let mut inner = self.inner.lock().unwrap();
        // Collect handles first: MutexGuard does not support split borrows of
        // fields, and drain iteration cannot run concurrently with socket
        // mutations (the borrow narrows to within a statement)
        let handles: Vec<SocketHandle> = inner.flows.drain().map(|(h, _)| h).collect();
        for h in handles {
            let s = inner.sockets.get_mut::<tcp::Socket>(h);
            if s.is_open() {
                s.close();
            }
        }
        inner.listeners.clear();
        inner.retiring.clear();
        inner.device.rx.clear();
        inner.device.tx.clear();
    }
}

/// smoltcp socket ↔ tokio `IoStream` adapter (§2.4 SmolTcpStream: dual
/// buffers + wakers)
///
/// The bridge face short-holds access to the socket under the lock (read
/// buffer / write buffer / registering wakers), never across await; arriving
/// data / state changes in the read direction and buffer space in the write
/// direction wake the registered wakers during smoltcp polls; after writes
/// `kick` wakes the run loop for a poll to emit segments (§2.9 downlink
/// injection face).
pub struct SmolTcpStream {
    stack: Arc<TunTcpStack>,
    handle: SocketHandle,
}

impl SmolTcpStream {
    pub fn new(stack: Arc<TunTcpStack>, handle: SocketHandle) -> Self {
        Self { stack, handle }
    }

    /// Entry torn down (swept away / retire settled) = the flow is gone —
    /// reads see EOF, writes see a broken pipe
    fn flow_live(&self, inner: &StackInner) -> bool {
        inner.flows.contains_key(&self.handle)
    }
}

impl AsyncRead for SmolTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> TaskPoll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if !this.flow_live(&inner) {
            return TaskPoll::Ready(Ok(())); // torn down → EOF
        }
        let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        let n = {
            let unfilled = buf.initialize_unfilled();
            s.recv_slice(unfilled)
        };
        match n {
            Ok(0) => {
                // Buffer empty → register the read waker (poll wakes on data
                // arrival / state change)
                s.register_recv_waker(cx.waker());
                TaskPoll::Pending
            }
            Ok(n) => {
                buf.advance(n);
                if let Some(f) = inner.flows.get_mut(&this.handle) {
                    f.last_active = Instant::now();
                }
                TaskPoll::Ready(Ok(()))
            }
            // FIN and buffer drained (recv guarantees reading all data before
            // reporting Finished) → EOF
            Err(tcp::RecvError::Finished) => TaskPoll::Ready(Ok(())),
            Err(e) => TaskPoll::Ready(Err(io::Error::other(e.to_string()))),
        }
    }
}

impl AsyncWrite for SmolTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> TaskPoll<io::Result<usize>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if !this.flow_live(&inner) {
            return TaskPoll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        match s.send_slice(buf) {
            Ok(0) => {
                // Send buffer full → register write waker + kick for an extra
                // poll (wakes once emitted segments free space)
                s.register_send_waker(cx.waker());
                drop(inner);
                this.stack.kick.notify_one();
                TaskPoll::Pending
            }
            Ok(n) => {
                if let Some(f) = inner.flows.get_mut(&this.handle) {
                    f.last_active = Instant::now();
                }
                drop(inner);
                // Data must be emitted by a poll → wake the run loop (§2.9
                // downlink injection)
                this.stack.kick.notify_one();
                TaskPoll::Ready(Ok(n))
            }
            Err(e) => TaskPoll::Ready(Err(io::Error::other(e.to_string()))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> TaskPoll<io::Result<()>> {
        // Data is in the smoltcp send buffer (poll_write already kicked for
        // emission) — this does not wait for emission/ACK (AsyncWrite flush
        // only requires draining the application buffer)
        TaskPoll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> TaskPoll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if this.flow_live(&inner) {
            let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
            if s.is_open() {
                s.close(); // sends FIN (peer application sees EOF on its read side)
            }
        }
        drop(inner);
        this.stack.kick.notify_one();
        TaskPoll::Ready(Ok(()))
    }
}

impl Drop for SmolTcpStream {
    fn drop(&mut self) {
        // Forward teardown (Flow died) → close socket for FIN settling; handle
        // removal belongs to the forward task's retire (this Drop runs first)
        let mut inner = self.stack.inner.lock().unwrap();
        if self.flow_live(&inner) {
            let s = inner.sockets.get_mut::<tcp::Socket>(self.handle);
            if s.is_open() {
                s.close();
            }
        }
        drop(inner);
        self.stack.kick.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_platform::network::ipcodec::{build_tcp_packet, parse_tcp_segment, TcpFlags};

    #[allow(clippy::too_many_arguments)]
    fn uplink(
        src: &str,
        dst: &str,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        payload: &[u8],
    ) -> Bytes {
        let pkt = build_tcp_packet(
            src.parse().unwrap(),
            dst.parse().unwrap(),
            sport,
            dport,
            seq,
            ack,
            flags,
            payload,
        )
        .expect("build tcp");
        Bytes::from(pkt)
    }

    /// §4.1 unprivileged stack face: first SYN → listener spawning + SYN-ACK
    /// downlink segment; re-spawned listener accepts the second connection;
    /// ACK completes the handshake → Established detection (only once)
    #[test]
    fn stack_syn_handshake_and_established_detection() {
        let stack = TunTcpStack::new(None, 1500);
        let key1 = TcpFlowKey {
            app: "10.66.0.1:40000".parse().unwrap(),
            server: "203.0.113.10:8080".parse().unwrap(),
        };

        // ① First SYN: register + downlink SYN-ACK
        let out = stack
            .ingest_syn(
                uplink(
                    "10.66.0.1",
                    "203.0.113.10",
                    40000,
                    8080,
                    1000,
                    0,
                    TcpFlags::SYN,
                    b"",
                ),
                key1,
                RouteDecision::direct("n1".into()),
                None,
            )
            .expect("ingest_syn");
        assert_eq!(
            out.established.len(),
            0,
            "SYN stage should not detect Established"
        );
        assert_eq!(
            out.tx_packets.len(),
            1,
            "should emit a SYN-ACK downlink segment"
        );
        let synack = parse_tcp_segment(&out.tx_packets[0]).expect("parse");
        assert!(synack.syn && synack.ack);
        assert_eq!(synack.sport, 8080);
        assert_eq!(synack.dport, 40000);
        assert_eq!(synack.ack_seq, 1001, "SYN consumes one sequence number");

        // ② Second SYN on the same port: re-spawned listener spawns
        // independently (handles do not cross)
        let key2 = TcpFlowKey {
            app: "10.66.0.1:40001".parse().unwrap(),
            server: "203.0.113.10:8080".parse().unwrap(),
        };
        let out2 = stack
            .ingest_syn(
                uplink(
                    "10.66.0.1",
                    "203.0.113.10",
                    40001,
                    8080,
                    2000,
                    0,
                    TcpFlags::SYN,
                    b"",
                ),
                key2,
                RouteDecision::direct("n2".into()),
                None,
            )
            .expect("ingest_syn 2");
        assert_eq!(out2.tx_packets.len(), 1);
        assert_eq!(
            stack.active_count(),
            2,
            "two flows registered independently"
        );

        // ③ First connection ACK → Established detection (exactly once)
        let ack1 = uplink(
            "10.66.0.1",
            "203.0.113.10",
            40000,
            8080,
            1001,
            synack.seq + 1,
            TcpFlags::ACK,
            b"",
        );
        let out3 = stack.ingest(ack1, 8080).expect("ingest ack");
        assert_eq!(out3.established.len(), 1, "should detect one Established");
        let est = &out3.established[0];
        assert_eq!(est.key, key1);
        assert!(
            est.decision.is_some(),
            "first SYN sticky decision should travel with it"
        );
        let out4 = stack.drive();
        assert_eq!(
            out4.established.len(),
            0,
            "repeated drive does not re-detect"
        );

        // ④ Existing-entry check (SYN retransmission policy)
        assert!(stack.has_flow(&key1));
        assert!(!stack.has_flow(&TcpFlowKey {
            app: "10.66.0.1:49999".parse().unwrap(),
            server: "203.0.113.10:8080".parse().unwrap(),
        }));

        // ⑤ Sweep: ZERO ages everything out (handles retire and settle)
        assert_eq!(stack.sweep(Duration::ZERO), 2);
        assert_eq!(stack.active_count(), 0);
    }

    /// G0-3 sniff regression: peek_socket reads the receive buffer without
    /// consuming data (two consecutive reads return the same value), and
    /// AsyncRead can still read the full payload afterward.
    #[tokio::test]
    async fn peek_socket_returns_data_without_consuming() {
        use std::pin::pin;
        use tokio::io::AsyncReadExt;

        let stack = Arc::new(TunTcpStack::new(None, 1500));
        let key = TcpFlowKey {
            app: "10.66.0.1:40000".parse().unwrap(),
            server: "203.0.113.10:443".parse().unwrap(),
        };
        let out = stack
            .ingest_syn(
                uplink(
                    "10.66.0.1",
                    "203.0.113.10",
                    40000,
                    443,
                    1000,
                    0,
                    TcpFlags::SYN,
                    b"",
                ),
                key,
                RouteDecision::direct("n1".into()),
                None,
            )
            .expect("ingest_syn");
        let synack = parse_tcp_segment(&out.tx_packets[0]).expect("parse");
        let ack = uplink(
            "10.66.0.1",
            "203.0.113.10",
            40000,
            443,
            1001,
            synack.seq + 1,
            TcpFlags::ACK,
            b"",
        );
        let est = stack.ingest(ack, 443).expect("ingest ack").established;
        assert_eq!(est.len(), 1);
        let handle = est[0].handle;

        // Payload segment: peek does not consume — two consecutive same reads;
        // AsyncRead still reads the full data.
        let data = uplink(
            "10.66.0.1",
            "203.0.113.10",
            40000,
            443,
            1001,
            synack.seq + 1,
            TcpFlags::ACK,
            b"TLS CLIENT HELLO",
        );
        let _ = stack.ingest(data, 443).expect("ingest data");
        assert_eq!(stack.peek_socket(handle, 32), b"TLS CLIENT HELLO");
        assert_eq!(stack.peek_socket(handle, 32), b"TLS CLIENT HELLO");

        let stream = SmolTcpStream::new(Arc::clone(&stack), handle);
        let mut buf = [0u8; 32];
        let n = pin!(stream).read(&mut buf).await.expect("read");
        assert_eq!(n, 16);
        assert_eq!(&buf[..16], b"TLS CLIENT HELLO");
    }
}
