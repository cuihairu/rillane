//! Platform port contracts (RIL-004): minimal interfaces for CapturePort, SocketBypass,
//! NetworkEvents and RouteTransaction. New ports stay in this module first (architecture
//! §5 landing spot); do not pile every method into one giant trait -- the Mihomo/sing-box
//! platform interfaces are reference only.
//!
//! Three hard boundaries (RIL-004 acceptance):
//! 1. packet and socket inputs are modeled separately (`CapturedInput` two variants,
//!    different payloads), not sharing one vague "traffic" type;
//! 2. the contract carries zero OS details -- only `IpAddr`/`SocketAddr`/opaque handles,
//!    no `RawFd`/`libc`/platform structs; Linux TUN, mobile packetFlow, and transparent
//!    proxy adapters (RIL-029/033/043) each map on the implementation side;
//! 3. OS details never flow into rule evaluation -- rillane-routing depends only on
//!    rillane-config + rillane-core, and this module's types appear in no rule-evaluation
//!    input.
//!
//! Sync minimal face: traits are not bound to an async runtime; adapters wrap async
//! themselves (tun.rs/linux.rs are already async faces). The full plan/compensation
//! semantics of system side effects are expanded in RIL-018; here we pin only the
//! minimal transaction semantics: apply failure automatically undoes this transaction's
//! applied steps, rollback is idempotent, and only this instance's changes are undone.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
};

use anyhow::Result;

/// Capture input entering the kernel (RIL-004): packet and socket modeled separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapturedInput {
    /// Packet input (TUN / mobile packetFlow): raw whole L3 packet; the kernel handles
    /// parsing and reassembly
    Packet(PacketInput),
    /// Socket input (transparent proxy REDIRECT/TPROXY, local dial): restored 5-tuple
    Socket(SocketInput),
}

/// Packet input payload: whole packet bytes + observed IP header metadata. No OS types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketInput {
    /// Raw whole L3 packet bytes (including IP header)
    pub packet: Vec<u8>,
    /// IP header metadata (parsed by the adapter, avoiding repeat unpacking in rule evaluation)
    pub meta: PacketMeta,
}

/// Packet input metadata: network-neutral 3-tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    /// Source address
    pub src: IpAddr,
    /// Destination address
    pub dst: IpAddr,
    /// IP protocol
    pub protocol: IpProtocol,
}

/// IP protocol (neutral enum; unmodeled protocols go to `Other`, treated as
/// unsupported by rule evaluation)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    /// TCP
    Tcp,
    /// UDP (including QUIC)
    Udp,
    /// ICMP
    Icmp,
    /// Unmodeled protocol number
    Other(u8),
}

/// Socket input payload: 5-tuple already restored by the transparent proxy/local
/// entry. Unlike packet input, no parsing is needed -- both ends of the session are
/// given directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketInput {
    /// Transport protocol
    pub transport: TransportProtocol,
    /// Local-side address (the local socket hit by REDIRECT/TPROXY)
    pub local: SocketAddr,
    /// Original destination address (restored via get_original_dst)
    pub remote: SocketAddr,
}

/// Transport protocol (socket input face carries only stream and datagram)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    /// TCP stream
    Tcp,
    /// UDP datagram (including QUIC)
    Udp,
}

/// Traffic takeover port (RIL-004): the kernel takes all input from here. Implemented
/// separately by Linux TUN (RIL-029), Windows Wintun (RIL-033), mobile packetFlow
/// (RIL-043).
pub trait CapturePort: Send {
    /// Receive the next captured input; `Ok(None)` = the port is closed and has no
    /// more input. Implementations must not spin-block an engine thread -- the sync
    /// face returns an error with readiness semantics or is wrapped in async by the
    /// adapter.
    fn recv(&mut self) -> std::io::Result<Option<CapturedInput>>;
}

/// Opaque socket handle: interpreted by the adapter itself (Linux fd, Android protect
/// target, Windows socket, etc.). The contract layer must not carry fd semantics
/// (RIL-004 boundary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketHandle(pub(crate) u64);

impl SocketHandle {
    /// Construct a handle (the adapter maps from its own socket representation)
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Numeric view (for adapter implementation side only; diagnostic output does not
    /// interpret its meaning)
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Outbound bypass (RIL-004): mark the kernel's own outbound sockets (proxy dials,
/// DNS upstreams) as exempt from takeover to prevent self-loops. Linux uses the
/// SO_MARK escape table (linux.rs auto-bypass set), Android uses VpnService.protect --
/// the contract keeps only the minimal "mark a socket once" surface.
pub trait SocketBypass: Send {
    /// Mark this socket as bypassing takeover. Idempotent: repeated marks of the same
    /// handle have no side effects.
    fn bypass(&self, socket: SocketHandle) -> Result<()>;
}

/// Network events (RIL-004): minimal event surface for host network state changes.
/// Network-switch recovery semantics (RIL-031/046) are produced by each platform
/// adapter; the contract pins only the event kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEvent {
    /// Default route / egress interface changed (Wi-Fi <-> cellular, NIC switch)
    DefaultRouteChanged {
        /// New egress interface name (None = no default route)
        interface: Option<String>,
    },
    /// Network connectivity lost
    ConnectivityLost,
    /// Network connectivity restored
    ConnectivityRestored,
    /// System resolver changed (DNS server list changed)
    SystemDnsChanged,
}

/// Network event source (RIL-004).
pub trait NetworkEvents: Send {
    /// Receive the next event; `None` = the event stream is closed.
    fn recv(&mut self) -> Option<NetworkEvent>;
}

/// One system side effect (RIL-004 minimal model): idempotency key + adapter-owned
/// payload. The contract does not interpret the payload -- it only flows to the
/// platform implementation of [`RouteTransaction`] (nftables/WFP/routing table details
/// live there), never into rule evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemChange {
    /// Idempotency key: undo and reconciliation identify by it (e.g.
    /// `route:default:eth0`, `nft:rillane/0`)
    pub id: String,
    /// Adapter-owned payload (serialized spec of the change; opaque at the contract layer)
    pub payload: String,
}

impl SystemChange {
    /// Construct a system change
    pub fn new(id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            payload: payload.into(),
        }
    }
}

/// System side-effect transaction (RIL-004 minimal face; full plan/compensation and
/// persistence in RIL-018): prepare -> apply -> (optional) rollback. Semantics:
/// - prepare only registers prechecks; on failure the system is unchanged;
/// - if any apply step fails, automatically undo **this transaction's** applied
///   steps (compensation), never touching other instances'/transactions' changes;
/// - rollback undoes all applied changes of this transaction, idempotently
///   (repeated calls return `Ok(())`); rolling back an unapplied transaction is a no-op.
pub trait RouteTransaction: Send {
    /// Precheck and stage changes (system unchanged). Repeated prepare uses the last call.
    fn prepare(&mut self, changes: Vec<SystemChange>) -> Result<()>;

    /// Apply staged changes; on failure automatically compensate this transaction's
    /// applied steps and report the error.
    fn apply(&mut self) -> Result<()>;

    /// Explicitly undo all applied changes of this transaction (idempotent).
    fn rollback(&mut self) -> Result<()>;
}

/// In-memory reference implementation (for contract tests/adapter comparison): pins
/// the minimal transaction semantics, also proving the four traits are implementable
/// and mockable (part of the RIL-004 deliverable; the real Linux implementation belongs
/// to RIL-029/RIL-018).
#[derive(Debug, Default)]
pub struct InMemoryRouteTransaction {
    staged: Vec<SystemChange>,
    applied: Vec<SystemChange>,
    closed: bool,
}

impl InMemoryRouteTransaction {
    /// Changes applied by this transaction (test/reconciliation observation face)
    pub fn applied(&self) -> &[SystemChange] {
        &self.applied
    }
}

impl RouteTransaction for InMemoryRouteTransaction {
    fn prepare(&mut self, changes: Vec<SystemChange>) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction closed after rollback");
        }
        self.staged = changes;
        Ok(())
    }

    fn apply(&mut self) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction closed after rollback");
        }
        if self.applied.is_empty() && self.staged.is_empty() {
            return Ok(()); // no changes, no-op
        }
        // Reference implementation applies all in order; real implementations apply
        // step by step and compensate on failure
        self.applied = self.staged.clone();
        self.staged.clear();
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            return Ok(()); // idempotent: repeated rollback is a no-op
        }
        self.applied.clear();
        self.staged.clear();
        self.closed = true;
        Ok(())
    }
}

/// In-memory event source (for contract tests): emits events in order, then closes.
#[derive(Debug, Default)]
pub struct InMemoryNetworkEvents {
    queue: VecDeque<NetworkEvent>,
}

impl InMemoryNetworkEvents {
    /// Construct an in-memory event source
    pub fn new(events: Vec<NetworkEvent>) -> Self {
        Self {
            queue: events.into(),
        }
    }
}

impl NetworkEvents for InMemoryNetworkEvents {
    fn recv(&mut self) -> Option<NetworkEvent> {
        self.queue.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet_input() -> CapturedInput {
        CapturedInput::Packet(PacketInput {
            packet: vec![0x45, 0, 0, 0x14],
            meta: PacketMeta {
                src: "192.168.1.2".parse().unwrap(),
                dst: "1.1.1.1".parse().unwrap(),
                protocol: IpProtocol::Udp,
            },
        })
    }

    fn socket_input() -> CapturedInput {
        CapturedInput::Socket(SocketInput {
            transport: TransportProtocol::Tcp,
            local: "127.0.0.1:1200".parse().unwrap(),
            remote: "93.184.216.34:443".parse().unwrap(),
        })
    }

    #[test]
    fn packet_and_socket_inputs_modeled_separately() {
        // Acceptance: packet/socket inputs modeled separately -- exhaustive matching must handle both kinds
        fn describe(input: &CapturedInput) -> &'static str {
            match input {
                CapturedInput::Packet(p) => {
                    // Packet input carries whole packet bytes + IP metadata
                    assert!(!p.packet.is_empty());
                    "packet"
                }
                CapturedInput::Socket(s) => {
                    // Socket input carries the 5-tuple directly, no unpacking needed
                    assert_eq!(s.transport, TransportProtocol::Tcp);
                    "socket"
                }
            }
        }
        assert_eq!(describe(&packet_input()), "packet");
        assert_eq!(describe(&socket_input()), "socket");
        assert_ne!(packet_input(), socket_input());
    }

    #[test]
    fn capture_port_mock_yields_then_closes() -> std::io::Result<()> {
        struct MockPort {
            queue: VecDeque<CapturedInput>,
        }
        impl CapturePort for MockPort {
            fn recv(&mut self) -> std::io::Result<Option<CapturedInput>> {
                Ok(self.queue.pop_front())
            }
        }
        let mut port = MockPort {
            queue: VecDeque::from(vec![packet_input(), socket_input()]),
        };
        assert!(port.recv()?.is_some());
        assert!(port.recv()?.is_some());
        assert!(port.recv()?.is_none(), "closed port returns None");
        Ok(())
    }

    #[test]
    fn socket_handle_is_opaque_no_os_types() -> anyhow::Result<()> {
        // The handle is an opaque u64 -- not a RawFd, no platform structs
        let h = SocketHandle::new(42);
        assert_eq!(h.as_u64(), 42);
        struct MarkingBypass {
            marked: std::cell::RefCell<Vec<u64>>,
        }
        impl SocketBypass for MarkingBypass {
            fn bypass(&self, socket: SocketHandle) -> Result<()> {
                let mut marked = self.marked.borrow_mut();
                if !marked.contains(&socket.as_u64()) {
                    marked.push(socket.as_u64()); // idempotent
                }
                Ok(())
            }
        }
        let bypass = MarkingBypass {
            marked: std::cell::RefCell::new(vec![]),
        };
        bypass.bypass(h)?;
        bypass.bypass(h)?; // repeated mark has no side effect
        assert_eq!(*bypass.marked.borrow(), vec![42]);
        Ok(())
    }

    #[test]
    fn network_events_minimal_surface() {
        let mut events = InMemoryNetworkEvents::new(vec![
            NetworkEvent::DefaultRouteChanged {
                interface: Some("wlan0".into()),
            },
            NetworkEvent::ConnectivityLost,
            NetworkEvent::ConnectivityRestored,
            NetworkEvent::SystemDnsChanged,
        ]);
        assert_eq!(
            events.recv().unwrap(),
            NetworkEvent::DefaultRouteChanged {
                interface: Some("wlan0".into())
            }
        );
        assert_eq!(events.recv(), Some(NetworkEvent::ConnectivityLost));
        assert_eq!(events.recv(), Some(NetworkEvent::ConnectivityRestored));
        assert_eq!(events.recv(), Some(NetworkEvent::SystemDnsChanged));
        assert_eq!(events.recv(), None, "event stream closed");
    }

    #[test]
    fn route_transaction_minimal_semantics() -> anyhow::Result<()> {
        let mut tx = InMemoryRouteTransaction::default();
        // Rolling back without apply = no-op, and closes the transaction
        tx.rollback()?;
        // prepare/apply rejected after close
        assert!(tx.prepare(vec![SystemChange::new("r1", "spec")]).is_err());

        let mut tx = InMemoryRouteTransaction::default();
        tx.prepare(vec![
            SystemChange::new("route:default:tun0", "via 10.0.0.1"),
            SystemChange::new("nft:rillane/0", "udp dport 53 tproxy"),
        ])?;
        assert!(
            tx.applied().is_empty(),
            "prepare stage leaves the system unchanged"
        );
        tx.apply()?;
        assert_eq!(tx.applied().len(), 2);
        tx.rollback()?; // undo all
        assert!(tx.applied().is_empty());
        tx.rollback()?; // idempotent
        Ok(())
    }
}
