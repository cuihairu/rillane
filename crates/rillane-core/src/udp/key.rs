//! Sticky keys: process > authenticated user + 5-tuple > 5-tuple
//! (udp-session-table.md §3).

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// UDP session sticky key. All fields take part in `Hash`/`Eq` — a dimension
/// that is present always distinguishes ("two games on one machine = two
/// sessions").
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UdpSessionKey {
    /// 5-tuple baseline: inbound client datagram source address (always present)
    pub client: SocketAddr,
    /// socks5 authenticated username (None when unauthenticated; the
    /// post-NAT multi-client degradation case is design O1)
    pub user: Option<String>,
    /// Process identity (P1 TUN injection; always None in the P0 phase)
    pub process: Option<ProcessIdentity>,
}

impl UdpSessionKey {
    pub fn new(client: SocketAddr) -> Self {
        Self {
            client,
            user: None,
            process: None,
        }
    }

    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user.map(|u| u.to_lowercase());
        self
    }

    pub fn with_process(mut self, process: Option<ProcessIdentity>) -> Self {
        self.process = process;
        self
    }
}

/// Process identity (filled in the P1 TUN phase; `name` allows merging
/// sessions across pids).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
}
