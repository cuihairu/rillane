//! `SessionLedger`: the single-writer entry for FlowSession
//! (udp-session-table.md §6). UDP semantic wrapper: packet-level accounting +
//! O7 degradation rule (a Failed session receiving a new packet returns to
//! Active, since UDP link failures are treated as degradable rather than
//! terminal).

use crate::udp::metrics::Dir;
use crate::{FailureType, FlowId, FlowSession, RouteDecision, SessionStatus, SessionUsage};
use std::sync::{Mutex, RwLock};

/// Session ledger: wraps [`FlowSession`] with single-writer semantics over a
/// short critical section inside the lock.
pub struct SessionLedger {
    session: RwLock<FlowSession>,
    /// Logical chain currently bound to this session (P0-2 wiring; None =
    /// direct / not attached)
    chain_id: Mutex<Option<String>>,
}

impl SessionLedger {
    /// FlowSession::new discards the target parameter, so build with a
    /// placeholder target
    pub fn create(id: FlowId) -> Self {
        let placeholder = crate::FlowTarget {
            host: String::new(),
            port: 0,
            proto: crate::TargetProto::Udp,
        };
        Self {
            session: RwLock::new(FlowSession::new(id, placeholder)),
            chain_id: Mutex::new(None),
        }
    }

    /// Packet accounting; also performs the O7 recovery
    /// (Initializing/Failed/Idle -> Active).
    pub fn on_packet(&self, dir: Dir, bytes: usize) {
        let mut s = self.session.write().unwrap();
        match dir {
            Dir::Up => s.usage.bytes_uploaded += bytes as u64,
            Dir::Down => s.usage.bytes_downloaded += bytes as u64,
        }
        s.usage.packets_count += 1;
        s.last_active = std::time::Instant::now();
        if matches!(
            s.status,
            SessionStatus::Initializing | SessionStatus::Failed | SessionStatus::Idle
        ) {
            s.status = SessionStatus::Active;
        }
    }

    /// Write back the route when a sticky decision is rebuilt (following
    /// FlowSession's route_history semantics)
    pub fn on_route_changed(&self, decision: &RouteDecision) {
        let mut s = self.session.write().unwrap();
        s.update_route(
            decision.all_nodes(),
            decision.reason.clone().unwrap_or_default(),
        );
    }

    /// Record the chain the session currently sits on (called by the table on
    /// decision changes)
    pub fn attach_chain(&self, chain_id: &str) {
        *self.chain_id.lock().unwrap() = Some(chain_id.to_string());
    }

    /// Link failure: if it involves this session, record a Route failure and
    /// return the failed-node list whose mappings need revoking; an unrelated
    /// chain returns None (the table then skips mapping revocation for this
    /// session).
    pub fn on_link_failure(&self, chain_id: &str, failed_nodes: &[String]) -> Option<Vec<String>> {
        let bound = self.chain_id.lock().unwrap().clone();
        match bound {
            Some(b) if b == chain_id => {
                self.on_error(FailureType::Route);
                Some(failed_nodes.to_vec())
            }
            // Sessions with no attached chain (direct) are outside the scope
            // of chain failures
            _ => None,
        }
    }

    /// Generic error accounting (called after send-failure/timeout classification)
    pub fn on_error(&self, failure_type: FailureType) {
        self.session.write().unwrap().record_failure(failure_type);
    }

    /// Usage readout (for table snapshot / `/flows` rendering)
    pub fn usage(&self) -> SessionUsage {
        self.session.read().unwrap().usage.clone()
    }

    pub fn status(&self) -> SessionStatus {
        self.session.read().unwrap().status.clone()
    }

    /// Current path (snapshot rendering; FlowSession::current_path passthrough)
    pub fn current_path(&self) -> Vec<String> {
        self.session.read().unwrap().current_path.clone()
    }
}
