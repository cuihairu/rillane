//! Local process identity contract (RIL-005): OwnerResolver, the
//! Known/Unknown/Unsupported three states, query deadlines and the unknown policy.
//! The three desktops (Windows/macOS/Linux) verify identity with PID + start
//! identity/connection key + executable path combined -- never cache PID alone; other
//! platforms are not required to provide PID (`OwnerResolution::Unsupported`) and must
//! not fabricate it.
//!
//! Hard boundaries (RIL-005 acceptance):
//! - first-packet queries run on a budget and deadline (`deadline`); timeout/insufficient
//!   permission returns `Unknown(reason)`, never waiting forever;
//! - `Unknown` != `Unsupported`: the former is "capable but not found this time", the
//!   latter is "the platform has no such capability at all" -- downstream must be able
//!   to distinguish them;
//! - failure must not silently go direct: `UnknownOwnerPolicy` is an explicit enum only
//!   (reject / named fallback group / user-explicit direct); no "implicit direct" variant
//!   exists; configs depending on process identity must declare one (enforced at the
//!   config face by RIL-015/016).
//!
//! The real Linux /proc implementation belongs to RIL-030; contract tests pin semantics
//! with the in-memory mock.

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use super::ports::TransportProtocol;

/// Connection key (RIL-005): locates one local flow for owner queries. The 4-tuple and
/// transport protocol together are unique; same-origin multiple connections (two
/// processes to one target) are distinguished by the local-side port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    /// Transport protocol
    pub transport: TransportProtocol,
    /// Local-side address (the local socket that initiated the connection)
    pub local: SocketAddr,
    /// Remote address (the flow's target)
    pub remote: SocketAddr,
}

impl ConnectionKey {
    /// Construct a connection key
    pub fn new(transport: TransportProtocol, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            transport,
            local,
            remote,
        }
    }
}

/// Process identity (RIL-005): PID + start identity combined -- PID reuse is guarded by
/// `started_at_unix_ms`, never trust PID alone. Name/path are modeled separately: a
/// Linux comm truncation (15 characters) must not masquerade as the full executable
/// name (`comm_truncated` honestly flagged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Process ID
    pub pid: u32,
    /// Process start time (Unix ms; PID-reuse guard. None = platform did not provide)
    pub started_at_unix_ms: Option<u64>,
    /// Full executable path (None = unavailable, no short-name masquerading)
    pub executable_path: Option<String>,
    /// Short name/comm (may be truncated)
    pub process_name: Option<String>,
    /// Whether the comm/short name was truncated by the platform
    pub comm_truncated: bool,
    /// User ID
    pub user_id: Option<u32>,
}

impl ProcessIdentity {
    /// Same-process decision (acceptance "PID start identity verifiable"): same PID
    /// **and** consistent start identity. When start time is missing on both sides,
    /// treat as "unverifiable" -- return false, no guessing: the caller must fall back
    /// per the Unknown policy. Path/user changes (exec, privilege escalation) do not
    /// change process identity; the caller compares those separately as needed.
    pub fn same_process(&self, other: &Self) -> bool {
        if self.pid != other.pid {
            return false;
        }
        match (self.started_at_unix_ms, other.started_at_unix_ms) {
            (Some(a), Some(b)) => a == b,
            // Missing start identity is unverifiable, not judged same (prefer re-query over misattribution)
            _ => false,
        }
    }
}

/// Unknown reason breakdown: capable but not found this time -- downstream can
/// diagnose/report each reason separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    /// Query deadline passed (budget scheme, no waiting forever)
    DeadlineExceeded,
    /// Insufficient permission (e.g. /proc read restricted, unauthorized)
    PermissionDenied,
    /// Connection does not exist (closed/not yet established/not a local connection)
    NotFound,
    /// First-packet budget exhausted (per-flow query count cap)
    BudgetExhausted,
}

/// Owner resolution result (RIL-005): three explicitly separated states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerResolution {
    /// Owner found: carries a verifiable identity (PID + start identity + path/user)
    Known(ProcessIdentity),
    /// Capable but not found this time: carries the reason (handled per the unknown policy)
    Unknown(UnknownReason),
    /// The platform has no local attribution capability at all (outside the three
    /// desktops): no PID provided and none fabricated
    Unsupported,
}

/// Platform local attribution capability (probed at config-validation time; the runtime
/// three states are carried by [`OwnerResolution`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerCapability {
    /// Local attribution supported (three desktops)
    Supported,
    /// This platform provides no local attribution (not mandatory; process-rule configs
    /// must handle it explicitly)
    NotAvailableOnPlatform,
}

/// Local owner resolver (RIL-005): resolves the local process identity of a flow by
/// connection key. `deadline` is an absolute cutoff -- implementations must return
/// before it, on timeout `Unknown(DeadlineExceeded)`; a platform without capability
/// returns `NotAvailableOnPlatform` from `capability()` and `Unsupported` from `resolve`.
pub trait OwnerResolver: Send + Sync {
    /// Capability declaration (config-validation time)
    fn capability(&self) -> OwnerCapability;

    /// Resolve the local owner of one connection
    fn resolve(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution;
}

/// Unknown policy (RIL-005): explicit behavior for process-identity-dependent rules when
/// identity is unavailable (`Unknown`/`Unsupported`). **No implicit-direct variant
/// exists** -- direct can only be user-declared (`ExplicitDirect`), acceptance "failure
/// must not silently go direct".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownOwnerPolicy {
    /// Reject (fail-safe): handle the flow as REJECT
    Reject,
    /// Fall back to an explicitly named policy group (never an anonymous/implicit target)
    FallbackGroup(String),
    /// User explicitly chose direct (diagnostics record it as an explicit decision,
    /// not confused with silent direct)
    ExplicitDirect,
}

impl UnknownOwnerPolicy {
    /// Explainable form of the policy (diagnostics/Explain; exhaustive match guarantees
    /// new variants are wired in)
    pub fn describe(&self) -> String {
        match self {
            UnknownOwnerPolicy::Reject => "identity unknown -> reject".to_string(),
            UnknownOwnerPolicy::FallbackGroup(group) => {
                format!("identity unknown -> fallback group {group}")
            }
            UnknownOwnerPolicy::ExplicitDirect => {
                "identity unknown -> explicit direct (user declared)".to_string()
            }
        }
    }
}

/// In-memory mock resolver (for contract tests): table lookup by connection key;
/// `fake_now` drives deadline decisions (no real sleeping); `capability()` is
/// configurable to cover the Unsupported path.
pub struct InMemoryOwnerResolver {
    known: HashMap<ConnectionKey, ProcessIdentity>,
    permission_denied: Vec<ConnectionKey>,
    capability: OwnerCapability,
    fake_now: Instant,
}

impl InMemoryOwnerResolver {
    /// Empty mock (Supported, no known identities)
    pub fn new() -> Self {
        Self {
            known: HashMap::new(),
            permission_denied: Vec::new(),
            capability: OwnerCapability::Supported,
            fake_now: Instant::now(),
        }
    }

    /// Register a known owner
    pub fn with_owner(mut self, key: ConnectionKey, identity: ProcessIdentity) -> Self {
        self.known.insert(key, identity);
        self
    }

    /// Mark a connection whose queries always return permission denied
    pub fn with_permission_denied(mut self, key: ConnectionKey) -> Self {
        self.permission_denied.push(key);
        self
    }

    /// Configure the platform capability
    pub fn with_capability(mut self, capability: OwnerCapability) -> Self {
        self.capability = capability;
        self
    }

    /// Advance the mock clock
    pub fn advance_now(&mut self, delta: Duration) {
        self.fake_now += delta;
    }
}

impl Default for InMemoryOwnerResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerResolver for InMemoryOwnerResolver {
    fn capability(&self) -> OwnerCapability {
        self.capability
    }

    fn resolve(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution {
        if self.capability == OwnerCapability::NotAvailableOnPlatform {
            // Platform has no capability: Unsupported, never fabricate identity
            return OwnerResolution::Unsupported;
        }
        if deadline <= self.fake_now {
            return OwnerResolution::Unknown(UnknownReason::DeadlineExceeded);
        }
        if self.permission_denied.contains(key) {
            return OwnerResolution::Unknown(UnknownReason::PermissionDenied);
        }
        match self.known.get(key) {
            Some(identity) => OwnerResolution::Known(identity.clone()),
            None => OwnerResolution::Unknown(UnknownReason::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(local_port: u16) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Tcp,
            format!("127.0.0.1:{local_port}").parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
        )
    }

    fn identity(pid: u32, started_at: Option<u64>) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            started_at_unix_ms: started_at,
            executable_path: Some(format!("/usr/bin/p{pid}")),
            process_name: Some(format!("p{pid}")),
            comm_truncated: false,
            user_id: Some(1000),
        }
    }

    #[test]
    fn pid_reuse_detected_by_start_identity() {
        // Acceptance: PID start identity/connection key verifiable -- same PID, different
        // start time = different process
        let a = identity(42, Some(1_700_000_000_000));
        let b = identity(42, Some(1_700_000_000_000));
        let reused = identity(42, Some(1_700_050_000_000));
        assert!(
            a.same_process(&b),
            "same PID + same start time = same process"
        );
        assert!(
            !a.same_process(&reused),
            "PID reuse must be caught by start identity, no misattribution"
        );
        // Missing start identity = unverifiable, no guessing
        let no_start = identity(42, None);
        assert!(!a.same_process(&no_start));

        // Connection key: two connections to the same target distinguished by local port
        assert_ne!(key(40000), key(40001));
        assert_eq!(key(40000), key(40000));
    }

    #[test]
    fn known_unknown_unsupported_are_three_distinct_states() {
        let resolver = InMemoryOwnerResolver::new().with_owner(key(40000), identity(7, Some(1)));
        let k = key(40000);

        // Known: identity verifiable (PID + start time + path/user complete)
        let known = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert!(matches!(known, OwnerResolution::Known(_)));
        let OwnerResolution::Known(id) = known else {
            unreachable!()
        };
        assert_eq!(id.pid, 7);
        assert_eq!(id.started_at_unix_ms, Some(1));

        // Unknown(NotFound): connection not in the table
        let missing = resolver.resolve(&key(40002), Instant::now() + Duration::from_secs(1));
        assert_eq!(missing, OwnerResolution::Unknown(UnknownReason::NotFound));

        // Unsupported: platform without capability != Unknown, no PID fabrication
        // (not mandatory outside the three desktops)
        let bare =
            InMemoryOwnerResolver::new().with_capability(OwnerCapability::NotAvailableOnPlatform);
        let unsupported = bare.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(unsupported, OwnerResolution::Unsupported);
        assert_ne!(
            unsupported,
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
        assert_eq!(bare.capability(), OwnerCapability::NotAvailableOnPlatform);
    }

    #[test]
    fn deadline_bounds_every_query() {
        // Deadline passed: immediately DeadlineExceeded, no waiting forever
        let mut resolver =
            InMemoryOwnerResolver::new().with_owner(key(40000), identity(7, Some(1)));
        let k = key(40000);
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            resolver.resolve(&k, deadline),
            OwnerResolution::Known(identity(7, Some(1)))
        );
        resolver.advance_now(Duration::from_secs(1));
        assert_eq!(
            resolver.resolve(&k, deadline),
            OwnerResolution::Unknown(UnknownReason::DeadlineExceeded),
            "queries past the deadline no longer succeed"
        );
    }

    #[test]
    fn permission_denied_is_unknown_not_silent_direct() {
        let resolver = InMemoryOwnerResolver::new().with_permission_denied(key(40000));
        let resolution = resolver.resolve(&key(40000), Instant::now() + Duration::from_secs(1));
        assert_eq!(
            resolution,
            OwnerResolution::Unknown(UnknownReason::PermissionDenied)
        );

        // Acceptance "failure must not silently go direct": policies exhaustively match, no
        // implicit-direct variant; direct can only be explicitly declared
        for policy in [
            UnknownOwnerPolicy::Reject,
            UnknownOwnerPolicy::FallbackGroup("game-default".into()),
            UnknownOwnerPolicy::ExplicitDirect,
        ] {
            let described = policy.describe();
            assert!(!described.is_empty());
            // Each variant gives an explicit destination; the "explicit direct" phrase
            // appears only in the user-declared variant
            assert_eq!(
                described.contains("explicit direct"),
                policy == UnknownOwnerPolicy::ExplicitDirect
            );
        }
    }
}
