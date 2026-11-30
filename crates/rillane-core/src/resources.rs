//! Capability declarations and pool resource types (RIL-100 / io-and-accounting.md §4).
//!
//! Two frozen boundaries:
//!
//! - **Single-source capability description**: [`assemble_backend`] is the
//!   sole authority for capability-table validation — the implementation's
//!   [`OutboundCapabilities`] (RIL-097) + transport stack (RIL-099) + reuse
//!   class (RIL-028) are merged and validated **once** here, producing
//!   [`AssembledBackend`]; importer/runtime/connector only consume the
//!   assembled result and do not scan config themselves to maintain a second
//!   support table. Static non-support is diagnosed at assembly
//!   (`resource.capability.*`), while dynamic failures are still reported by
//!   type at open time;
//! - **Pool resource kinds and lease keys**: prewarm consumption / exclusive
//!   target binding / multiplexed sessions are three lifetimes
//!   ([`PoolResourceKind`]); the lease key [`LeaseKey`] carries
//!   generation/node/target/credential/security config — different tenants,
//!   credentials, or generations are **structurally prevented from sharing
//!   leases**; [`LeaseGuard`] is the sole lifetime-owner handle — begin,
//!   consume, drain, cancel, and close each have an explicit owner, and illegal
//!   transitions are rejected with `resource.lease.invalid_state`. TLS session
//!   resumption and connection reuse are separated at the type level (the
//!   former is taken exclusively, the latter shared); secrets such as resumption
//!   tickets stay on the resource side, and the lease key carries only
//!   **labels**, never secrets.

use std::fmt;

use crate::outbound::OutboundCapabilities;
use crate::plan::EndpointRef;
use crate::pool::TransportReuse;
use crate::underlay::{TransportStack, STREAM_TRANSPORTS};

// ---------------------------------------------------------------------------
// Stable reason codes
// ---------------------------------------------------------------------------

/// Transport stack declares a carrier beyond the implementation's capability table (statically rejected at assembly)
pub const CODE_CAP_TRANSPORT: &str = "resource.capability.transport_unsupported";
/// Reuse-class declaration contradicts the capability table (statically rejected at assembly)
pub const CODE_CAP_REUSE: &str = "resource.capability.reuse_unsupported";
/// Datagram/stream capability contradicts the target binding declaration (statically rejected at assembly)
pub const CODE_CAP_SHAPE: &str = "resource.capability.shape_mismatch";
/// Heavy-dependency backend declares no feature gate (statically rejected at assembly — the build graph must be able to exclude it)
pub const CODE_CAP_FEATURE: &str = "resource.capability.feature_undeclared";
/// Invalid lease key (empty node/credential)
pub const CODE_KEY_INVALID: &str = "resource.lease_key.invalid";
/// Illegal lease lifecycle transition (no owner discipline)
pub const CODE_LEASE_STATE: &str = "resource.lease.invalid_state";

// ---------------------------------------------------------------------------
// Single-source capability assembly
// ---------------------------------------------------------------------------

/// Backend declaration: provided by the implementation and merged/validated
/// by the Factory here (io-and-accounting.md §4 "capabilities are provided by
/// the implementation and merged/validated by the Factory").
#[derive(Debug, Clone)]
pub struct BackendDeclaration {
    /// Backend name (stable diagnostic identity)
    pub name: &'static str,
    /// Capability table (RIL-097 static declaration — the sole source of the support table)
    pub capabilities: OutboundCapabilities,
    /// Transport stack (RIL-099 syntax already validated)
    pub transport_stack: TransportStack,
    /// Transport reuse class (RIL-028 semantics)
    pub reuse: TransportReuse,
    /// Feature gates for backend dependencies (heavy dependencies excluded by
    /// feature/crate; non-empty = this backend can be excluded from the build
    /// graph. Declaration-implementation consistency is checked at assembly)
    pub feature_gates: Vec<&'static str>,
}

/// Assembly result: the sole backend view after all consistency checks pass —
/// importer/runtime/connector consume the same copy instead of maintaining
/// their own support tables.
#[derive(Debug, Clone)]
pub struct AssembledBackend {
    name: &'static str,
    capabilities: OutboundCapabilities,
    transport_stack: TransportStack,
    reuse: TransportReuse,
    feature_gates: Vec<&'static str>,
}

impl AssembledBackend {
    /// Backend name
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Validated capability table (read-only)
    pub fn capabilities(&self) -> &OutboundCapabilities {
        &self.capabilities
    }

    /// Validated transport stack (read-only)
    pub fn transport_stack(&self) -> &TransportStack {
        &self.transport_stack
    }

    /// Reuse class
    pub fn reuse(&self) -> TransportReuse {
        self.reuse
    }

    /// Feature gates (build-graph exclusion surface)
    pub fn feature_gates(&self) -> &[&'static str] {
        &self.feature_gates
    }
}

/// Merge validation at assembly (io-and-accounting.md §4/§7):
///
/// - Every carrier in the stack must be in the capability table's
///   `transports` (the sole source of the support table — importers do not
///   grant extra allowances);
/// - Reuse class agrees with the capability table: multiplexing requires
///   `supports_multiplex`; TLS resumption requires `tls` in the stack and
///   **must not** also declare multiplexing (TLS session resumption and
///   connection reuse are managed separately — the former is taken
///   exclusively, the latter shared); a no-reuse class cannot claim prewarm
///   or multiplexing capability (no fabrication);
/// - Shape agrees: declaring datagram capability requires `datagram` and
///   `max_datagram_len` to be both true or both false (the limit is explicit);
/// - Non-empty `feature_gates` is a prerequisite for assembling a
///   heavy-dependency backend (the build graph must be able to exclude it —
///   "heavy dependencies are isolated by feature or a separate crate").
pub fn assemble_backend(decl: &BackendDeclaration) -> Result<AssembledBackend, ResourceError> {
    if decl.feature_gates.is_empty() {
        return Err(ResourceError::new(
            CODE_CAP_FEATURE,
            format!(
                "backend {} carries dependencies but declares no feature gate",
                decl.name
            ),
        ));
    }
    for layer in decl.transport_stack.layers() {
        if !decl.capabilities.transports.contains(layer) {
            return Err(ResourceError::new(
                CODE_CAP_TRANSPORT,
                format!(
                    "stack layer {layer} not in declared transports {:?}",
                    decl.capabilities.transports
                ),
            ));
        }
        if !STREAM_TRANSPORTS.contains(layer) {
            return Err(ResourceError::new(
                CODE_CAP_TRANSPORT,
                format!("stack layer {layer} is not a declared stream transport"),
            ));
        }
    }
    match decl.reuse {
        TransportReuse::Multiplexed => {
            if !decl.capabilities.supports_multiplex {
                return Err(ResourceError::new(
                    CODE_CAP_REUSE,
                    "multiplex reuse declared without supports_multiplex",
                ));
            }
        }
        TransportReuse::TlsResumption => {
            if !decl.transport_stack.layers().contains(&"tls") {
                return Err(ResourceError::new(
                    CODE_CAP_REUSE,
                    "tls resumption requires tls in the transport stack",
                ));
            }
            if decl.capabilities.supports_multiplex {
                return Err(ResourceError::new(
                    CODE_CAP_REUSE,
                    "tls resumption and multiplex reuse are distinct resources — declare one",
                ));
            }
        }
        TransportReuse::None => {
            if decl.capabilities.supports_multiplex || decl.capabilities.supports_prewarm {
                return Err(ResourceError::new(
                    CODE_CAP_REUSE,
                    "no-reuse backend cannot claim prewarm or multiplex capability",
                ));
            }
        }
    }
    if decl.capabilities.datagram != decl.capabilities.max_datagram_len.is_some() {
        return Err(ResourceError::new(
            CODE_CAP_SHAPE,
            "datagram capability and max_datagram_len must agree",
        ));
    }
    Ok(AssembledBackend {
        name: decl.name,
        capabilities: decl.capabilities.clone(),
        transport_stack: decl.transport_stack.clone(),
        reuse: decl.reuse,
        feature_gates: decl.feature_gates.clone(),
    })
}

// ---------------------------------------------------------------------------
// Pool resource kinds and lease keys
// ---------------------------------------------------------------------------

/// Three pool-resource states (io-and-accounting.md §4): different lifetimes,
/// never mixed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolResourceKind {
    /// Prewarmed connection: unused; **taken-then-consumed** (consumed
    /// resources do not return to the pool — one-shot)
    Prewarm,
    /// Exclusive bound-target channel: serves one session at a time;
    /// protocol determines whether it is reclaimable
    Exclusive {
        /// The bound target
        target: EndpointRef,
        /// Whether the protocol allows reclaim (a non-reclaimable resource
        /// is discarded on close, not returned to the pool)
        reclaimable: bool,
    },
    /// Multiplexable session: child streams share it (the child-stream cap
    /// lives in the pool limit, not fabricated inside the resource)
    Multiplexed,
}

impl PoolResourceKind {
    /// Machine-readable name
    pub fn as_str(&self) -> &'static str {
        match self {
            PoolResourceKind::Prewarm => "prewarm",
            PoolResourceKind::Exclusive { .. } => "exclusive",
            PoolResourceKind::Multiplexed => "multiplexed",
        }
    }
}

/// Lease key: the pool key carries **generation/node identity, target binding,
/// and relevant transport/security config** — different tenants/credentials/
/// generations are structurally prevented from sharing leases (any differing
/// field = a different resource). It carries only config labels and identity,
/// never secrets (secrets stay on the resource side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseKey {
    /// Generation (config and egress from the same generation — a cross-
    /// generation lease would mix in old config)
    pub generation: String,
    /// Node identity (non-empty)
    pub node: String,
    /// Target binding (may be empty for multiplexed sessions — child streams
    /// pick their own target)
    pub target: Option<EndpointRef>,
    /// Credential/tenant identity (non-empty — different credentials never share)
    pub credential: String,
    /// Transport/security config labels (e.g. `tls`/`tls-resume`/`ws`; order
    /// is irrelevant — semantically equal configs are the same key; internally
    /// kept sorted)
    pub security: Vec<&'static str>,
}

impl LeaseKey {
    /// Construct a lease key (empty node/credential rejected; security labels
    /// normalized by sorting — the same config written in a different order
    /// is the same key)
    pub fn new(
        generation: impl Into<String>,
        node: impl Into<String>,
        target: Option<EndpointRef>,
        credential: impl Into<String>,
        security: &[&'static str],
    ) -> Result<Self, ResourceError> {
        let generation = generation.into();
        let node = node.into();
        let credential = credential.into();
        if node.is_empty() {
            return Err(ResourceError::new(CODE_KEY_INVALID, "node id empty"));
        }
        if credential.is_empty() {
            return Err(ResourceError::new(CODE_KEY_INVALID, "credential id empty"));
        }
        if generation.is_empty() {
            return Err(ResourceError::new(CODE_KEY_INVALID, "generation empty"));
        }
        let mut tags = security.to_vec();
        tags.sort_unstable();
        tags.dedup();
        Ok(Self {
            generation,
            node,
            target,
            credential,
            security: tags,
        })
    }
}

/// Resource lifecycle error (stable code + sanitized detail)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceError {
    /// Stable reason code
    pub code: &'static str,
    /// Sanitized detail
    pub detail: String,
}

impl ResourceError {
    /// Construct an error
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ResourceError {}

/// Lease lifecycle states: every transition has a unique owner action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseState {
    /// In use (the only state from which transitions may start)
    InUse,
    /// Consumed (Prewarm taken once — terminal, not returned to the pool)
    Consumed,
    /// Draining (owner-initiated — no new child streams/leases, existing ones
    /// wind down)
    Draining {
        /// Sanitized reason
        reason: String,
    },
    /// Cancelled (owner abandoned — existing resources are discarded)
    Cancelled {
        /// Sanitized reason
        reason: String,
    },
    /// Closed (resource handed back to the caller to close — terminal)
    Closed,
}

/// Lease guard: the **sole** lifetime-owner handle. Each step — begin
/// (construct) → use → consume/drain/cancel → close — can only be driven by
/// the holder; illegal transitions are explicitly rejected (never silent,
/// never a double close).
#[derive(Debug)]
pub struct LeaseGuard {
    key: LeaseKey,
    kind: PoolResourceKind,
    state: LeaseState,
}

impl LeaseGuard {
    /// Begin a lease (the owner at begin is the constructor — the pool
    /// constructs it when leasing out)
    pub fn begin(key: LeaseKey, kind: PoolResourceKind) -> Self {
        Self {
            key,
            kind,
            state: LeaseState::InUse,
        }
    }

    /// Lease key (read-only)
    pub fn key(&self) -> &LeaseKey {
        &self.key
    }

    /// Resource kind
    pub fn kind(&self) -> &PoolResourceKind {
        &self.kind
    }

    /// Current state (read-only)
    pub fn state(&self) -> &LeaseState {
        &self.state
    }

    /// Take a prewarmed resource, consuming it (Prewarm only; one-shot —
    /// terminal, not returned to the pool)
    pub fn consume(mut self) -> Result<LeaseKey, ResourceError> {
        if self.kind != PoolResourceKind::Prewarm || self.state != LeaseState::InUse {
            return Err(ResourceError::new(
                CODE_LEASE_STATE,
                format!(
                    "consume requires in-use prewarm, got {} / {}",
                    self.kind.as_str(),
                    self.state_name()
                ),
            ));
        }
        self.state = LeaseState::Consumed;
        Ok(self.key)
    }

    /// Owner starts draining (InUse → Draining; still closable after drain)
    pub fn drain(mut self, reason: impl Into<String>) -> Result<Self, ResourceError> {
        if self.state != LeaseState::InUse {
            return Err(ResourceError::new(
                CODE_LEASE_STATE,
                format!("drain requires in-use, got {}", self.state_name()),
            ));
        }
        self.state = LeaseState::Draining {
            reason: reason.into(),
        };
        Ok(self)
    }

    /// Owner cancels (InUse/Draining → Cancelled; cancelled resources are
    /// discarded, not returned to the pool)
    pub fn cancel(mut self, reason: impl Into<String>) -> Result<Self, ResourceError> {
        if !matches!(self.state, LeaseState::InUse | LeaseState::Draining { .. }) {
            return Err(ResourceError::new(
                CODE_LEASE_STATE,
                format!(
                    "cancel requires in-use or draining, got {}",
                    self.state_name()
                ),
            ));
        }
        self.state = LeaseState::Cancelled {
            reason: reason.into(),
        };
        Ok(self)
    }

    /// Close (terminal; Draining/Cancelled/InUse can all close — the sole
    /// exit; double close is rejected)
    pub fn close(mut self) -> Result<LeaseKey, ResourceError> {
        if self.state == LeaseState::Closed {
            return Err(ResourceError::new(CODE_LEASE_STATE, "already closed"));
        }
        self.state = LeaseState::Closed;
        Ok(self.key)
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            LeaseState::InUse => "in_use",
            LeaseState::Consumed => "consumed",
            LeaseState::Draining { .. } => "draining",
            LeaseState::Cancelled { .. } => "cancelled",
            LeaseState::Closed => "closed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundCapabilities;
    use crate::pool::TransportReuse;
    use crate::underlay::TransportStack;

    fn backend(
        name: &'static str,
        transports: &[&'static str],
        stack: &[&'static str],
        reuse: TransportReuse,
        gates: &[&'static str],
    ) -> BackendDeclaration {
        BackendDeclaration {
            name,
            capabilities: OutboundCapabilities {
                stream: true,
                transports: transports.to_vec(),
                supports_multiplex: reuse == TransportReuse::Multiplexed,
                supports_prewarm: reuse != TransportReuse::None,
                ..Default::default()
            },
            transport_stack: TransportStack::build(stack).expect("valid stack"),
            reuse,
            feature_gates: gates.to_vec(),
        }
    }

    /// Single-source capability assembly: valid declarations pass; stack
    /// layers beyond the capability table / reuse-class contradictions /
    /// missing feature gates are each statically rejected (the support table
    /// is the sole source — importers grant no extra allowances)
    #[test]
    fn assembly_is_single_source_of_truth() {
        let ok = backend(
            "vless-ws-tls",
            &["tls", "ws"],
            &["tls", "ws"],
            TransportReuse::TlsResumption,
            &["rustls"],
        );
        let assembled = assemble_backend(&ok).expect("valid assembly");
        assert_eq!(assembled.name(), "vless-ws-tls");
        assert_eq!(assembled.transport_stack().layers(), &["tls", "ws"]);
        assert_eq!(assembled.reuse(), TransportReuse::TlsResumption);
        assert_eq!(assembled.feature_gates(), &["rustls"]);

        // The stack declares a carrier beyond the capability table — rejected at assembly (zero dial surface)
        let over = backend(
            "over-claims",
            &["tls"],
            &["tls", "ws"],
            TransportReuse::TlsResumption,
            &["rustls"],
        );
        let err = assemble_backend(&over).unwrap_err();
        assert_eq!(err.code, CODE_CAP_TRANSPORT);
        assert!(err.detail.contains("ws"));

        // Multiplexing not declared
        let mux = backend(
            "mux",
            &["tls"],
            &["tls"],
            TransportReuse::Multiplexed,
            &["h2"],
        );
        let mut mux = mux;
        mux.capabilities.supports_multiplex = false;
        assert_eq!(assemble_backend(&mux).unwrap_err().code, CODE_CAP_REUSE);

        // TLS resumption but no tls in the stack
        let no_tls = backend(
            "no-tls",
            &["ws"],
            &["ws"],
            TransportReuse::TlsResumption,
            &["rustls"],
        );
        assert_eq!(assemble_backend(&no_tls).unwrap_err().code, CODE_CAP_REUSE);

        // TLS resumption and multiplexing are mutually exclusive (the two resources are not mixed)
        let both = backend(
            "both",
            &["tls"],
            &["tls"],
            TransportReuse::TlsResumption,
            &["rustls"],
        );
        let mut both = both;
        both.capabilities.supports_multiplex = true;
        assert_eq!(assemble_backend(&both).unwrap_err().code, CODE_CAP_REUSE);

        // No reuse class yet claims prewarm/multiplex capability (no fabrication)
        let mut fake = backend("fake", &[], &[], TransportReuse::None, &["x"]);
        fake.capabilities.supports_prewarm = true;
        assert_eq!(assemble_backend(&fake).unwrap_err().code, CODE_CAP_REUSE);
        let mut fake2 = backend("fake2", &[], &[], TransportReuse::None, &["x"]);
        fake2.capabilities.supports_multiplex = true;
        assert_eq!(assemble_backend(&fake2).unwrap_err().code, CODE_CAP_REUSE);

        // Heavy dependency without a declared feature gate
        let ungated = backend(
            "ungated",
            &["tls"],
            &["tls"],
            TransportReuse::TlsResumption,
            &[],
        );
        assert_eq!(
            assemble_backend(&ungated).unwrap_err().code,
            CODE_CAP_FEATURE
        );
    }

    /// Datagram capability and message limit must be both true or both false
    #[test]
    fn datagram_shape_must_agree() {
        let mut decl = backend(
            "udp",
            &["tls"],
            &["tls"],
            TransportReuse::TlsResumption,
            &["rustls"],
        );
        decl.capabilities.datagram = true;
        decl.capabilities.max_datagram_len = None;
        assert_eq!(assemble_backend(&decl).unwrap_err().code, CODE_CAP_SHAPE);

        decl.capabilities.datagram = false;
        decl.capabilities.max_datagram_len = Some(1500);
        assert_eq!(assemble_backend(&decl).unwrap_err().code, CODE_CAP_SHAPE);
    }

    /// Lease-key isolation: any differing field means a different key —
    /// generation/credential/target/security config structurally never share;
    /// security label order is irrelevant; empty node/credential rejected
    #[test]
    fn lease_keys_isolate_identity() {
        let base = LeaseKey::new(
            "g1",
            "node-a",
            Some(EndpointRef::new("1.2.3.4", 443)),
            "tenant-1",
            &["tls", "ws"],
        )
        .expect("valid key");
        let same = LeaseKey::new(
            "g1",
            "node-a",
            Some(EndpointRef::new("1.2.3.4", 443)),
            "tenant-1",
            &["ws", "tls"],
        )
        .expect("valid key");
        assert_eq!(base, same, "security label order is irrelevant");

        let gen2 = LeaseKey::new(
            "g2",
            "node-a",
            base.target.clone(),
            "tenant-1",
            &["tls", "ws"],
        )
        .expect("valid key");
        let cred2 = LeaseKey::new(
            "g1",
            "node-a",
            base.target.clone(),
            "tenant-2",
            &["tls", "ws"],
        )
        .expect("valid key");
        let node2 = LeaseKey::new(
            "g1",
            "node-b",
            base.target.clone(),
            "tenant-1",
            &["tls", "ws"],
        )
        .expect("valid key");
        let target2 = LeaseKey::new(
            "g1",
            "node-a",
            Some(EndpointRef::new("5.6.7.8", 443)),
            "tenant-1",
            &["tls", "ws"],
        )
        .expect("valid key");
        let sec2 = LeaseKey::new("g1", "node-a", base.target.clone(), "tenant-1", &["tls"])
            .expect("valid key");
        assert_ne!(base, gen2, "generations never share");
        assert_ne!(base, cred2, "credentials never share");
        assert_ne!(base, node2, "nodes never share");
        assert_ne!(base, target2, "targets never share");
        assert_ne!(base, sec2, "security configs never share");

        assert!(LeaseKey::new("g1", "", None, "t", &[]).is_err());
        assert!(LeaseKey::new("g1", "n", None, "", &[]).is_err());
        assert_eq!(
            LeaseKey::new("g1", "", None, "t", &[]).unwrap_err().code,
            CODE_KEY_INVALID
        );
    }

    /// Lifecycle owner discipline: prewarm is taken once; drain/cancel/close
    /// each have a unique exit; illegal transitions explicitly rejected
    #[test]
    fn lease_lifecycle_has_owners() {
        let key = LeaseKey::new("g1", "n", None, "t", &[]).expect("key");
        // Prewarm taken-then-consumed (one-shot — terminal)
        let prewarm = LeaseGuard::begin(key.clone(), PoolResourceKind::Prewarm);
        let consumed = prewarm.consume().expect("take");
        assert_eq!(consumed, key);
        // Exclusive bound target: drain → close
        let exclusive = LeaseGuard::begin(
            key.clone(),
            PoolResourceKind::Exclusive {
                target: EndpointRef::new("1.2.3.4", 443),
                reclaimable: true,
            },
        );
        let drained = exclusive.drain("generation rotated").expect("drain");
        assert_eq!(
            drained.state(),
            &LeaseState::Draining {
                reason: "generation rotated".to_string()
            }
        );
        let closed = drained.close().expect("close");
        assert_eq!(closed, key);
        // Cancel path: InUse → Cancelled → close
        let cancelled = LeaseGuard::begin(key.clone(), PoolResourceKind::Multiplexed)
            .cancel("pool shutdown")
            .expect("cancel");
        assert_eq!(
            cancelled.state(),
            &LeaseState::Cancelled {
                reason: "pool shutdown".to_string()
            }
        );
        assert!(cancelled.close().is_ok());
        // Illegal transitions explicitly rejected (never silent): exclusive
        // resources cannot be "taken-then-consumed"
        let exclusive2 = LeaseGuard::begin(
            key.clone(),
            PoolResourceKind::Exclusive {
                target: EndpointRef::new("1.2.3.4", 443),
                reclaimable: false,
            },
        );
        let err = exclusive2.consume().unwrap_err();
        assert_eq!(err.code, CODE_LEASE_STATE);
        assert!(err.detail.contains("exclusive"));
        // Close semantics: guards are consumed by value — a double close is
        // structurally impossible (single owner); closing an unconsumed
        // prewarm first is legal (the pool reclaiming a prewarm is also an
        // owner action)
        let pre2 = LeaseGuard::begin(key.clone(), PoolResourceKind::Prewarm);
        let closed_key = pre2
            .close()
            .expect("closing an unconsumed prewarm first is legal");
        assert_eq!(closed_key, key);
    }
}
