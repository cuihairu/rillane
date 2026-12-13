use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub mod budgets;
// Single cooperative cancellation token shared by the outbound open path and
// the probe job orchestration (was duplicated in `outbound` and `probe`).
pub mod cancel;
pub mod drain;
pub mod executor;
pub mod fake_ip;
pub mod hosts;
pub mod inbound;
pub mod meter;
pub mod net_mark;
pub mod observer;
pub mod outbound;
pub mod performance;
pub mod plan;
pub mod pool;
pub mod probe;
pub mod quality;
pub mod resources;
pub mod schedule;
pub mod scoring;
pub mod session;
pub mod session_trace;
// Streaming availability and region-detection decision plane (RIL-145 code):
// result classification (HTTP 200 does not mean playback) / TTL caching / job
// quota cancellation / automatic group-switch hysteresis -- an OS-free decision
// layer; the egress dial-probe executor (EgressConnector dial-measurement form,
// same chain as the RIL-059 named gap) and real-service verification are
// deferred to later batches
pub mod streaming;
pub mod trace_svg;
pub mod udp;
pub mod underlay;
// Keep the existing engine-facing paths for traffic records, queries,
// redaction, and the shared REST/FFI JSON format.
pub use rillane_traffic::{collector, query, redact, trace, trace_json};

pub use budgets::{
    BudgetKind, BudgetLimits, BudgetRejection, BudgetUsage, Budgets, ControlPermit, DialPermit,
    MappingPermit, QueueReservation, SessionPermit, CODE_BUDGET_CONTROL, CODE_BUDGET_DIALING,
    CODE_BUDGET_QUEUE_SESSION, CODE_BUDGET_QUEUE_TOTAL, CODE_BUDGET_SESSIONS,
    CODE_BUDGET_SESSION_SCOPE, CODE_BUDGET_UDP_MAPPING,
};
pub use drain::{
    DrainController, DrainError, DrainReason, ReclaimRecord, RevokeOutcome, SessionFlowState,
    CODE_AUTHORITY_MISSING,
};
pub use executor::{
    AttemptOutcome, AttemptRecord, ChannelFailure, EstablishedAssociationChannel,
    EstablishedChannel, EstablishedSession, FallbackCatalog, LedgerEntry, PlanExecError,
    SessionExecutor, SessionLedger, CODE_ENDPOINT_INVALID, CODE_GENERATION_MISMATCH,
    CODE_NODE_UNKNOWN,
};
pub use inbound::{
    AcceptInfo, AssociationResponder, ClientChannel, ControlLink, DatagramIngress, InboundAcceptor,
    InboundError, InboundFactory, InboundResponder, InboundSpec, InboundStage, IngressOrigin,
    PendingAssociation, PendingIngress, PendingStream, RejectCause, SourceKey, CODE_INBOUND_AUTH,
    CODE_INBOUND_CANCELLED, CODE_INBOUND_HANDSHAKE, CODE_INBOUND_REJECTED,
    CODE_INBOUND_REPLY_FAILED, CODE_INBOUND_RESPONDER_CONSUMED, CODE_INBOUND_SOURCE_INVALID,
    CODE_INBOUND_UNSUPPORTED,
};
pub use meter::{
    AttributionView, OriginLedger, SessionMeter, SessionTotals, TrafficDirection, TrafficOrigin,
    CODE_METER_ATTEMPT, CODE_METER_CARRIER, CODE_METER_SESSION, MAX_TRACKED_ATTEMPTS,
};
pub use observer::{
    MetricKey, ObserverStats, ObserverView, SessionObserver, SessionStage, StageEvent, StageResult,
    CODE_OBSERVER_EVENT, OBSERVER_RING_DEFAULT,
};
pub use outbound::{
    CancelToken, DatagramIo, DatagramOutbound, EvidenceKind, OpenContext, OpenError, OpenStage,
    OpenedAssociation, OpenedStream, OutboundCapabilities, StreamIo, StreamOutbound, TargetBinding,
    CODE_OPEN_CANCELLED, CODE_OPEN_HANDSHAKE, CODE_OPEN_POOL_EXHAUSTED, CODE_OPEN_REFUSED,
    CODE_OPEN_TIMEOUT, CODE_OPEN_UNSUPPORTED,
};
pub use plan::{
    DecisionSnapshot, EndpointRef, ExecutionOutcome, FlowAssociation, GenerationRef,
    MetadataOrigin, ObjectRef, Provenanced, RoutePlan, SessionPin,
};
pub use pool::{
    Acquire, ConnPool, EvictionReason, PoolError, PoolLimits, PoolStats, PooledConn, RecycledConn,
    TransportReuse, WarmDecision, CODE_POOL_CAPACITY_NODE, CODE_POOL_CAPACITY_TOTAL,
    CODE_POOL_LIMITS_INVALID, CODE_POOL_UNSUPPORTED,
};
pub use probe::{
    JobSnapshot, ProbeError, ProbeExecError, ProbeExecutor, ProbeLimits, ProbeOutcome,
    ProbeService, ProbeTarget, TargetScope, CODE_PROBE_BUDGET_EXHAUSTED, CODE_PROBE_CANCELLED,
    CODE_PROBE_CANCEL_REQUESTED, CODE_PROBE_EXEC_FAILED, CODE_PROBE_JOB_UNKNOWN,
    CODE_PROBE_TARGET_OUT_OF_SCOPE, CODE_PROBE_TIMEOUT, CODE_PROBE_UNSUPPORTED,
    JOB_STATE_CANCELLED, JOB_STATE_COMPLETED, JOB_STATE_FAILED, JOB_STATE_QUEUED,
    JOB_STATE_RUNNING, JOB_STATE_TIMED_OUT,
};
pub use quality::{
    QualityMetric, QualitySample, QualitySampleError, SampleSource, SampleStatus, SampleValue,
    CODE_QUALITY_EXPIRED, CODE_QUALITY_PEER_MISSING, CODE_QUALITY_UNKNOWN,
};
pub use resources::{
    assemble_backend, AssembledBackend, BackendDeclaration, LeaseGuard, LeaseKey, LeaseState,
    PoolResourceKind, ResourceError, CODE_CAP_FEATURE, CODE_CAP_REUSE, CODE_CAP_SHAPE,
    CODE_CAP_TRANSPORT, CODE_KEY_INVALID, CODE_LEASE_STATE,
};
pub use schedule::{
    FairScheduler, Grant, ScheduleError, ScheduleShape, TrafficClass, CODE_EMPTY_REQUEST,
    CODE_SHAPE_INVALID,
};
pub use scoring::{
    MetricContribution, MetricRefs, ObjectiveWeights, ScenarioProfile, ScenarioScorer, ScoreError,
    ScoreInputs, ScoreReport, SloSpec, SloUnknownReason, SloVerdict, StayReason, SwitchDecision,
    CODE_PROFILE_INVALID, CODE_WEIGHTS_INVALID,
};
pub use session::{
    run_association_session, run_stream_session, DatagramForwardReport, DatagramPumpStats,
    SessionRunError, StreamForwardReport, StreamPumpStats, TransferDirection, CANCEL_POLL_MS,
    CHUNK, CODE_SESSION_CANCELLED, CODE_SESSION_TRANSFER,
};
pub use session_trace::{
    evidence_from_str, SessionTracer, CODE_ASSOCIATION_CLOSED, CODE_ASSOCIATION_MAPPED,
    CODE_ASSOCIATION_RECLAIMED, CODE_ATTEMPT_DIALED, CODE_EGRESS_ESTABLISHED, CODE_REPLY_FAILED,
    CODE_STREAM_CLOSED, CODE_STREAM_FAILED, CODE_TRACE_PLAN, CODE_TRACE_RULE, CODE_TRACE_TAKEOVER,
    CODE_TRANSFER_FIRST_DOWN, CODE_TRANSFER_FIRST_UP,
};
pub use underlay::{
    check_bypass_compat, check_dial_target, wrap_chain, BypassCapability, BypassOutcome,
    BypassPolicy, CompositionError, DialOutcome, DialTarget, PlatformBypass, RawSocketHandle,
    StreamTransport, TransportClass, TransportStack, UnderlayDialer, CODE_BYPASS_UNINJECTABLE,
    CODE_DIAL_TARGET, CODE_STACK_DUP, CODE_STACK_NATIVE, CODE_STACK_ORDER, CODE_STACK_UNKNOWN,
    CODE_STACK_UNREGISTERED, NATIVE_TRANSPORTS, STREAM_TRANSPORTS,
};

/// Trait object safe IO stream with AsyncRead/AsyncWrite combined.
pub trait IoStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Boxed bidirectional IO stream used by inbound/outbound handlers.
pub type BoxedIo = Box<dyn IoStream>;

/// Constant-time equality for byte slices (defense-in-depth).
///
/// Compares all bytes regardless of length mismatch, accumulating differences
/// in a single accumulator. Returns false if lengths differ. This mitigates
/// timing side-channel leaks in authentication code paths where an attacker
/// might attempt to measure comparison time to recover credentials.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // Still perform a comparison over the longer slice to reduce
        // length-based timing signals (not perfect, but better than early return).
        let longer = if a.len() > b.len() { a } else { b };
        let mut acc = 0u8;
        for &byte in longer.iter() {
            acc |= byte;
        }
        std::hint::black_box(acc);
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

/// Runtime identity of one admitted flow: a random UUID minted when the flow
/// enters the engine and carried by [`Flow`] through routing, attempts, and
/// egress.
///
/// `Copy` and cheap to hash, so it can be stamped on every record without
/// allocation. Not to be confused with
/// [`crate::trace::TraceFlowId`], which is the *query key* the trace face is
/// indexed by (a non-empty string, and not necessarily a UUID — a caller may
/// look a trace up by whatever id it was recorded under).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowId(Uuid);

impl Default for FlowId {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetProto {
    Tcp,
    Udp,
    Quic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowTarget {
    pub host: String,
    pub port: u16,
    pub proto: TargetProto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowMetadata {
    pub tags: Vec<String>,
    pub annotations: BTreeMap<String, String>,
}

pub struct Flow {
    pub id: FlowId,
    pub target: FlowTarget,
    pub io: BoxedIo,
    pub metadata: FlowMetadata,
}

impl fmt::Debug for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flow")
            .field("id", &self.id)
            .field("target", &self.target)
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Flow {
    pub fn context(&self) -> FlowContext {
        FlowContext {
            id: self.id,
            target: self.target.clone(),
            metadata: self.metadata.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FlowContext {
    pub id: FlowId,
    pub target: FlowTarget,
    pub metadata: FlowMetadata,
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    /// Route path, including the logical group and final node
    pub path: RoutePath,
    /// Reason for the route selection
    pub reason: Option<String>,
    /// Route type
    pub route_type: RouteType,
}

#[derive(Debug, Clone)]
pub enum RoutePath {
    /// Direct routing to a single node
    Direct { node: String },
    /// Routing through a group selection
    ThroughGroup {
        group: String,
        selected_node: String,
        intermediate_nodes: Vec<String>,
    },
    /// Multi-hop route chain
    Chain { hops: Vec<RouteHop> },
}

#[derive(Debug, Clone)]
pub struct RouteHop {
    pub node: String,
    pub hop_type: HopType,
}

#[derive(Debug, Clone)]
pub enum HopType {
    /// Ingress node
    Ingress,
    /// Relay node
    Relay,
    /// Egress node
    Egress,
    /// Intermediate processing node
    Process,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteType {
    /// Standard routing
    Standard,
    /// Collaborative routing
    Collaborative,
    /// Gaming acceleration routing
    Gaming,
    /// Fallback routing
    Fallback,
}

impl RouteDecision {
    pub fn direct(node: String) -> Self {
        Self {
            path: RoutePath::Direct { node },
            reason: None,
            route_type: RouteType::Standard,
        }
    }

    pub fn through_group(
        group: String,
        selected_node: String,
        intermediate_nodes: Vec<String>,
    ) -> Self {
        Self {
            path: RoutePath::ThroughGroup {
                group,
                selected_node,
                intermediate_nodes,
            },
            reason: None,
            route_type: RouteType::Standard,
        }
    }

    pub fn chain(hops: Vec<RouteHop>) -> Self {
        Self {
            path: RoutePath::Chain { hops },
            reason: None,
            route_type: RouteType::Collaborative,
        }
    }

    /// Get the final target node
    pub fn final_node(&self) -> String {
        match &self.path {
            RoutePath::Direct { node } => node.clone(),
            RoutePath::ThroughGroup { selected_node, .. } => selected_node.clone(),
            RoutePath::Chain { hops } => hops.last().map(|h| h.node.clone()).unwrap_or_default(),
        }
    }

    /// Get all nodes traversed (in order)
    pub fn all_nodes(&self) -> Vec<String> {
        match &self.path {
            RoutePath::Direct { node } => vec![node.clone()],
            RoutePath::ThroughGroup {
                selected_node: _selected_node,
                intermediate_nodes,
                ..
            } => {
                let mut nodes = intermediate_nodes.clone();
                nodes.push(_selected_node.clone());
                nodes
            }
            RoutePath::Chain { hops } => hops.iter().map(|h| h.node.clone()).collect(),
        }
    }

    /// Path length (hop count)
    pub fn hop_count(&self) -> usize {
        match &self.path {
            RoutePath::Direct { .. } => 1,
            RoutePath::ThroughGroup {
                selected_node: _,
                intermediate_nodes,
                ..
            } => intermediate_nodes.len() + 1,
            RoutePath::Chain { hops } => hops.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FlowReport {
    pub upstream: u64,
    pub downstream: u64,
}

#[async_trait]
pub trait FlowRouter: Send + Sync {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision>;
}

#[async_trait]
pub trait FlowOutput: Send + Sync {
    async fn forward(&self, decision: RouteDecision, flow: Flow) -> Result<FlowReport>;
}

/// Perform one HTTP probe against the target through an egress (G1-9 url-test
/// live measurement data source).
///
/// Builds a duplex stream as the ingress side and sets the probe target as
/// Flow.target, walking the existing forward path (the same pipe as real
/// traffic) and issuing a HEAD request; any response byte received counts as
/// healthy, with RTT = time from probe start to the first byte. After probing,
/// the write half is shut down (forward finishes naturally in its own task).
///
/// timeout covers the whole connection + protocol handshake + request round
/// trip; timeout / missing egress / forwarding failure all return Err.
pub async fn probe_via_output(
    output: Arc<dyn FlowOutput>,
    node: &str,
    host: &str,
    port: u16,
    path: &str,
    timeout: Duration,
) -> Result<u64, String> {
    let (mut client, server) = tokio::io::duplex(16 * 1024);
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let flow = Flow {
        id: FlowId::default(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(server),
        metadata: FlowMetadata::default(),
    };
    let decision = RouteDecision {
        path: RoutePath::Direct {
            node: node.to_string(),
        },
        reason: Some("url-test probe".to_string()),
        route_type: RouteType::Standard,
    };
    let forward = tokio::spawn(async move { output.forward(decision, flow).await });

    let fut = async {
        let req = format!(
            "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rillane-urltest/1\r\nConnection: close\r\n\r\n"
        );
        client
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("probe request write failed: {e}"))?;
        let mut first = [0u8; 1];
        client
            .read_exact(&mut first)
            .await
            .map_err(|e| format!("probe response read failed: {e}"))?;
        Ok::<(), String>(())
    };
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(timeout, fut).await;
    let _ = client.shutdown().await;
    // The forward task finishes naturally: after the probe's write shutdown, the
    // connector side exits on EOF; it does not block the probe return
    tokio::spawn(async move {
        let _ = forward.await;
    });
    match outcome {
        Err(_) => Err(format!(
            "probe {node} → {host}:{port} timed out ({timeout:?})"
        )),
        Ok(Err(e)) => Err(format!("probe {node} → {host}:{port} failed: {e}")),
        Ok(Ok(())) => Ok(started.elapsed().as_millis() as u64),
    }
}

#[async_trait]
pub trait FlowMiddleware: Send + Sync {
    fn name(&self) -> &'static str;
    async fn handle(&self, flow: Flow) -> Result<Flow>;
}

/// Static middleware pipeline (obfuscation-middleware.md §1.2, C1 closed): an
/// immutable chain ordered at build time and read-only at runtime. The off state
/// = `Default` (empty chain), with the caller bypassing via one `is_empty()`
/// branch (§2.5 zero overhead: no lock, no allocation, no async call);
/// P3-2 dynamic loading extends on top of this container; this type introduces
/// no dynamic-loading dependency itself (§1.5).
#[derive(Clone, Default)]
pub struct MiddlewareChain {
    inner: Arc<Vec<Arc<dyn FlowMiddleware>>>,
}

impl fmt::Debug for MiddlewareChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Trait objects have no Debug: render the middleware names in the chain
        // (usable both for diagnostics and test assertions)
        f.debug_struct("MiddlewareChain")
            .field(
                "names",
                &self.inner.iter().map(|mw| mw.name()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl MiddlewareChain {
    pub fn new(inner: Vec<Arc<dyn FlowMiddleware>>) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Execute in order (declaration order is execution order, §1.5): if any
    /// middleware returns Err, the run aborts and the error bubbles to the
    /// caller (E8: forwarding failed, never silently continue).
    pub async fn run(&self, flow: Flow) -> Result<Flow> {
        let mut flow = flow;
        for mw in self.inner.iter() {
            // P1-4 §5: count on every call (including calls that end in Err;
            // the lock guard does not cross await)
            if let Ok(mut map) = MIDDLEWARE_INVOCATIONS.lock() {
                *map.entry(mw.name()).or_insert(0) += 1;
            }
            flow = mw.handle(flow).await?;
        }
        Ok(flow)
    }
}

/// Data source for P1-4 §5 `rillane_obfs_middleware_invocations_total{name}`:
/// process-wide invocation counts (key = `FlowMiddleware::name()`, closed label
/// set = the configured mounted set). Empty-chain `run` does not occur (the
/// caller bypasses via `is_empty`, §2.5), so the off state has no entries;
/// lock overhead only occurs when the chain is non-empty (once per flow; the
/// §2.5 zero-overhead claim only covers the off state).
static MIDDLEWARE_INVOCATIONS: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());

/// P1-4 §5: snapshot of middleware invocation counts in the chain (rendering
/// data source for `/metrics`, names in ascending order).
pub fn middleware_invocations() -> Vec<(&'static str, u64)> {
    let Ok(map) = MIDDLEWARE_INVOCATIONS.lock() else {
        return Vec::new();
    };
    map.iter().map(|(k, v)| (*k, *v)).collect()
}

/// Three padding modes (obfuscation-middleware.md §2.2 table):
/// Fixed always pads to a fixed length / Bucket aligns to the nearest upper-bound
/// bucket / Range uses a deterministic pseudo-random length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaddingMode {
    Fixed,
    Bucket,
    Range,
}

/// Padding policy form (obfuscation-middleware.md §2.2) -- the "policy" side of
/// the policy/execution split: the padding middleware writes the
/// `rillane.obfs.padding` annotation (§1.4), and the frame execution side reads
/// and applies it (§2.3). Serialized into the annotation via serde, hence it
/// lives in core (same file as the annotation contract; core does not depend on
/// runtime). Fields not used by the current mode stay 0/empty and are consumed
/// by the policy engine per mode (M2); the overhead cap is decided in the
/// policy layer (§2.6), while the execution side just follows the spec.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PaddingSpec {
    pub mode: PaddingMode,
    /// Fixed: target length; Bucket/Range: ignored
    pub target: usize,
    /// Bucket: candidate buckets (ascending, non-empty); Fixed/Range: ignored
    pub buckets: Vec<usize>,
    /// Range: lower bound; others ignored
    pub min: usize,
    /// Range: upper bound; others ignored
    pub max: usize,
    /// Overhead protection cap (§2.6, default 0.5)
    pub max_overhead_ratio: f32,
}

/// Two timing modes (P2-4 obfuscation-timing-shaping.md §3):
/// Fixed injects a constant / Uniform uses deterministic jitter (value drawn via
/// hash(flow_id, seq)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingMode {
    Fixed,
    Uniform,
}

/// Timing policy form (P2-4) -- same contract as PaddingSpec: the middleware
/// writes the `rillane.obfs.timing` annotation and the execution side (sleep
/// within the same middleware handle) reads and applies it; `max_delay_ms` is
/// the hard gate (§2-D4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingSpec {
    pub mode: TimingMode,
    /// Fixed: injection value in milliseconds
    pub fixed_ms: u64,
    /// Uniform: lower bound
    pub min_ms: u64,
    /// Uniform: upper bound (min <= max; max <= max_delay_ms is guaranteed by config validate)
    pub max_ms: u64,
    /// Hard gate
    pub max_delay_ms: u64,
}

/// Single shaping mode (P2-4 M0: interval grid normalization; other modes are
/// deferred).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShapingMode {
    Interval,
}

/// Shaping policy form (P2-4) -- the middleware writes the
/// `rillane.obfs.shaping` annotation and `PacedIo` reads it to apply write-side
/// grid normalization (§2-D2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShapingSpec {
    pub mode: ShapingMode,
    /// Grid interval in milliseconds
    pub interval_ms: u64,
    /// Grid jitter amplitude (<= interval_ms)
    pub jitter_ms: u64,
    /// Hard gate
    pub max_delay_ms: u64,
}

/// Traffic session info
#[derive(Debug, Clone)]
pub struct FlowSession {
    /// Session ID
    pub id: FlowId,
    /// Creation time
    pub created_at: Instant,
    /// Last active time
    pub last_active: Instant,
    /// Session status
    pub status: SessionStatus,
    /// Client info
    pub client_info: ClientInfo,
    /// Current route path
    pub current_path: Vec<String>,
    /// Route history
    pub route_history: Vec<RouteHistory>,
    /// Usage stats
    pub usage: SessionUsage,
    /// Failure stats
    pub failure_stats: FailureStats,
}

/// Session status
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStatus {
    /// Initializing
    Initializing,
    /// Active
    Active,
    /// Idle
    Idle,
    /// Connecting
    Connecting,
    /// Disconnecting
    Disconnecting,
    /// Terminated
    Terminated,
    /// Failed
    Failed,
}

/// Client info
#[derive(Debug, Clone, Default)]
pub struct ClientInfo {
    /// Client node ID
    pub node_id: Option<String>,
    /// Client address
    pub address: Option<SocketAddr>,
    /// User agent
    pub user_agent: Option<String>,
    /// Auth info
    pub auth_info: Option<AuthInfo>,
}

/// Auth info
#[derive(Debug, Clone)]
pub struct AuthInfo {
    /// Auth method
    pub method: AuthMethod,
    /// Auth user
    pub username: Option<String>,
    /// Authenticated at
    pub authenticated_at: Option<Instant>,
}

/// Auth method
#[derive(Debug, Clone)]
pub enum AuthMethod {
    /// No auth
    None,
    /// Username and password
    UsernamePassword,
    /// Token auth
    Token,
    /// Certificate auth
    Certificate,
}

/// Route history record
#[derive(Debug, Clone)]
pub struct RouteHistory {
    /// Route ID
    pub route_id: String,
    /// Route path
    pub path: Vec<String>,
    /// Route type
    pub route_type: String,
    /// Selection reason
    pub reason: String,
    /// Creation time
    pub created_at: Instant,
    /// Whether it succeeded
    pub success: bool,
    /// Error message
    pub error: Option<String>,
}

/// Session usage stats
#[derive(Debug, Clone, Default)]
pub struct SessionUsage {
    /// Uploaded traffic (bytes)
    pub bytes_uploaded: u64,
    /// Downloaded traffic (bytes)
    pub bytes_downloaded: u64,
    /// Connection duration (seconds)
    pub duration_seconds: u64,
    /// Packet count
    pub packets_count: u64,
    /// Reconnection count
    pub reconnect_count: u32,
}

/// Failure stats
#[derive(Debug, Clone, Default)]
pub struct FailureStats {
    /// Connection failure count
    pub connection_failures: u32,
    /// Route failure count
    pub route_failures: u32,
    /// Timeout count
    pub timeout_count: u32,
    /// Last failure time
    pub last_failure: Option<Instant>,
    /// Average failure interval (seconds)
    pub average_failure_interval: f32,
}

/// Chain context (multi-hop state management)
#[derive(Debug, Clone)]
pub struct ChainContext {
    /// Chain ID
    pub chain_id: String,
    /// Source node
    pub source_node: String,
    /// Target node
    pub target_node: String,
    /// Current path
    pub current_path: Vec<String>,
    /// Path hop count
    pub hop_count: usize,
    /// Per-hop latency stats
    pub hop_latencies: Vec<u32>,
    /// Per-hop bandwidth stats
    pub hop_bandwidths: Vec<u32>,
    /// Chain reliability score
    pub reliability_score: f32,
    /// Chain creation time
    pub created_at: Instant,
    /// Last updated time
    pub last_updated: Instant,
    /// Chain status
    pub status: ChainStatus,
    /// Fallback path list
    pub fallback_paths: Vec<Vec<String>>,
    /// Index of the fallback path currently in use
    pub current_fallback_index: usize,
}

/// Chain status
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    /// Initializing
    Initializing,
    /// Active
    Active,
    /// Degraded
    Degraded,
    /// Failing over
    FailingOver,
    /// Terminated
    Terminated,
}

impl FlowSession {
    /// Create a new traffic session
    pub fn new(id: FlowId, _target: FlowTarget) -> Self {
        Self {
            id,
            created_at: Instant::now(),
            last_active: Instant::now(),
            status: SessionStatus::Initializing,
            client_info: ClientInfo::default(),
            current_path: Vec::new(),
            route_history: Vec::new(),
            usage: SessionUsage::default(),
            failure_stats: FailureStats::default(),
        }
    }

    /// Update the route path
    pub fn update_route(&mut self, path: Vec<String>, reason: String) {
        self.current_path = path.clone();

        let route_history = RouteHistory {
            route_id: format!("route-{}", self.route_history.len() + 1),
            path: path.clone(),
            route_type: "mesh_chain".to_string(),
            reason,
            created_at: Instant::now(),
            success: true,
            error: None,
        };

        self.route_history.push(route_history);
        self.status = SessionStatus::Active;
        self.last_active = Instant::now();
    }

    /// Update usage stats
    pub fn update_usage(&mut self, bytes_uploaded: u64, bytes_downloaded: u64) {
        self.usage.bytes_uploaded += bytes_uploaded;
        self.usage.bytes_downloaded += bytes_downloaded;

        let duration = self.created_at.elapsed().as_secs();
        if duration > self.usage.duration_seconds {
            self.usage.duration_seconds = duration;
        }
    }

    /// Record a failure
    pub fn record_failure(&mut self, failure_type: FailureType) {
        match failure_type {
            FailureType::Connection => self.failure_stats.connection_failures += 1,
            FailureType::Route => self.failure_stats.route_failures += 1,
            FailureType::Timeout => self.failure_stats.timeout_count += 1,
        }

        self.failure_stats.last_failure = Some(Instant::now());
        self.status = SessionStatus::Failed;

        // Compute the average failure interval
        self.failure_stats.average_failure_interval = if self.failure_stats.connection_failures
            + self.failure_stats.route_failures
            + self.failure_stats.timeout_count
            > 0
        {
            let total_failures = self.failure_stats.connection_failures
                + self.failure_stats.route_failures
                + self.failure_stats.timeout_count;
            let total_duration = self.created_at.elapsed().as_secs() as f32;
            total_duration / total_failures as f32
        } else {
            0.0
        };
    }

    /// Get the session duration
    pub fn duration(&self) -> Duration {
        self.created_at.elapsed()
    }

    /// Whether reconnection is needed
    pub fn should_reconnect(&self) -> bool {
        match self.status {
            SessionStatus::Failed | SessionStatus::Terminated => true,
            SessionStatus::Idle => {
                // Idle for over 30 seconds means reconnection is needed
                self.last_active.elapsed() > Duration::from_secs(30)
            }
            _ => false,
        }
    }
}

/// Failure type
#[derive(Debug, Clone)]
pub enum FailureType {
    /// Connection failure
    Connection,
    /// Route failure
    Route,
    /// Timeout failure
    Timeout,
}

impl ChainContext {
    /// Create a new chain context
    pub fn new(chain_id: String, source: String, target: String) -> Self {
        Self {
            chain_id,
            source_node: source,
            target_node: target,
            current_path: Vec::new(),
            hop_count: 0,
            hop_latencies: Vec::new(),
            hop_bandwidths: Vec::new(),
            reliability_score: 1.0,
            created_at: Instant::now(),
            last_updated: Instant::now(),
            status: ChainStatus::Initializing,
            fallback_paths: Vec::new(),
            current_fallback_index: 0,
        }
    }

    /// Update the chain path
    pub fn update_path(&mut self, path: Vec<String>) {
        self.current_path = path.clone();
        self.hop_count = path.len();
        self.last_updated = Instant::now();

        // Initialize latency and bandwidth stats (a real system would fetch these
        // from monitoring)
        self.hop_latencies.resize(self.hop_count, 0);
        self.hop_bandwidths.resize(self.hop_count, 0);

        self.status = ChainStatus::Active;
    }

    /// Add a fallback path
    pub fn add_fallback_path(&mut self, path: Vec<String>) {
        self.fallback_paths.push(path);
    }

    /// Get the path currently in use
    ///
    /// Single source of truth: `current_path` is always the currently effective path
    /// (primary or promoted fallback). Legacy defect fix (first exposed by the P2-1
    /// switchover ledger tests): the old implementation always read
    /// `fallback_paths[current_fallback_index]` when fallback was non-empty -- a chain
    /// that had never switched lied that fallback[0] was the current path, and the
    /// first failover skipped fallback[0] straight to [1].
    pub fn get_current_path(&self) -> Option<Vec<String>> {
        Some(self.current_path.clone())
    }

    /// Switch to the next fallback path
    ///
    /// Promotion semantics: `fallback_paths[current_fallback_index]` becomes the
    /// current_path (reusing update_path to sync hop_count / latency-bandwidth
    /// vectors), the index advances; returns false when no fallback can be
    /// switched to (fallbacks exhausted).
    pub fn switch_fallback_path(&mut self) -> bool {
        if self.current_fallback_index < self.fallback_paths.len() {
            let next = self.fallback_paths[self.current_fallback_index].clone();
            self.current_fallback_index += 1;
            self.update_path(next);
            self.status = ChainStatus::FailingOver;
            true
        } else {
            false
        }
    }

    /// Compute the chain quality score
    pub fn calculate_quality_score(&self) -> f32 {
        if self.hop_latencies.is_empty() || self.hop_bandwidths.is_empty() {
            // P2 deep review (2026-11-03): hop_bandwidths empty while
            // hop_latencies is non-empty propagates `0.0/0.0 = NaN` into the
            // score. The two pub vectors are normally the same length
            // (update_path), but an external independent change can trigger it;
            // either being empty counts as "no valid samples" and falls back to
            // reliability.
            return self.reliability_score;
        }

        // Average latency
        let avg_latency: f32 = self
            .hop_latencies
            .iter()
            .map(|&lat| lat as f32)
            .sum::<f32>()
            / self.hop_latencies.len() as f32;

        // Average bandwidth
        let avg_bandwidth: f32 = self.hop_bandwidths.iter().map(|&bw| bw as f32).sum::<f32>()
            / self.hop_bandwidths.len() as f32;

        // Combined score: lower latency is better, higher bandwidth is better,
        // combined with reliability
        let latency_score = if avg_latency > 0.0 {
            1000.0 / avg_latency
        } else {
            1000.0
        };

        let bandwidth_score = avg_bandwidth / 10.0; // normalized to a 0-100 score

        (latency_score * 0.3 + bandwidth_score * 0.3 + self.reliability_score * 0.4).min(100.0)
    }

    /// Get the chain duration
    pub fn duration(&self) -> Duration {
        self.created_at.elapsed()
    }
}

#[async_trait]
pub trait EgressConnector: Send + Sync {
    fn name(&self) -> &'static str;
    async fn forward(&self, flow: Flow) -> Result<FlowReport>;
}

#[async_trait]
pub trait IngressEndpoint: Send + Sync {
    fn name(&self) -> &'static str;
    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P3 deep-review regression (2026-11-03): defense-in-depth constant-time
    /// auth comparison. Constant-time equality: same length and value -> true;
    /// same length, different value -> false; different lengths -> false;
    /// empty strings -> true (zero-length equal values).
    #[test]
    fn constant_time_eq_matches_and_rejects() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokens"));
        assert!(!constant_time_eq(b"token", b"tokem"));
        assert!(!constant_time_eq(b"", b"token"));
        assert!(constant_time_eq(b"", b""));
    }

    /// P2-1 fix regression: single path semantics -- current_path is always the
    /// effective path, switching promotes fallbacks one by one in declaration
    /// order (fallback[0] is no longer skipped by the first hop), exhaustion
    /// returns false and the path stays on the last fallback.
    #[test]
    fn chain_context_fallback_promotes_in_declaration_order() {
        let mut ctx = ChainContext::new("ch".into(), "c1".into(), "exit1".into());
        ctx.update_path(vec!["c1".into(), "relay1".into(), "exit1".into()]);
        ctx.add_fallback_path(vec!["c1".into(), "relay2".into(), "exit1".into()]);
        ctx.add_fallback_path(vec!["c1".into(), "relay3".into(), "exit1".into()]);

        // With fallbacks registered, the current path is still the primary (the
        // old implementation lied fallback[0] here)
        assert_eq!(
            ctx.get_current_path(),
            Some(vec!["c1".into(), "relay1".into(), "exit1".into()])
        );

        assert!(
            ctx.switch_fallback_path(),
            "first switch promotes fallback[0]"
        );
        assert_eq!(ctx.current_fallback_index, 1);
        assert_eq!(
            ctx.get_current_path(),
            Some(vec!["c1".into(), "relay2".into(), "exit1".into()])
        );

        assert!(
            ctx.switch_fallback_path(),
            "second switch promotes fallback[1]"
        );
        assert_eq!(
            ctx.get_current_path(),
            Some(vec!["c1".into(), "relay3".into(), "exit1".into()])
        );

        assert!(!ctx.switch_fallback_path(), "fallbacks exhausted");
        assert_eq!(
            ctx.get_current_path(),
            Some(vec!["c1".into(), "relay3".into(), "exit1".into()]),
            "after exhaustion the path stays on the last fallback"
        );
    }

    /// Chain without fallbacks: get always returns the primary path, switching is
    /// always false.
    #[test]
    fn chain_context_without_fallbacks_stays_on_primary() {
        let mut ctx = ChainContext::new("ch".into(), "c1".into(), "exit1".into());
        ctx.update_path(vec!["c1".into(), "exit1".into()]);
        assert_eq!(
            ctx.get_current_path(),
            Some(vec!["c1".into(), "exit1".into()])
        );
        assert!(!ctx.switch_fallback_path());
    }

    /// P2 deep-review regression (2026-11-03): hop_bandwidths empty while
    /// hop_latencies is non-empty propagates `0.0/0.0 = NaN` into the score.
    /// Either being empty counts as no valid samples, falling back to
    /// reliability (not NaN).
    #[test]
    fn quality_score_no_nan_when_bandwidths_empty() {
        let mut ctx = ChainContext::new("ch".into(), "c1".into(), "exit1".into());
        ctx.update_path(vec!["c1".into(), "exit1".into()]);
        // Build with latencies non-empty and bandwidths empty (update_path keeps
        // them equal-length, so hand-edit here).
        ctx.hop_latencies = vec![10, 20];
        ctx.hop_bandwidths = Vec::new();
        ctx.reliability_score = 0.7;
        let score = ctx.calculate_quality_score();
        assert!(
            !score.is_nan(),
            "empty bandwidth must not yield NaN: {score}"
        );
        assert!(
            (score - 0.7).abs() < f64::EPSILON as f32,
            "should fall back to reliability: {score}"
        );
    }

    /// G1-9 probe-pipeline stub egress: ignores the decision and connects the
    /// ingress stream straight to the loopback target (copy_bidirectional
    /// full-duplex shuffling -- same shape as a real egress connector).
    struct ProbeStubOutput {
        addr: std::net::SocketAddr,
    }

    #[async_trait::async_trait]
    impl FlowOutput for ProbeStubOutput {
        async fn forward(&self, _decision: RouteDecision, mut flow: Flow) -> Result<FlowReport> {
            let mut upstream = tokio::net::TcpStream::connect(self.addr).await?;
            tokio::io::copy_bidirectional(flow.io.as_mut(), &mut upstream).await?;
            Ok(FlowReport {
                upstream: 0,
                downstream: 0,
            })
        }
    }

    /// G1-9: loopback healthy path -- the peer answers with an HTTP response, the
    /// probe gets the first byte and returns Ok, with RTT inside the timeout
    /// window.
    #[tokio::test]
    async fn probe_via_output_roundtrip_returns_rtt() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let output: Arc<dyn FlowOutput> = Arc::new(ProbeStubOutput { addr });
        let rtt = probe_via_output(
            output,
            "n1",
            &addr.ip().to_string(),
            addr.port(),
            "/generate_204",
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
        assert!(
            rtt <= 5000,
            "RTT should fall within the timeout window: {rtt}ms"
        );
        Ok(())
    }

    /// G1-9: black-hole path -- the peer connects but never answers; the probe
    /// returns Err within timeout (timeout semantics are carried by the Err text,
    /// no panic and no hang).
    #[tokio::test]
    async fn probe_via_output_blackhole_times_out() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.expect("accept");
            // Hold the connection without reading or answering; the probe's
            // read_exact stops at the timeout
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let output: Arc<dyn FlowOutput> = Arc::new(ProbeStubOutput { addr });
        let outcome = probe_via_output(
            output,
            "n2",
            &addr.ip().to_string(),
            addr.port(),
            "/generate_204",
            Duration::from_millis(200),
        )
        .await;
        let err = outcome.expect_err("black hole must return Err");
        assert!(err.contains("timed out"), "timeout semantics: {err}");
        Ok(())
    }
}
