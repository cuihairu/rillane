//! Transparent takeover ingress (RIL-139): socket-level transparent takeover —
//! iptables/nftables REDIRECT or TPROXY redirects target traffic to a local
//! listener; the listener recovers the **original destination** and **pins**
//! routing to the configured `target` egress node (fixed-target tunnel).
//!
//! Scope (named boundaries, networking.md transparent section):
//! - TCP application face delivered; UDP/QUIC application face not delivered
//!   (catalog scope) — no udp face;
//! - Platform face = Linux (iptables/nftables + SO_ORIGINAL_DST/IP_TRANSPARENT);
//!   Windows/macOS (WFP/pf) out of scope for this item;
//! - Applying/undoing rules requires CAP_NET_ADMIN + iptables/ip binaries —
//!   this seat (uid 1000, no cap_net_admin) runs negative-path contracts
//!   (ENOENT/EPERM named refusals, injected-face flows); real-machine
//!   acceptance (#[ignore] privileged gates) runs on machines with the
//!   platform privileges.
//!
//! Ingress shape mirrors socks5 (bind → accept loop → spawn per connection →
//! build Flow → forward); difference: the platform face forks by takeover
//! mechanism — redirect recovers the original destination via
//! `SO_ORIGINAL_DST`; tproxy's original destination = accepted socket
//! `local_addr()`. The listening face is abstracted as [`TakeoverAccept`]
//! (injectable: tests feed known original destinations; real implementations
//! in [`RedirectAccept`]/[`TproxyAccept`]).
//!
//! Pinned-target contract: taken-over traffic always goes through
//! `network.transparent.target` — the route decision is exactly the configured
//! target (`RouteDecision::direct`), **never re-selected by the routing
//! engine** (re-selection would violate the pinned-target contract and
//! silently send transparent traffic to the node `routing.mode` points at).
//!
//! RIL-041 opt-in rule face (`route_by_rules: true`): each taken-over
//! connection is instead evaluated by the routing engine with full evidence —
//! original destination (IP-CIDR / Port conditions), the recovered client
//! address (`client.cidr` + `net.src_port` annotations: device-level policy),
//! fake-ip reverse lookup (`dns.fakeip`, same funnel as the socks5 inbound)
//! and bounded first-packet sniffing (`sniff.domain`, same RIL-143 policy and
//! bounds as the TUN face). The pinned `target` remains the **named fallback**
//! when the engine returns an error (warn log, never a silent drop or a
//! silent re-pin). Default off keeps the pinned-target contract byte-for-byte.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout as future_timeout;

use rillane_config::{
    SniffPolicy, TransparentBlockConfig, TransparentMode, TransparentRuleBackend,
};
use rillane_core::fake_ip::{reverse_host, FakeIpTable};
use rillane_core::{
    BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget,
    IngressEndpoint, RouteDecision, TargetProto,
};
use rillane_platform::network::takeover::{LinuxRouteTransaction, StepExecutor};
use rillane_platform::network::transparent::{self as transparent_face, TransparentRule};

use crate::sniff::{sniff_http_host, sniff_tls_sni};
use crate::transparent_udp::{
    udp_face_allowed, DualFamilyUdpFace, TransparentUdpParts, TransparentUdpPump, UdpTakeoverRecv,
};

/// Transparent takeover ingress config (network.transparent block → this type).
#[derive(Debug, Clone)]
pub struct TransparentIngressConfig {
    /// Takeover listen address (REDIRECT target / TPROXY on-port)
    pub listen: SocketAddr,
    /// Pinned-target egress node name (taken-over traffic always goes through it)
    pub target: String,
    /// Takeover mechanism (redirect / tproxy)
    pub mode: TransparentMode,
    /// Destination ports to take over (empty = all ports)
    pub intercept_ports: Vec<u16>,
    /// ip rule/route escape table number (TPROXY face)
    pub rule_table: u32,
    /// Rule-face backend (iptables = RIL-139 desktop face; nft = RIL-041
    /// OpenWrt fw4 coexistence face)
    pub rule_backend: TransparentRuleBackend,
    /// Opt-in rule face (RIL-041): taken-over connections are routed through
    /// the routing engine (with device/IP/domain evidence) instead of the
    /// pinned target; the pinned target stays the named fallback on engine
    /// errors. Default false keeps the pinned-target contract.
    pub route_by_rules: bool,
    /// Egress escape mark the redirect OUTPUT face excludes (RIL-041 follow-up:
    /// the mark excluded by the rules must be the one the daemon's own outbound
    /// sockets carry — resolved from `network.egress_fwmark` when configured,
    /// otherwise the default escape mark, which the builder auto-wires so the
    /// pairing holds by construction instead of self-looping on OUTPUT).
    pub egress_mark: u32,
    /// UDP application face (RIL-041): tproxy-mechanism UDP/QUIC takeover.
    /// The pump itself is wired by the builder (egress UDP connector); this
    /// flag adds the `-p udp` rule family to the tproxy plan.
    pub udp: bool,
}

impl TransparentIngressConfig {
    /// Block → ingress config (listen is already validated as a legal
    /// SocketAddr at block level; parsing again here attributes the error to
    /// the mapping layer — defending against broken invariants).
    ///
    /// `egress_fwmark` = the configured `network.egress_fwmark` (None = absent
    /// or 0, both mean "not set" per the block's documented discipline).
    pub fn from_block(block: &TransparentBlockConfig, egress_fwmark: Option<u32>) -> Result<Self> {
        let listen = block.listen.parse::<SocketAddr>().with_context(|| {
            format!(
                "network.transparent.listen must be a valid SocketAddr (current {:?})",
                block.listen
            )
        })?;
        Ok(Self {
            listen,
            target: block.target.trim().to_string(),
            mode: block.mode,
            intercept_ports: block.intercept_ports.clone(),
            rule_table: block.rule_table,
            rule_backend: block.rule_backend,
            route_by_rules: block.route_by_rules,
            egress_mark: egress_fwmark
                .filter(|m| *m != 0)
                .unwrap_or(transparent_face::DEFAULT_ESCAPE_MARK),
            udp: block.udp,
        })
    }

    fn mode_name(&self) -> &'static str {
        match self.mode {
            TransparentMode::Redirect => "redirect",
            TransparentMode::Tproxy => "tproxy",
        }
    }
}

/// Takeover listening face (injectable): accepts a connection and recovers the
/// **original destination**. Real implementations fork by mechanism
/// ([`RedirectAccept`]/[`TproxyAccept`]); test injection feeds known original
/// destinations (this seat has no CAP_NET_ADMIN — real taken-over connections
/// cannot be constructed).
/// One accepted taken-over connection: the IO end, the recovered **original
/// destination**, and (when available) the **original client** address — the
/// LAN device / local process that produced the traffic. The client address
/// feeds the device-level policy face (`client.cidr` annotation, RIL-041);
/// `None` means the mechanism could not recover it (device conditions then
/// never hit, same as a missing TUN annotation).
pub struct TakeoverConn {
    pub io: BoxedIo,
    pub original_dst: SocketAddr,
    pub client_addr: Option<SocketAddr>,
}

#[async_trait]
pub trait TakeoverAccept: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// Accept a connection: returns the takeover connection bundle.
    /// Per-connection refusals (untaken-over direct connections without
    /// conntrack NAT records, etc.) → named Err (caller handles per
    /// connection: warn + close flow, ingress does not crash; listener socket
    /// failures are rare and continue under the same policy).
    async fn accept(&self) -> Result<TakeoverConn>;
}

/// REDIRECT listening face: plain bind + accept, original destination recovered via `SO_ORIGINAL_DST`.
pub struct RedirectAccept {
    listener: TcpListener,
}

impl RedirectAccept {
    pub async fn bind(listen: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("transparent(redirect) cannot listen on {listen}"))?;
        Ok(Self { listener })
    }
}

#[async_trait]
impl TakeoverAccept for RedirectAccept {
    fn name(&self) -> &'static str {
        "redirect"
    }

    async fn accept(&self) -> Result<TakeoverConn> {
        let (stream, peer) = self
            .listener
            .accept()
            .await
            .context("transparent(redirect) accept failed")?;
        let dst = transparent_face::original_destination(&stream)
            .map_err(|e| anyhow!("original destination recovery failed (redirect: {e})"))?;
        Ok(TakeoverConn {
            io: Box::new(stream),
            original_dst: dst,
            client_addr: Some(peer),
        })
    }
}

/// TPROXY listening face: `IP_TRANSPARENT` bind (make_transparent_listener) +
/// accept; original destination = accepted socket `local_addr()` (TPROXY
/// connections keep the original destination as the socket local address,
/// no cmsg needed).
pub struct TproxyAccept {
    listener: TcpListener,
}

impl TproxyAccept {
    pub fn bind(listen: SocketAddr) -> Result<Self> {
        let std_listener = transparent_face::make_transparent_listener(listen)
            .with_context(|| format!("transparent(tproxy) cannot create listener on {listen}"))?;
        let listener = TcpListener::from_std(std_listener)
            .context("transparent(tproxy) failed to register listener with tokio")?;
        Ok(Self { listener })
    }
}

#[async_trait]
impl TakeoverAccept for TproxyAccept {
    fn name(&self) -> &'static str {
        "tproxy"
    }

    async fn accept(&self) -> Result<TakeoverConn> {
        let (stream, peer) = self
            .listener
            .accept()
            .await
            .context("transparent(tproxy) accept failed")?;
        let dst = stream
            .local_addr()
            .context("transparent(tproxy) failed to read local_addr")?;
        Ok(TakeoverConn {
            io: Box::new(stream),
            original_dst: dst,
            client_addr: Some(peer),
        })
    }
}

/// Production TPROXY face: the v4 listener plus, where the host can serve it,
/// the v6 `[::]:port` twin — the nft plan steers v6 packets to `[::]:port`, so
/// a dual-stack host gets a real v6 TCP listener instead of a silent blackhole
/// (twelfth segment: closes the last RIL-041 v6 gap — the v6 TCP listener was
/// deferred while the ip6 tcp rules stayed unapplied; both now ship together,
/// so a rule face is never applied for a family the daemon half cannot serve).
/// `IPV6_V6ONLY` pins the v6 twin v6-only so it coexists with the v4 wildcard
/// bind on the same port (without it the v6 twin silently fails to bind on a
/// dual-stack host and the ip6 rules blackhole v6 traffic — the same latent
/// defect the UDP face carried, fixed in the same segment). Accept awaits
/// whichever listener is ready; a cancelled accept future leaves its connection
/// in the kernel backlog (returned on the next accept), so neither family can
/// drop a connection.
pub struct DualFamilyTcpFace {
    v4: TproxyAccept,
    v6: Option<TproxyAccept>,
}

impl DualFamilyTcpFace {
    /// Binds the production faces: `listen` (configured, v4) always; the v6
    /// twin on the same port is best-effort — a host without IPv6 (bind fails
    /// on `[::]`) or without the v6 transparent privilege keeps the v4-only
    /// face; the caller logs the outcome via [`Self::v6_live`].
    pub fn bind(listen: SocketAddr) -> Result<Self> {
        let v4 = TproxyAccept::bind(listen)?;
        let v6_listen = SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), listen.port());
        let v6 = TproxyAccept::bind(v6_listen).ok();
        Ok(Self { v4, v6 })
    }

    /// Whether the v6 twin came up (diagnostics / rule-face expectations).
    pub fn v6_live(&self) -> bool {
        self.v6.is_some()
    }
}

#[async_trait]
impl TakeoverAccept for DualFamilyTcpFace {
    fn name(&self) -> &'static str {
        "tproxy"
    }

    async fn accept(&self) -> Result<TakeoverConn> {
        let Some(v6) = &self.v6 else {
            return self.v4.accept().await;
        };
        tokio::select! {
            r = self.v4.accept() => r,
            r = v6.accept() => r,
        }
    }
}

/// Transparent takeover ingress: REDIRECT/TPROXY redirects target traffic to a
/// local listener (rule-face backend forks by config: iptables = RIL-139
/// desktop face; nft = RIL-041 OpenWrt fw4 coexistence face); the ingress
/// recovers the original destination and pins routing to the configured target
/// node.
///
/// Lifecycle (rules = system side effects owned by the ingress — same as
/// TunIngress owning devices/routes): run() applies rules at start
/// (apply_rules), and on run() exit (shutdown signal or error) undoes them in
/// reverse order (undo_rules, idempotent). Applying/undoing rules requires
/// CAP_NET_ADMIN + iptables|nft/ip binaries — named refusal without privileges
/// (no silent downgrade).
pub struct TransparentIngress {
    config: TransparentIngressConfig,
    /// Ingress exit signal (stop path → run loop break → rule undo)
    shutdown_tx: watch::Sender<()>,
    shutdown_rx: watch::Receiver<()>,
    /// Rule plan (argv; executed via StepExecutor shell-out — mirrors the RIL-029 ip face)
    rules: Vec<TransparentRule>,
    /// Step executor (injectable for deterministic tests; real one shells out to iptables/ip)
    exec: StepExecutor,
    /// Injected listening face (tests feed known original destinations; None = production builds the real face per mode)
    face: Option<Arc<dyn TakeoverAccept>>,
    /// Bounded domain sniff policy (RIL-143 `network.sniff`) — consulted only
    /// on the opt-in rule face; absent sniff block = the policy default
    /// (on-demand, dual bounds). On this face targets are always IP literals
    /// (SO_ORIGINAL_DST/local_addr), so on-demand means "every connection".
    sniff: SniffPolicy,
    /// fake-ip pool table (G1-10 outbound target backfill): the original
    /// destination is reverse-looked-up to the original domain before routing,
    /// the same funnel the socks5/other inbound faces use. None = fake-ip not
    /// enabled (zero difference).
    fake_ip: Option<Arc<FakeIpTable>>,
    /// UDP application face (RIL-041): tproxy-mechanism UDP/QUIC pump bundle
    /// (builder wires the egress connector). None = face disabled — the
    /// TCP-only RIL-139 contract stays byte-identical.
    udp: Option<TransparentUdpParts>,
}

impl TransparentIngress {
    /// Production constructor: rule plan (by mode + rule_backend) + real
    /// executor (shells out to iptables|nft/ip). `sniff`/`fake_ip` feed the
    /// opt-in rule face only (pinned-target mode never reads them).
    pub fn new(
        config: TransparentIngressConfig,
        sniff: SniffPolicy,
        fake_ip: Option<Arc<FakeIpTable>>,
        udp: Option<TransparentUdpParts>,
    ) -> Result<Arc<Self>> {
        let rules = plan_rules(&config);
        let (shutdown_tx, shutdown_rx) = watch::channel(());
        Ok(Arc::new(Self {
            config,
            shutdown_tx,
            shutdown_rx,
            rules,
            exec: LinuxRouteTransaction::ip_step_executor(),
            face: None,
            sniff,
            fake_ip,
            udp,
        }))
    }

    /// Signals ingress exit (called on the stop path; run loop breaks on it → rules undone).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    /// Apply rules: execute apply argv step by step; already-applied cases
    /// (duplicate `ip rule fwmark add` → EEXIST/File exists) count as
    /// idempotent success; all other failures are raised as named errors (no
    /// CAP_NET_ADMIN / iptables absent — ingress fails fast, no silent
    /// downgrade).
    fn apply_rules(&self) -> Result<()> {
        for rule in &self.rules {
            if let Err(e) = (self.exec)(&rule.apply) {
                if is_already_applied(&e) {
                    continue;
                }
                return Err(anyhow!(
                    "rule application failed [{}]: {e} (requires CAP_NET_ADMIN + iptables/ip binaries)",
                    rule.label
                ));
            }
        }
        Ok(())
    }

    /// Undo rules in reverse order: missing targets (iptables "Bad rule" / nft
    /// "No such table" / ip "No such ...") count as already undone —
    /// idempotent (re-entry / repeated undo is a no-op).
    fn undo_rules(&self) -> Result<()> {
        let mut failures = Vec::new();
        for rule in self.rules.iter().rev() {
            if let Err(e) = (self.exec)(&rule.undo) {
                if is_missing(&e) {
                    continue;
                }
                failures.push(format!("[{}]: {e}", rule.label));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!("rule undo failed: {}", failures.join("; ")))
        }
    }

    /// RIL-041: assemble + spawn the UDP application face. Tproxy mechanism
    /// only (named refusal otherwise — config validation already refuses
    /// redirect+udp, this defends the assembly point). Disabled face =
    /// zero difference.
    fn spawn_udp_pump(
        &self,
        router: Arc<dyn FlowRouter>,
    ) -> Result<Option<JoinHandle<Result<()>>>> {
        let Some(parts) = &self.udp else {
            return Ok(None);
        };
        anyhow::ensure!(
            udp_face_allowed(self.config.mode),
            "transparent udp face requires mode = tproxy (redirect has no UDP original-destination recovery surface)"
        );
        let face: Arc<dyn UdpTakeoverRecv> = match &parts.face {
            Some(f) => f.clone(),
            // Same listen addr:port as the TCP tproxy listener (TPROXY steers
            // both protocols to the same mark). The v6 twin (`[::]:port`,
            // where the nft plan steers v6 packets) is best-effort: a host
            // without IPv6 or without the v6 transparent privilege keeps the
            // v4-only face — named in the log, never silent.
            None => {
                let dual = DualFamilyUdpFace::bind(self.config.listen)?;
                tracing::info!(
                    target: "rillane::transparent",
                    v6 = dual.v6_live(),
                    "transparent udp application face takeover sockets bound (v4 always, v6 best-effort)"
                );
                Arc::new(dual)
            }
        };
        let pump = TransparentUdpPump::new(
            parts.config.clone(),
            self.fake_ip.clone(),
            parts.connector.clone(),
            router,
            face,
            self.shutdown_rx.clone(),
        );
        Ok(Some(tokio::spawn(pump.run())))
    }

    async fn run_loop(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let face: Arc<dyn TakeoverAccept> = match &self.face {
            Some(f) => f.clone(),
            None => self.build_face().await?,
        };
        // RIL-041 UDP application face: spawn the pump before the accept loop
        // — both faces share the shutdown watch; on loop exit we signal + join
        // it so rule undo happens after flows are revoked.
        let udp_task = self.spawn_udp_pump(router.clone())?;
        // Local clone: changed(&mut self) needs a mutable borrow — clone one for
        // use inside the loop (shutdown() sends via the original tx; the clone
        // observes the same session).
        let mut shutdown_rx = self.shutdown_rx.clone();
        tracing::info!(
            target: "rillane::transparent",
            mechanism = face.name(),
            bind = %self.config.listen,
            target = %self.config.target,
            rules = self.rules.len(),
            "transparent takeover ingress started"
        );
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    // Sender disconnected = tx dropped (should not happen);
                    // either case exits the loop.
                    let _ = changed;
                    break;
                }
                accepted = face.accept() => {
                    match accepted {
                        Ok(conn) => {
                            let this = self.clone();
                            let router = router.clone();
                            let output = output.clone();
                            let dst = conn.original_dst;
                            tokio::spawn(async move {
                                if let Err(e) = this
                                    .handle_connection(conn, router, output)
                                    .await
                                {
                                    tracing::warn!(
                                        target: "rillane::transparent",
                                        original_dst = %dst,
                                        error = %e,
                                        "transparent takeover connection handling failed"
                                    );
                                }
                            });
                        }
                        Err(e) => {
                            // Per-connection refusal (untaken-over direct
                            // connection without conntrack NAT records, etc.)
                            // — warn + continue (ingress does not crash).
                            tracing::warn!(
                                target: "rillane::transparent",
                                error = %e,
                                "transparent takeover connection refused (original destination recovery failed — untaken-over direct connection refused per connection)"
                            );
                        }
                    }
                }
            }
        }
        // Accept loop exited (shutdown or face failure): stop the UDP pump too
        // (shutdown() is idempotent on a watch) and wait for flow revocation
        // BEFORE rule undo (undo must not race live takeover sockets).
        self.shutdown();
        if let Some(task) = udp_task {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        target: "rillane::transparent",
                        error = %e,
                        "transparent udp pump exited with an error"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        target: "rillane::transparent",
                        error = %e,
                        "transparent udp pump task panicked"
                    );
                }
            }
        }
        Ok(())
    }

    async fn build_face(&self) -> Result<Arc<dyn TakeoverAccept>> {
        match self.config.mode {
            TransparentMode::Redirect => {
                Ok(Arc::new(RedirectAccept::bind(self.config.listen).await?))
            }
            TransparentMode::Tproxy => Ok(Arc::new(DualFamilyTcpFace::bind(self.config.listen)?)),
        }
    }

    /// Single connection.
    ///
    /// Default (`route_by_rules: false`): the original destination is the
    /// Flow.target and the decision is the configured target — no routing
    /// engine call (pinned-target contract, see the module docs).
    ///
    /// Opt-in (`route_by_rules: true`): gather evidence (client address,
    /// fake-ip reverse lookup, bounded sniff), let the routing engine select
    /// the egress node, and fall back to the pinned target on engine error
    /// (named warn — never silent). The engine never sees a payload different
    /// from the one forwarded: sniffed bytes are prepended back to the stream.
    async fn handle_connection(
        self: Arc<Self>,
        conn: TakeoverConn,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let TakeoverConn {
            io,
            original_dst,
            client_addr,
        } = conn;
        let mut metadata = FlowMetadata {
            tags: vec![
                "ingress:transparent".into(),
                format!("mechanism:{}", self.config.mode_name()),
            ],
            ..Default::default()
        };
        metadata
            .annotations
            .insert("ingress.node".into(), "transparent".into());
        metadata
            .annotations
            .insert("transparent.original_dst".into(), original_dst.to_string());
        metadata
            .annotations
            .insert("transparent.target".into(), self.config.target.clone());
        if let Some(client) = client_addr {
            // Device-level evidence (routing Network condition matches the
            // string), same annotation funnel as the socks5/TUN faces.
            metadata
                .annotations
                .insert("client.cidr".into(), client_cidr(client.ip()));
            metadata
                .annotations
                .insert("net.src_port".into(), client.port().to_string());
        }

        // Target = original destination; a destination inside the DNS fake-ip
        // pool is restored to its origin domain (same reverse funnel as the
        // socks5 inbound, no IO involved).
        let mut target = FlowTarget {
            host: original_dst.ip().to_string(),
            port: original_dst.port(),
            proto: TargetProto::Tcp,
        };
        if let Some(table) = &self.fake_ip {
            if let Some(domain) = reverse_host(table, &target.host) {
                metadata
                    .annotations
                    .insert("dns.fakeip".into(), domain.clone());
                target.host = domain;
            }
        }

        // Bounded first-packet sniff: only under the opt-in rule face (the
        // pinned face has no domain policy to feed) and only when the RIL-143
        // policy applies. Taken bytes are prepended back (BoxedIo has no
        // peek), so forwarding is byte-identical either way.
        let mut io = io;
        if self.config.route_by_rules
            && self
                .sniff
                .applies(target.host.parse::<std::net::IpAddr>().is_ok(), target.port)
        {
            let taken = take_sniff_head(
                io,
                self.sniff.max_bytes as usize,
                Duration::from_millis(self.sniff.timeout_ms),
            )
            .await;
            io = taken.0;
            let head = taken.1;
            if !head.is_empty() {
                let sniffed = sniff_tls_sni(&head)
                    .map(|h| (h, "tls_sni"))
                    .or_else(|| sniff_http_host(&head).map(|h| (h, "http_host")));
                if let Some((host, source)) = sniffed {
                    // Provenance contract (RIL-143): plaintext first-packet
                    // metadata only — no decryption, no PID inference.
                    metadata
                        .annotations
                        .insert("sniff.source".into(), source.to_string());
                    metadata
                        .annotations
                        .insert("sniff.domain".into(), host.clone());
                    target.host = host;
                }
            }
        }

        let decision = if self.config.route_by_rules {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: target.clone(),
                metadata: metadata.clone(),
            };
            match router.route(ctx).await {
                Ok(decision) => decision,
                Err(e) => {
                    tracing::warn!(
                        target: "rillane::transparent",
                        original_dst = %original_dst,
                        fallback_target = %self.config.target,
                        error = %e,
                        "rule-face routing failed; falling back to pinned target (named, not silent)"
                    );
                    RouteDecision::direct(self.config.target.clone())
                }
            }
        } else {
            RouteDecision::direct(self.config.target.clone())
        };

        let flow = Flow {
            id: FlowId::new(),
            target,
            io,
            metadata,
        };
        output
            .forward(decision, flow)
            .await
            .context("transparent takeover egress forwarding failed")?;
        Ok(())
    }
}

/// `client.cidr` annotation format: `<ip>/<prefix>` (v4 /32, v6 /128) — a
/// single address, matching the routing `Network` condition's string equality.
pub(crate) fn client_cidr(ip: std::net::IpAddr) -> String {
    let prefix = match ip {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    format!("{ip}/{prefix}")
}

/// Bounded read of the first bytes without consuming them from the forward
/// path: read up to `max_bytes` or until `timeout`, then prepend the taken
/// bytes to the returned stream. Used by the opt-in rule face only.
async fn take_sniff_head(
    mut io: BoxedIo,
    max_bytes: usize,
    timeout: Duration,
) -> (BoxedIo, Vec<u8>) {
    let mut buf = vec![0u8; max_bytes];
    let read = future_timeout(timeout, async {
        let mut readbuf = ReadBuf::new(&mut buf);
        // Read error before any byte: nothing to sniff, nothing to prepend;
        // the forward path surfaces the error on its own read.
        io.read_buf(&mut readbuf).await.unwrap_or_default()
    })
    .await;
    let head = match read {
        Ok(n) => buf[..n].to_vec(),
        // No first packet within the bound: nothing sniffed, forward untouched.
        Err(_) => Vec::new(),
    };
    (
        Box::new(PrependIo {
            io,
            head: head.clone(),
        }),
        head,
    )
}

/// Read-then-prepend wrapper: the head bytes taken by sniff are served to the
/// forward path first, then reads pass through to the real stream. Writes are
/// untouched. `BoxedIo` has no `peek`, so this is the non-consuming face.
struct PrependIo {
    io: BoxedIo,
    head: Vec<u8>,
}

impl Unpin for PrependIo {}

impl AsyncRead for PrependIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.head.is_empty() {
            let n = self.head.len().min(buf.remaining());
            buf.put_slice(&self.head[..n]);
            self.head.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrependIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[async_trait]
impl IngressEndpoint for TransparentIngress {
    fn name(&self) -> &'static str {
        "transparent"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // Rules = system side effects owned by the ingress: apply at run start,
        // undo on exit (idempotent).
        // Apply abort must not leak the partial face: real-machine evidence
        // (iStoreOS 24.10) — a failing rule step left half-applied tables
        // behind after the daemon exited. Best-effort undo, then propagate
        // the original error.
        if let Err(e) = self.apply_rules() {
            if let Err(undo_err) = self.undo_rules() {
                tracing::warn!(
                    target: "rillane::transparent",
                    error = %undo_err,
                    "undo after failed rule application also left residue (idempotent — next startup re-entry cleans it)"
                );
            }
            return Err(e.context("transparent takeover rule application failed"));
        }
        tracing::info!(
            target: "rillane::transparent",
            rules = self.rules.len(),
            "transparent takeover rules applied"
        );
        let me = self.clone();
        let result = me.run_loop(router, output).await;
        if let Err(e) = self.undo_rules() {
            tracing::warn!(
                target: "rillane::transparent",
                error = %e,
                "transparent takeover rule undo failed (idempotent — next startup can re-enter)"
            );
        }
        result
    }
}

/// Plan rules by mode (redirect excludes the egress mark — the value carried
/// by this daemon's own outbound sockets; tproxy includes the
/// ip rule/route face).
fn plan_rules(config: &TransparentIngressConfig) -> Vec<TransparentRule> {
    match (config.mode, config.rule_backend) {
        (TransparentMode::Redirect, TransparentRuleBackend::Iptables) => {
            transparent_face::plan_redirect_rules(
                config.listen,
                &config.intercept_ports,
                config.egress_mark,
            )
        }
        (TransparentMode::Redirect, TransparentRuleBackend::Nft) => {
            rillane_platform::network::nft::plan_nft_redirect_rules(
                config.listen,
                &config.intercept_ports,
                config.egress_mark,
            )
        }
        (TransparentMode::Tproxy, TransparentRuleBackend::Iptables) => {
            transparent_face::plan_tproxy_rules(
                config.listen,
                &config.intercept_ports,
                config.rule_table,
                config.udp,
            )
        }
        (TransparentMode::Tproxy, TransparentRuleBackend::Nft) => {
            // v6 gating per served family (eleventh + twelfth segments): the
            // TCP face binds a v6 twin (`[::]:port`, DualFamilyTcpFace) and
            // the UDP face binds its own v6 twin (DualFamilyUdpFace), so both
            // ip6 tcp and ip6 udp rules are served. A host where a v6 twin
            // fails to bind (no IPv6 / no v6 transparent privilege) keeps the
            // rules: without v6 routing they are inert, and the bind failure
            // is named in the boot log (`v6 = false`). IPV6_V6ONLY pins the
            // twins v6-only so they coexist with the v4 wildcard bind on the
            // same port — without it the v6 twin silently fails to bind on a
            // dual-stack host and the ip6 rules would blackhole v6 traffic.
            rillane_platform::network::nft::plan_nft_tproxy_rules(
                config.listen,
                &config.intercept_ports,
                config.rule_table,
                config.udp,
                true,
                config.udp,
            )
        }
    }
}

/// Apply-idempotency policy: already-existing cases (duplicate
/// `ip rule fwmark add` → EEXIST/"File exists"; duplicate `iptables -A` rule →
/// "Rule exists") count as success (same semantics as RIL-029). The nft face
/// is more lenient: repeated `add table`/`add chain` succeeds silently
/// (verified on real hardware — EEXIST belongs to `create` semantics), so the
/// tolerance branch never fires and does no harm.
fn is_already_applied(e: &io::Error) -> bool {
    let t = e.to_string();
    e.kind() == io::ErrorKind::AlreadyExists
        || t.contains("File exists")
        || t.contains("Rule exists")
}

/// Undo-idempotency policy: missing targets (iptables "Bad rule" / ip
/// "No such ...") count as already undone (same semantics as RIL-029 takeover
/// is_missing, with iptables text added).
fn is_missing(e: &io::Error) -> bool {
    let t = e.to_string();
    e.kind() == io::ErrorKind::NotFound
        || t.contains("No such")
        || t.contains("Bad rule")
        || t.contains("does a matching rule exist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use tokio::io::AsyncWriteExt;
    use tokio::sync::oneshot;

    /// Injected listening face: feeds (io end, original destination) from a
    /// channel; accept blocks awaiting the feed (same as a real listener —
    /// hangs rather than panics when nothing is fed).
    struct FakeFace {
        rx: Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<TakeoverConn>>>,
        tx: tokio::sync::mpsc::UnboundedSender<TakeoverConn>,
    }

    impl FakeFace {
        fn new() -> Self {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Self {
                rx: Arc::new(tokio::sync::Mutex::new(rx)),
                tx,
            }
        }
        fn push(&self, io: BoxedIo, dst: SocketAddr) {
            self.push_conn(io, dst, None)
        }
        fn push_conn(&self, io: BoxedIo, dst: SocketAddr, client: Option<SocketAddr>) {
            self.tx
                .send(TakeoverConn {
                    io,
                    original_dst: dst,
                    client_addr: client,
                })
                .ok();
        }
    }

    #[async_trait]
    impl TakeoverAccept for FakeFace {
        fn name(&self) -> &'static str {
            "fake"
        }

        async fn accept(&self) -> Result<TakeoverConn> {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| anyhow!("fake face channel closed"))
        }
    }

    /// Recording output: forward receives (decision node, Flow.target), notified
    /// via oneshot; the forwarded io end + metadata are captured (RIL-041) so a
    /// test can assert byte identity and the evidence annotations.
    struct RecordingOutput {
        done: Mutex<Option<oneshot::Sender<(String, FlowTarget)>>>,
        forwarded: Mutex<Option<(BoxedIo, FlowMetadata)>>,
    }

    impl RecordingOutput {
        fn new(done: oneshot::Sender<(String, FlowTarget)>) -> Arc<RecordingOutput> {
            Arc::new(Self {
                done: Mutex::new(Some(done)),
                forwarded: Mutex::new(None),
            })
        }
        fn forwarded(&self) -> (BoxedIo, FlowMetadata) {
            self.forwarded
                .lock()
                .unwrap()
                .take()
                .expect("forwarded once")
        }
    }

    #[async_trait]
    impl FlowOutput for RecordingOutput {
        async fn forward(
            &self,
            decision: RouteDecision,
            flow: Flow,
        ) -> Result<rillane_core::FlowReport> {
            let node = match &decision.path {
                rillane_core::RoutePath::Direct { node } => node.clone(),
                other => panic!("expected a Direct decision: {other:?}"),
            };
            // Capture before the notify so a waiting test observes the stream.
            if self.forwarded.lock().unwrap().is_none() {
                *self.forwarded.lock().unwrap() = Some((flow.io, flow.metadata));
            }
            if let Some(tx) = self.done.lock().unwrap().take() {
                let _ = tx.send((node, flow.target.clone()));
            }
            Ok(rillane_core::FlowReport::default())
        }
    }

    /// Recording executor: stores argv (StepExecutor = Arc<dyn Fn>, injected via closure).
    struct RecordingExec {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl RecordingExec {
        fn new() -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
        fn clear(&self) {
            self.calls.lock().unwrap().clear();
        }
        fn executor(&self) -> StepExecutor {
            let calls = self.calls.clone();
            Arc::new(move |argv: &[String]| {
                calls.lock().unwrap().push(argv.to_vec());
                Ok(())
            })
        }
    }

    /// Builds an ingress with injected face + recording executor.
    fn make_ingress(
        config: TransparentIngressConfig,
    ) -> (Arc<TransparentIngress>, RecordingExec, Arc<FakeFace>) {
        let (tx, rx) = watch::channel(());
        let exec = RecordingExec::new();
        let face = Arc::new(FakeFace::new());
        let rules = plan_rules(&config);
        let t = Arc::new(TransparentIngress {
            config,
            shutdown_tx: tx,
            shutdown_rx: rx,
            rules,
            exec: exec.executor(),
            face: Some(face.clone()),
            sniff: SniffPolicy::default(),
            fake_ip: None,
            udp: None,
        });
        (t, exec, face)
    }

    /// Builds an ingress with the opt-in rule face (RIL-041), optional fake-ip
    /// table and an explicit sniff policy.
    fn make_ingress_ruled(
        config: TransparentIngressConfig,
        sniff: SniffPolicy,
        fake_ip: Option<Arc<FakeIpTable>>,
    ) -> (Arc<TransparentIngress>, RecordingExec, Arc<FakeFace>) {
        let (tx, rx) = watch::channel(());
        let exec = RecordingExec::new();
        let face = Arc::new(FakeFace::new());
        let rules = plan_rules(&config);
        let t = Arc::new(TransparentIngress {
            config,
            shutdown_tx: tx,
            shutdown_rx: rx,
            rules,
            exec: exec.executor(),
            face: Some(face.clone()),
            sniff,
            fake_ip,
            udp: None,
        });
        (t, exec, face)
    }

    fn cfg(listen: &str, mode: TransparentMode) -> TransparentIngressConfig {
        TransparentIngressConfig {
            listen: listen.parse().unwrap(),
            target: "tunnel-egress".to_string(),
            mode,
            intercept_ports: vec![443],
            rule_table: 100,
            rule_backend: TransparentRuleBackend::Iptables,
            egress_mark: transparent_face::DEFAULT_ESCAPE_MARK,
            route_by_rules: false,
            udp: false,
        }
    }

    /// cfg with the opt-in rule face switched on (RIL-041).
    fn cfg_ruled(listen: &str, mode: TransparentMode) -> TransparentIngressConfig {
        let mut c = cfg(listen, mode);
        c.route_by_rules = true;
        c
    }

    fn cfg_with_backend(
        listen: &str,
        mode: TransparentMode,
        backend: TransparentRuleBackend,
    ) -> TransparentIngressConfig {
        TransparentIngressConfig {
            rule_backend: backend,
            ..cfg(listen, mode)
        }
    }

    /// Backend selection face (RIL-041): the nft tier makes plan_rules emit
    /// nft argv (dedicated table); the default iptables tier is unchanged
    /// (RIL-139 face regression anchor).
    #[test]
    fn nft_backend_selects_nft_rule_family() {
        let redirect = plan_rules(&cfg_with_backend(
            "0.0.0.0:3128",
            TransparentMode::Redirect,
            TransparentRuleBackend::Nft,
        ));
        assert!(redirect.iter().all(|r| r.apply[0] == "nft"));
        assert!(
            redirect.iter().any(|r| r.apply.contains(&"inet".into())),
            "redirect uses a dedicated inet table (dual-stack)"
        );

        let tproxy = plan_rules(&cfg_with_backend(
            "0.0.0.0:3129",
            TransparentMode::Tproxy,
            TransparentRuleBackend::Nft,
        ));
        assert!(tproxy.iter().filter(|r| r.apply[0] == "nft").count() >= 2);
        // ip rule/route steps remain (marked traffic returns to the local listener)
        assert!(tproxy.iter().any(|r| r.label == "tproxy:rule-v4"));
        // v6 steering is gated on a served v6 rule face: the v6 TCP listener
        // (DualFamilyTcpFace) is now served (twelfth segment), so the ip6 half
        // applies with the tcp rule — the same shape as the v4 family.
        assert!(
            tproxy.iter().any(|r| r.label == "tproxy:rule-v6"),
            "v6 tcp listener served -> v6 steering applies"
        );
        assert!(
            tproxy.iter().any(|r| r.label == "nft:tproxy-ip6-443"),
            "ip6 tcp mirror mirrors the served v6 TCP face"
        );

        // With the UDP face on (per-port fixture: intercept_ports [443]),
        // both the v6 TCP and v6 UDP faces are served → the ip6 half applies
        // for both protocols.
        let tproxy_udp = plan_rules(&TransparentIngressConfig {
            udp: true,
            ..cfg_with_backend(
                "0.0.0.0:3129",
                TransparentMode::Tproxy,
                TransparentRuleBackend::Nft,
            )
        });
        assert!(tproxy_udp.iter().any(|r| r.label == "tproxy:rule-v6"));
        assert!(
            tproxy_udp
                .iter()
                .any(|r| r.label == "nft:tproxy-ip6-443-udp"),
            "ip6 udp mirror mirrors the served v6 face"
        );
        assert!(
            tproxy_udp.iter().any(|r| r.label == "nft:tproxy-ip6-443"),
            "v6 tcp listener served -> ip6 tcp rule applies"
        );

        // With an EMPTY port list the only expressible ip6 rule is unfiltered
        // (no proto/port match — covers both protocols). The v6 TCP listener
        // is served, and the v6 UDP face binds its twin when udp=true, so the
        // unfiltered rule intercepts only served faces — the ip6 half applies,
        // mirroring the v4 family's unfiltered rule exactly.
        let tproxy_all_ports = plan_rules(&TransparentIngressConfig {
            udp: true,
            intercept_ports: vec![],
            ..cfg_with_backend(
                "0.0.0.0:3129",
                TransparentMode::Tproxy,
                TransparentRuleBackend::Nft,
            )
        });
        assert!(
            tproxy_all_ports.iter().any(|r| r.label == "tproxy:rule-v6"),
            "all-ports config serves the v6 tcp face -> v6 steering applies"
        );
        assert!(
            tproxy_all_ports.iter().any(|r| r.label == "nft:table-ip6"),
            "ip6 table present with a served v6 face"
        );

        // Default iptables tier does not regress: argv[0] = iptables/ip
        let legacy = plan_rules(&cfg("0.0.0.0:3128", TransparentMode::Redirect));
        assert!(legacy.iter().all(|r| r.apply[0] == "iptables"));
    }

    /// Pinned-target contract: the injected face feeds a known original
    /// destination → egress receives a Direct{target} decision +
    /// Flow.target = the original destination (no routing engine re-selection).
    #[tokio::test]
    async fn pinned_decision_and_flow_target() {
        let (t, _exec, face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
        let (done_tx, done_rx) = oneshot::channel();
        let (client, server) = tokio::io::duplex(1024);
        let dst: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        face.push(Box::new(server), dst);
        let output = RecordingOutput::new(done_tx);
        let router: Arc<dyn FlowRouter> = Arc::new(NoopRouter);
        let me = t.clone();
        let serve = tokio::spawn({
            let output = output.clone();
            async move { me.run_loop(router, output).await }
        });

        let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
            .await
            .expect("timed out: forward did not arrive")
            .expect("forward channel closed");
        assert_eq!(
            node, "tunnel-egress",
            "decision node must be pinned to the configured target"
        );
        assert_eq!(target.proto, TargetProto::Tcp);
        assert_eq!(target.port, 8080);
        assert_eq!(target.host, "192.0.2.10");

        // Verify io readability (duplex peer still usable): client writes →
        // ingress read end echoes via forward which already consumed it — here
        // we only confirm run_loop did not crash (join after shutdown)
        t.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("run_loop should exit")
            .expect("run_loop should not panic")
            .expect("run_loop should be Ok");
        let _ = client;
    }

    /// RIL-041 opt-in rule face: route_by_rules = true feeds the engine with
    /// the original destination + client evidence (client.cidr / net.src_port),
    /// and the engine's decision (not the pinned target) is forwarded.
    #[tokio::test]
    async fn rules_true_routes_by_engine_with_client_evidence() {
        let (t, _exec, face) = make_ingress_ruled(
            cfg_ruled("0.0.0.0:12346", TransparentMode::Redirect),
            // Sniff off: this test covers the client-evidence face only.
            SniffPolicy {
                mode: rillane_config::SniffMode::Off,
                ..Default::default()
            },
            None,
        );
        let (done_tx, done_rx) = oneshot::channel();
        let (client, server) = tokio::io::duplex(1024);
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let client_addr: SocketAddr = "10.0.0.9:55555".parse().unwrap();
        face.push_conn(Box::new(server), dst, Some(client_addr));
        let output = RecordingOutput::new(done_tx);
        let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
            node: "rules-selected-egress".into(),
        });
        let me = t.clone();
        let serve = tokio::spawn({
            let output = output.clone();
            async move { me.run_loop(router, output).await }
        });

        let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
            .await
            .expect("timed out: forward did not arrive")
            .expect("forward channel closed");
        assert_eq!(node, "rules-selected-egress", "engine decision must win");
        assert_eq!(target.host, "198.51.100.7");
        let (_io, metadata) = output.forwarded();
        assert_eq!(
            metadata.annotations.get("client.cidr").map(String::as_str),
            Some("10.0.0.9/32"),
            "device-level evidence must reach the engine in Network format"
        );
        assert_eq!(
            metadata.annotations.get("net.src_port").map(String::as_str),
            Some("55555")
        );

        t.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("run_loop should exit")
            .expect("run_loop should not panic")
            .expect("run_loop should be Ok");
        let _ = client;
    }

    /// RIL-041 named fallback: engine error → pinned target forwards (warn,
    /// never a silent drop).
    #[tokio::test]
    async fn engine_error_falls_back_to_pinned_target() {
        let (t, _exec, face) = make_ingress_ruled(
            cfg_ruled("0.0.0.0:12347", TransparentMode::Redirect),
            SniffPolicy {
                mode: rillane_config::SniffMode::Off,
                ..Default::default()
            },
            None,
        );
        let (done_tx, done_rx) = oneshot::channel();
        let (client, server) = tokio::io::duplex(1024);
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        face.push(Box::new(server), dst);
        let output = RecordingOutput::new(done_tx);
        let router: Arc<dyn FlowRouter> = Arc::new(FailingRouter);
        let me = t.clone();
        let serve = tokio::spawn({
            let output = output.clone();
            async move { me.run_loop(router, output).await }
        });

        let (node, _target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
            .await
            .expect("timed out: forward did not arrive")
            .expect("forward channel closed");
        assert_eq!(
            node, "tunnel-egress",
            "engine error must fall back to pinned"
        );

        t.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("run_loop should exit")
            .expect("run_loop should not panic")
            .expect("run_loop should be Ok");
        let _ = client;
    }

    /// RIL-041 sniff face: an HTTP first packet yields sniff.domain /
    /// sniff.source annotations, the routed target host becomes the sniffed
    /// domain, and the forwarded stream is byte-identical (head prepended).
    #[tokio::test]
    async fn sniffed_domain_annotates_reroutes_and_preserves_bytes() {
        let (t, _exec, face) = make_ingress_ruled(
            cfg_ruled("0.0.0.0:12348", TransparentMode::Redirect),
            SniffPolicy::default(),
            None,
        );
        let (done_tx, done_rx) = oneshot::channel();
        let (mut client, server) = tokio::io::duplex(1024);
        let dst: SocketAddr = "198.51.100.9:80".parse().unwrap();
        // Plain-HTTP first packet (bounded sniff reads it whole).
        let request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        client.write_all(request).await.unwrap();
        face.push(Box::new(server), dst);
        let output = RecordingOutput::new(done_tx);
        let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
            node: "domain-egress".into(),
        });
        let me = t.clone();
        let serve = tokio::spawn({
            let output = output.clone();
            async move { me.run_loop(router, output).await }
        });

        let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
            .await
            .expect("timed out: forward did not arrive")
            .expect("forward channel closed");
        assert_eq!(node, "domain-egress");
        assert_eq!(
            target.host, "example.org",
            "target host must be the sniffed domain"
        );
        let (mut forwarded, metadata) = output.forwarded();
        assert_eq!(
            metadata.annotations.get("sniff.domain").map(String::as_str),
            Some("example.org")
        );
        assert_eq!(
            metadata.annotations.get("sniff.source").map(String::as_str),
            Some("http_host")
        );
        // Byte identity: the sniffed head is served to the forward path first
        // (exact-length read: the peer stays open, so EOF never arrives).
        let mut seen = vec![0u8; request.len()];
        forwarded
            .read_exact(&mut seen)
            .await
            .expect("first packet bytes");
        assert_eq!(seen, request);

        t.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("run_loop should exit")
            .expect("run_loop should not panic")
            .expect("run_loop should be Ok");
    }

    /// RIL-041 fake-ip reverse: a destination inside the fake-ip pool is
    /// restored to the origin domain (dns.fakeip annotation, same funnel as
    /// the socks5 inbound), no IO involved.
    #[tokio::test]
    async fn fake_ip_destination_reverses_to_domain() {
        let table = Arc::new(FakeIpTable::from_cidr("198.18.0.0/15").expect("fake-ip pool"));
        let (t, _exec, face) = make_ingress_ruled(
            cfg_ruled("0.0.0.0:12349", TransparentMode::Redirect),
            SniffPolicy {
                mode: rillane_config::SniffMode::Off,
                ..Default::default()
            },
            Some(table),
        );
        // Pre-allocate a fake address for a domain (as DNS would).
        let fake = {
            // Local borrow only; the ingress gets its own Arc.
            let (tx, rx) = oneshot::channel::<std::net::Ipv4Addr>();
            let table2 = t.fake_ip.clone().unwrap();
            tokio::spawn(async move {
                let _ = tx.send(table2.alloc("api.example.net"));
            });
            rx.await.unwrap()
        };
        let (done_tx, done_rx) = oneshot::channel();
        let (client, server) = tokio::io::duplex(1024);
        let dst: SocketAddr = SocketAddr::from((fake, 443));
        face.push(Box::new(server), dst);
        let output = RecordingOutput::new(done_tx);
        let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
            node: "rules-selected-egress".into(),
        });
        let me = t.clone();
        let serve = tokio::spawn({
            let output = output.clone();
            async move { me.run_loop(router, output).await }
        });

        let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
            .await
            .expect("timed out: forward did not arrive")
            .expect("forward channel closed");
        assert_eq!(node, "rules-selected-egress");
        assert_eq!(target.host, "api.example.net");
        let (_io, metadata) = output.forwarded();
        assert_eq!(
            metadata.annotations.get("dns.fakeip").map(String::as_str),
            Some("api.example.net")
        );

        t.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("run_loop should exit")
            .expect("run_loop should not panic")
            .expect("run_loop should be Ok");
        let _ = client;
    }

    /// RIL-041 default-off regression: route_by_rules absent/false never
    /// consults the engine even with rules configured elsewhere.
    #[tokio::test]
    async fn default_off_keeps_pinned_contract() {
        // Same shape as pinned_decision_and_flow_target but with the
        // NoopRouter (panics on route()) under a config that keeps the
        // default — covered by that test; here assert the literal default.
        let c = cfg("0.0.0.0:12350", TransparentMode::Redirect);
        assert!(!c.route_by_rules, "route_by_rules must default to false");
    }

    /// Test routers for the opt-in rule face.
    struct RecordingRouter {
        node: String,
    }

    #[async_trait]
    impl FlowRouter for RecordingRouter {
        async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
            Ok(RouteDecision::direct(self.node.clone()))
        }
    }

    struct FailingRouter;

    #[async_trait]
    impl FlowRouter for FailingRouter {
        async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
            Err(anyhow!("routing engine unavailable (injected failure)"))
        }
    }

    /// Rule apply/undo: apply/undo argv generated by mode; apply runs all,
    /// undo runs in reverse (undo order opposite to apply).
    #[tokio::test]
    async fn rules_apply_and_undo_order() {
        let (t, exec, _face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
        t.apply_rules().expect("injected executor should be Ok");
        let applies = exec.calls();
        assert_eq!(applies.len(), 2, "one port → PREROUTING + OUTPUT");
        assert_eq!(applies[0][0], "iptables");
        assert!(applies[0].iter().any(|i| i == "-A"));
        assert!(applies[0].iter().any(|i| i == "PREROUTING"));
        assert!(applies[0].iter().any(|i| i == "--to-ports"));
        assert!(applies[0].iter().any(|i| i == "12345"));

        exec.clear();
        t.undo_rules().expect("injected executor should be Ok");
        let undos = exec.calls();
        assert_eq!(undos.len(), 2, "undo runs fully in reverse");
        assert!(undos[0].iter().any(|i| i == "-D"));
        assert!(
            undos[0].iter().any(|i| i == "OUTPUT"),
            "undo should be reversed: OUTPUT first"
        );
    }

    /// Rule apply idempotency: EEXIST (duplicate `ip rule fwmark add`) counts as
    /// success, without aborting.
    #[tokio::test]
    async fn rules_apply_treats_eexist_as_success() {
        let (t, exec, _face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
        // Injected executor: first call Ok, subsequent EEXIST
        let counter = Arc::new(Mutex::new(0usize));
        let c = counter.clone();
        let e: StepExecutor = Arc::new(move |argv: &[String]| {
            *c.lock().unwrap() += 1;
            let _ = argv;
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "File exists"))
        });
        let t2 = Arc::new(TransparentIngress {
            config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
            shutdown_tx: watch::channel(()).0,
            shutdown_rx: watch::channel(()).1,
            rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
            exec: e,
            face: Some(face_fake()),
            sniff: SniffPolicy::default(),
            fake_ip: None,
            udp: None,
        });
        t2.apply_rules()
            .expect("EEXIST should succeed idempotently");
        assert_eq!(*counter.lock().unwrap(), 2, "both rules executed");
        let _ = (t, exec);
    }

    fn face_fake() -> Arc<dyn TakeoverAccept> {
        Arc::new(FakeFace::new())
    }

    /// Rule undo idempotency: missing targets (iptables "Bad rule" / ip "No such") count as already undone.
    #[tokio::test]
    async fn rules_undo_treats_missing_as_success() {
        let e: StepExecutor = Arc::new(|_argv: &[String]| {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "iptables: Bad rule (does a matching rule exist in that chain?)",
            ))
        });
        let t = Arc::new(TransparentIngress {
            config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
            shutdown_tx: watch::channel(()).0,
            shutdown_rx: watch::channel(()).1,
            rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
            exec: e,
            face: Some(face_fake()),
            sniff: SniffPolicy::default(),
            fake_ip: None,
            udp: None,
        });
        t.undo_rules()
            .expect("missing target should count as already undone");
    }

    /// Named failure on apply: non-idempotent errors (e.g. no CAP_NET_ADMIN)
    /// are raised with the rule label named.
    #[tokio::test]
    async fn rules_apply_named_failure() {
        let e: StepExecutor = Arc::new(|_argv: &[String]| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Permission denied (you must be root)",
            ))
        });
        let t = Arc::new(TransparentIngress {
            config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
            shutdown_tx: watch::channel(()).0,
            shutdown_rx: watch::channel(()).1,
            rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
            exec: e,
            face: Some(face_fake()),
            sniff: SniffPolicy::default(),
            fake_ip: None,
            udp: None,
        });
        let err = t
            .apply_rules()
            .expect_err("lack of privileges should be raised");
        let msg = err.to_string();
        assert!(
            msg.contains("redirect:prerouting:443"),
            "error should name the rule: {msg}"
        );
        assert!(
            msg.contains("CAP_NET_ADMIN"),
            "error should name the privilege: {msg}"
        );
    }

    /// Named-refusal propagation (platform-layer ENOENT → accept Err payload):
    /// the real-kernel ENOENT (no conntrack NAT record) is pinned in the
    /// platform unit test
    /// (network::transparent::unredirected_connection_is_named_refused) —
    /// loopback TCP direct connections are tracked by conntrack, so
    /// SO_ORIGINAL_DST returns Ok (kernel-dependent, not a stable contract);
    /// here we only verify RedirectAccept's refusal wrapping (the injected
    /// layer uses FakeFace; real kernel taken-over connections belong to the
    /// #[ignore] privileged gate).
    #[test]
    fn redirect_accept_refusal_payload_carries_named_text() {
        // Platform ENOENT error text → preserved after accept wrapping
        let inner = transparent_face::original_destination(
            &std::net::UdpSocket::bind("127.0.0.1:0").expect("socket bind"),
        )
        .expect_err("untaken-over connection should be refused");
        let inner_msg = inner.to_string();
        let wrapped = anyhow!("original destination recovery failed (redirect: {inner})");
        assert!(wrapped.to_string().contains(inner_msg.as_str()));
    }

    /// Rule planning shape (ingress layer): redirect one port → 2 rules
    /// (PREROUTING+OUTPUT); tproxy one port → 3 rules (mangle + ip rule + ip route).
    #[test]
    fn plan_rules_by_mode() {
        let r = plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect));
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].label, "redirect:prerouting:443");
        let t = plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Tproxy));
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].label, "tproxy:mangle:443");
        assert!(t[1].apply.iter().any(|i| i == "fwmark"));
    }

    /// Block mapping: TransparentBlockConfig → TransparentIngressConfig (listen
    /// parsing, target whitespace trimming).
    #[test]
    fn config_from_block() {
        let block: TransparentBlockConfig = serde_yaml::from_str(
            r#"
mode: redirect
listen: "0.0.0.0:12345"
target: " tunnel-egress "
intercept_ports: [80, 443]
rule_table: 100
"#,
        )
        .expect("yaml parse");
        block.validate().expect("block validation");
        let cfg = TransparentIngressConfig::from_block(&block, None).expect("mapping");
        assert_eq!(cfg.listen, "0.0.0.0:12345".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.target, "tunnel-egress");
        assert_eq!(cfg.intercept_ports, vec![80, 443]);
        assert_eq!(cfg.rule_table, 100);
        // Absent egress_fwmark falls back to the default escape mark (the
        // builder auto-wires it onto the process's own sockets)
        assert_eq!(cfg.egress_mark, transparent_face::DEFAULT_ESCAPE_MARK);
        // Configured mark wins; 0 = not set (same-as-None discipline) falls
        // back to the default too
        let configured =
            TransparentIngressConfig::from_block(&block, Some(24133)).expect("mapping");
        assert_eq!(configured.egress_mark, 24133);
        let zero = TransparentIngressConfig::from_block(&block, Some(0)).expect("mapping");
        assert_eq!(zero.egress_mark, transparent_face::DEFAULT_ESCAPE_MARK);
    }

    /// RIL-041 follow-up: the redirect OUTPUT face excludes exactly the
    /// resolved egress mark — default (24133) without configuration, the
    /// configured value when `network.egress_fwmark` is set (both backends;
    /// OUTPUT label shapes: iptables `redirect:output:*`, nft
    /// `nft:redirect-output-*`).
    #[test]
    fn redirect_output_excludes_resolved_egress_mark() {
        let is_output = |r: &&TransparentRule| {
            r.label.starts_with("redirect:output:") || r.label.starts_with("nft:redirect-output-")
        };
        for backend in [
            TransparentRuleBackend::Iptables,
            TransparentRuleBackend::Nft,
        ] {
            let default = plan_rules(&cfg_with_backend(
                "0.0.0.0:3128",
                TransparentMode::Redirect,
                backend,
            ));
            let out = default
                .iter()
                .find(is_output)
                .expect("redirect plan carries the OUTPUT face");
            assert!(
                out.apply
                    .contains(&transparent_face::DEFAULT_ESCAPE_MARK.to_string()),
                "{backend:?} OUTPUT rule should exclude the default escape mark"
            );

            let configured = TransparentIngressConfig {
                egress_mark: 24133,
                ..cfg_with_backend("0.0.0.0:3128", TransparentMode::Redirect, backend)
            };
            let rules = plan_rules(&configured);
            let out = rules
                .iter()
                .find(is_output)
                .expect("redirect plan carries the OUTPUT face");
            assert!(
                out.apply.iter().any(|mark| mark == "24133"),
                "{backend:?} OUTPUT rule should exclude the configured egress mark"
            );
            // tproxy plans carry no OUTPUT escape face (PREROUTING only)
            let tproxy = plan_rules(&TransparentIngressConfig {
                egress_mark: 24133,
                ..cfg_with_backend("0.0.0.0:3129", TransparentMode::Tproxy, backend)
            });
            assert!(
                !tproxy.iter().any(|r| is_output(&r)),
                "tproxy plan has no redirect OUTPUT face"
            );
        }
    }

    /// NoopRouter: run_loop never calls route (pinned-target contract); placeholder only.
    struct NoopRouter;

    #[async_trait]
    impl FlowRouter for NoopRouter {
        async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
            panic!("transparent ingress must not call the routing engine (pinned-target contract)");
        }
    }

    /// Privileged acceptance gate (#[ignore] — this seat is uid 1000 with no
    /// cap_net_admin, so rule application is always refused; run with
    /// `--ignored` on a machine with CAP_NET_ADMIN + iptables):
    ///
    /// OUTPUT REDIRECT (real iptables) → local client connects to the
    /// "original destination" port → kernel rewrites to the takeover listener
    /// → accept recovers the original destination = original destination port
    /// (real SO_ORIGINAL_DST path) → undo rules (idempotent).
    ///
    /// Full acceptance of the TPROXY face requires forwarded traffic (mangle
    /// PREROUTING only captures inbound traffic through the router — local
    /// OUTPUT does not pass PREROUTING), left to router-form testing (two
    /// machines + ip_forward); socket prerequisite (IP_TRANSPARENT) is covered
    /// by platform unit tests (root branch) + `make_transparent_listener`
    /// (root branch).
    #[ignore = "requires CAP_NET_ADMIN + iptables (acceptance machine); this seat has no cap_net_admin"]
    #[tokio::test]
    async fn privileged_redirect_gate_applies_recovers_and_undoes() {
        // Original destination = local high port (avoids common ports, preventing accidental takeover of other traffic)
        let orig_port: u16 = 39123;
        let listen_port: u16 = 39124;
        let rules = transparent_face::plan_redirect_rules(
            format!("127.0.0.1:{listen_port}").parse().unwrap(),
            &[orig_port],
            transparent_face::DEFAULT_ESCAPE_MARK,
        );
        // Only take the OUTPUT pair (the PREROUTING face is for router form,
        // not needed for local acceptance; planner per-port order =
        // [PREROUTING, OUTPUT], take OUTPUT)
        let output_rules: Vec<_> = rules
            .into_iter()
            .filter(|r| r.label.contains("output"))
            .collect();
        assert_eq!(output_rules.len(), 1, "one OUTPUT rule per port");

        let exec = LinuxRouteTransaction::ip_step_executor();
        for r in &output_rules {
            (exec)(&r.apply).unwrap_or_else(|e| panic!("apply failed [{}]: {e}", r.label));
        }

        let face = RedirectAccept::bind(format!("127.0.0.1:{listen_port}").parse().unwrap())
            .await
            .expect("takeover listener bind");

        // Local client connects to the "original destination" → OUTPUT REDIRECT
        // → takeover listener
        let client = tokio::spawn(async move {
            tokio::net::TcpStream::connect(("127.0.0.1", orig_port))
                .await
                .expect("connection via REDIRECT should reach the takeover listener")
        });
        let conn = face
            .accept()
            .await
            .expect("accept should recover the original destination (real SO_ORIGINAL_DST path)");
        let dst = conn.original_dst;
        drop(conn);
        client.await.expect("client task");

        assert_eq!(
            dst,
            format!("127.0.0.1:{orig_port}")
                .parse::<SocketAddr>()
                .unwrap(),
            "recovered original destination = original address and port"
        );

        // Undo (idempotent — missing target counts as already undone)
        for r in output_rules.iter().rev() {
            if let Err(e) = (exec)(&r.undo) {
                panic!("undo failed [{}]: {e}", r.label);
            }
        }
    }

    /// Privileged acceptance gate (#[ignore] — requires CAP_NET_ADMIN + nft;
    /// the nft backend RIL-041 face is exercised by the real kernel, this
    /// seat's sudo branch has run it, and the router batch re-runs on real
    /// OpenWrt hardware):
    ///
    /// ① Apply the full nft plan (inet rillane table) → local client connects
    ///    to the "original destination" port → OUTPUT REDIRECT rewrite →
    ///    accept recovers the original destination (real SO_ORIGINAL_DST path);
    /// ② Re-entry idempotency: apply the same plan again (repeated
    ///    `add table`/`add chain` succeeds silently — nft `add` lenient
    ///    semantics verified on real hardware; flush clears staleness) →
    ///    `nft list chain` shows exactly 1 redirect rule (no duplicate
    ///    stacking) → takeover link works as usual;
    /// ③ Undo (reverse order) → first delete cleans up (table-level delete),
    ///    remaining steps share is_missing semantics; second undo idempotent;
    ///    `nft list table inet rillane` errors (no residue anywhere).
    ///
    /// LAN traffic rewriting on the PREROUTING face and fw4 reload coexistence
    /// require the router form (two machines + ip_forward + fw4), assigned to
    /// the OpenWrt machine batch.
    #[ignore = "requires CAP_NET_ADMIN + nft (acceptance machine); this seat has no cap_net_admin"]
    #[tokio::test]
    async fn privileged_nft_gate_applies_recovers_reenters_and_undoes() {
        // Original destination / listen ports avoid the iptables gate ports
        // (39123/39124) to prevent cross-talk
        let orig_port: u16 = 39125;
        let listen_port: u16 = 39126;
        let rules = plan_rules(&cfg_with_backend(
            &format!("127.0.0.1:{listen_port}"),
            TransparentMode::Redirect,
            TransparentRuleBackend::Nft,
        ));
        assert!(
            rules
                .iter()
                .all(|r| r.undo == ["nft", "delete", "table", "inet", "rillane"].map(String::from)),
            "nft face undo is always table-level delete (whole-face precise undo anchor)"
        );

        let exec = LinuxRouteTransaction::ip_step_executor();
        let apply_plan = |rules: &[TransparentRule], pass: &str| {
            for r in rules {
                match (exec)(&r.apply) {
                    Ok(()) => {}
                    Err(e) if is_already_applied(&e) => {} // re-entry: table/chain already present
                    Err(e) => panic!("{pass} apply failed [{}]: {e}", r.label),
                }
            }
        };
        let connect_and_accept = async |face: &RedirectAccept, pass: &str| {
            let client = tokio::spawn(async move {
                tokio::net::TcpStream::connect(("127.0.0.1", orig_port))
                    .await
                    .expect("connection via nft REDIRECT should reach the takeover listener")
            });
            let conn = face.accept().await.expect(
                "accept should recover the original destination (real SO_ORIGINAL_DST path)",
            );
            let dst = conn.original_dst;
            drop(conn);
            client.await.expect("client task");
            assert_eq!(
                dst,
                format!("127.0.0.1:{orig_port}")
                    .parse::<SocketAddr>()
                    .unwrap(),
                "recovered original destination = original address and port ({pass})"
            );
        };

        // ① First apply + real-kernel takeover path
        apply_plan(&rules, "first apply");
        let face = RedirectAccept::bind(format!("127.0.0.1:{listen_port}").parse().unwrap())
            .await
            .expect("takeover listener bind");
        connect_and_accept(&face, "first apply").await;

        // ② Re-entry apply (EEXIST tolerated + flush clears stale) → path works + no duplicate stacking
        apply_plan(&rules, "re-entry apply");
        connect_and_accept(&face, "re-entry apply").await;
        let out = std::process::Command::new("nft")
            .args(["list", "chain", "inet", "rillane", "output"])
            .output()
            .expect("nft list chain");
        assert!(out.status.success(), "nft list chain should succeed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout.lines().filter(|l| l.contains("redirect")).count(),
            1,
            "after re-entry the output chain has exactly 1 redirect rule: {stdout}"
        );

        // ③ Undo (reverse order): first delete cleans everything (table-level
        // delete), remaining steps are missing; second undo idempotent
        let mut undo_passes = Vec::new();
        for pass in 0..2 {
            let mut missing = 0usize;
            for r in rules.iter().rev() {
                match (exec)(&r.undo) {
                    Ok(()) => {}
                    Err(e) if is_missing(&e) => missing += 1,
                    Err(e) => panic!("undo pass{pass} failed [{}]: {e}", r.label),
                }
            }
            undo_passes.push(missing);
        }
        assert_eq!(
            undo_passes,
            vec![rules.len() - 1, rules.len()],
            "after first undo deletes everything the rest are missing, second undo all missing (idempotent): {undo_passes:?}"
        );

        // No residue on the entire face: the table does not exist (missing-table
        // error text verified on real hardware = "No such file or directory",
        // contains "No such" — same policy as is_missing)
        let out = std::process::Command::new("nft")
            .args(["list", "table", "inet", "rillane"])
            .output()
            .expect("nft list table");
        assert!(
            !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("No such"),
            "the inet rillane table should not exist after undo"
        );
    }

    /// Dual-family TCP face (twelfth segment): the v6 twin `[::]:port` and the
    /// v4 listener `0.0.0.0:port` both feed one `accept()` — a v6 client
    /// connects to the v6 listener and a v4 client to the v4 listener, and
    /// each accepted connection recovers its original destination as the
    /// accepted socket `local_addr()` (TPROXY, no cmsg). Plain tokio listeners
    /// stand in for the transparent ones (the transparent bind needs
    /// CAP_NET_ADMIN, covered by the platform env-branched tests + the
    /// privileged gate); this exercises the genuinely new routing logic —
    /// `select!` over both families, neither starving the other.
    #[tokio::test]
    async fn dual_family_tcp_face_accepts_both_families() {
        let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v6 = TcpListener::bind("[::1]:0").await.unwrap();
        let v6_addr = v6.local_addr().unwrap();
        let face = DualFamilyTcpFace {
            v4: TproxyAccept { listener: v4 },
            v6: Some(TproxyAccept { listener: v6 }),
        };
        assert!(face.v6_live(), "v6 twin present");

        // v6 client → v6 listener; accept must return the v6 orig dst.
        let c6 = tokio::net::TcpStream::connect(v6_addr).await.unwrap();
        let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
            .await
            .expect("v6 accept within timeout")
            .expect("v6 accept ok");
        assert_eq!(
            conn.original_dst, v6_addr,
            "v6 accepted connection recovers the v6 local_addr as original dst"
        );
        assert!(conn.original_dst.is_ipv6());
        // client_addr = the client's own local (ephemeral) address, as the
        // server's accept sees it (peer_addr on the client returns the server).
        assert_eq!(conn.client_addr, Some(c6.local_addr().unwrap()));
        drop(conn);
        drop(c6);

        // v4 client → v4 listener; the same face accepts it on the v4 arm.
        let v4_addr = face.v4.listener.local_addr().unwrap();
        let c4 = tokio::net::TcpStream::connect(v4_addr).await.unwrap();
        let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
            .await
            .expect("v4 accept within timeout")
            .expect("v4 accept ok");
        assert_eq!(
            conn.original_dst, v4_addr,
            "v4 accepted connection recovers the v4 local_addr as original dst"
        );
        assert!(conn.original_dst.is_ipv4());
        assert_eq!(conn.client_addr, Some(c4.local_addr().unwrap()));
    }

    /// A v4-only face (no v6 twin — host without IPv6) still serves the v4
    /// family through the same `accept()` (the `v6 = None` fast path).
    #[tokio::test]
    async fn dual_family_tcp_face_v4_only_serves_v4() {
        let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4_addr = v4.local_addr().unwrap();
        let face = DualFamilyTcpFace {
            v4: TproxyAccept { listener: v4 },
            v6: None,
        };
        assert!(!face.v6_live(), "no v6 twin");
        let c = tokio::net::TcpStream::connect(v4_addr).await.unwrap();
        let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
            .await
            .expect("v4 accept within timeout")
            .expect("v4 accept ok");
        assert_eq!(conn.original_dst, v4_addr);
        assert_eq!(conn.client_addr, Some(c.local_addr().unwrap()));
    }
}
