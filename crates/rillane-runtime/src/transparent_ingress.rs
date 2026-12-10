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
mod tests;
