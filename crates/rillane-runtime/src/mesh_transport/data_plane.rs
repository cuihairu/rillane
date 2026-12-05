use std::sync::atomic::{AtomicU32, Ordering};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use tokio::{
    io::{copy_bidirectional_with_sizes, AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};
use x509_parser::prelude::parse_x509_certificate;

use rillane_core::IoStream;
use rillane_mesh::{MeshRegistry, NodeId, NodeRole};

use super::*;

pub struct MeshDataPlane {
    pub(crate) local_node_id: NodeId,
    pub(crate) local_role: NodeRole,
    pub(crate) registry: Arc<MeshRegistry>,
    pub(crate) tls: Option<Arc<MeshTls>>,
    /// P0-4 §4 UDP face (mounted in S3; None = pure TCP face). Arc shares with the
    /// downlink task's `'static`.
    pub(crate) udp: Option<Arc<UdpFace>>,
    /// Upper bound for exit first packet target DNS resolution (§13-5 single-task
    /// loop head-of-line blocking prevention; tests can lower it).
    pub(crate) dns_lookup_timeout: Duration,
}

impl MeshDataPlane {
    pub fn new(local_node_id: NodeId, registry: Arc<MeshRegistry>) -> Self {
        let local_role = registry
            .get_node(&local_node_id)
            .map(|r| r.role)
            .unwrap_or(NodeRole::Client);
        Self {
            local_node_id,
            local_role,
            registry,
            tls: None,
            udp: None,
            dns_lookup_timeout: EXIT_LOOKUP_TIMEOUT,
        }
    }

    /// Override the exit first packet DNS resolution bound (for tests; production
    /// uses the default `EXIT_LOOKUP_TIMEOUT`).
    pub fn with_dns_lookup_timeout(mut self, timeout: Duration) -> Self {
        self.dns_lookup_timeout = timeout;
        self
    }

    pub async fn handle(&self, inbound: TcpStream) -> Result<()> {
        self.handle_tcp(inbound).await
    }

    pub fn with_tls(mut self, cfg: Option<MeshTlsConfig>) -> Result<Self> {
        self.tls = match cfg {
            Some(c) => Some(Arc::new(MeshTls::from_config(&c)?)),
            None => None,
        };
        Ok(self)
    }

    /// P0-4 §6/§9.1.1 S3: mount the UDP face. The gate first runs `ensure_usable`
    /// against the existing tls config -- the check point is before bringing up the
    /// face (serve/associate layers do not re-check, §6).
    pub fn with_udp(self, gate: MeshUdpGate) -> Result<Self> {
        gate.ensure_usable(self.tls.as_ref().map(|t| t.cfg()))?;
        let mut me = self;
        me.udp = Some(Arc::new(UdpFace::new()));
        Ok(me)
    }

    /// Same as `with_udp`, with TTL/upper bound passed in (S5 wires config such as
    /// `udp.mapping_idle_secs`; tests pass small values).
    pub fn with_udp_limits(self, gate: MeshUdpGate, ttl: Duration, max: usize) -> Result<Self> {
        gate.ensure_usable(self.tls.as_ref().map(|t| t.cfg()))?;
        let mut me = self;
        me.udp = Some(Arc::new(UdpFace::with_limits(ttl, max)));
        Ok(me)
    }

    /// P0-5 §2.4: UDP-face snapshot (None = pure TCP face, plane without UDP mounted).
    pub fn udp_snapshot(&self) -> Option<UdpFaceSnapshot> {
        self.udp.as_ref().map(|f| f.snapshot())
    }

    /// P2-7 M0 §2.1: effective revocation snapshot (None = not assembled with mTLS
    /// — pure plaintext TCP face). `GET /mtls/revoked` data source, exposed via the
    /// runtime observation seam (runtime_builder.rs).
    pub async fn revoked_snapshot(&self) -> Option<RevokedSnapshot> {
        match &self.tls {
            Some(tls) => Some(tls.revoked_snapshot().await),
            None => None,
        }
    }

    /// TCP-face serve (from S5 `self: Arc<Self>` -- alongside `spawn_udp`, sharing the same
    /// plane instance, same-port dual stack; §9.2).
    pub fn spawn(self: Arc<Self>, bind: SocketAddr) -> JoinHandle<Result<()>> {
        tokio::spawn(async move { self.serve(bind).await })
    }

    pub(crate) async fn serve(&self, bind: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind).await?;
        let tls = self.tls.clone();
        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    // Transient accept error (client disconnected after handshake /
                    // signal interrupt / resources exhausted) -- do not terminate the
                    // listen task; brief backoff prevents an EMFILE hot loop.
                    if is_transient_accept_error(&e) {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh TCP accept transient error, backing off briefly before continuing"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    return Err(e.into());
                }
            };
            let this = Self {
                local_node_id: self.local_node_id.clone(),
                local_role: self.local_role,
                registry: self.registry.clone(),
                tls: tls.clone(),
                udp: self.udp.clone(),
                dns_lookup_timeout: self.dns_lookup_timeout,
            };
            tokio::spawn(async move {
                if let Err(e) = this.handle_tcp(stream).await {
                    tracing::debug!(target: "rillane::mesh::transport", error = %e, "mesh transport connection closed");
                }
            });
        }
    }

    pub(crate) async fn handle_tcp(&self, inbound: TcpStream) -> Result<()> {
        if let Some(tls) = &self.tls {
            let inbound = tls.accept(inbound).await?;
            let peer_node_id = if tls.cfg().require_client_auth && tls.cfg().verify_peer_node_id {
                Some(peer_node_id_from_server_tls_stream(&inbound)?)
            } else {
                None
            };

            if tls.cfg().require_client_auth && tls.cfg().verify_peer_node_id {
                let peer = peer_node_id
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing peer node id"))?;
                if tls.is_revoked(peer).await? {
                    return Err(anyhow!("revoked mesh peer node: {peer}"));
                }
                if !tls.cfg().allow_unknown_peers && self.registry.get_node(peer).is_none() {
                    return Err(anyhow!("unregistered mesh peer node: {peer}"));
                }
            }

            self.handle_stream(inbound, peer_node_id).await
        } else {
            self.handle_stream(inbound, None).await
        }
    }

    pub(crate) async fn handle_stream<S>(
        &self,
        mut inbound: S,
        peer_node_id: Option<NodeId>,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let env = read_envelope(&mut inbound).await?;
        // P1-4 §2.4 version gate: 1 = existing frame format, 2 = padding-capable
        // version (PAD_ENVELOPE_VERSION); relayed frames get no added padding
        // (aligned with UDP-face D-16 ruling), downstream re-encodes as version=1
        if env.version != MESH_ENVELOPE_VERSION && env.version != PAD_ENVELOPE_VERSION {
            return Err(anyhow!("unsupported mesh envelope version {}", env.version));
        }
        if env.path.is_empty() {
            return Err(anyhow!("empty mesh path"));
        }

        if let Some(peer) = &peer_node_id {
            tracing::debug!(
                target: "rillane::mesh::transport",
                peer = %peer,
                local = %self.local_node_id,
                "mesh data-plane accepted connection"
            );
        }

        if env.path[0] != self.local_node_id {
            return Err(anyhow!(
                "mesh envelope path[0] mismatch: expected {}, got {}",
                self.local_node_id,
                env.path[0]
            ));
        }

        if env.path.len() == 1 {
            if !matches!(self.local_role, NodeRole::Exit | NodeRole::Hybrid) {
                return Err(anyhow!(
                    "node role {} cannot act as exit (target hop)",
                    self.local_role
                ));
            }
            if let Some(peer) = &peer_node_id {
                self.registry
                    .record_link_connection(peer, &self.local_node_id);
            }
            // Final hop: connect to the real target.
            let mut out = match connect_target(&env.target_host, env.target_port).await {
                Ok(v) => v,
                Err(e) => {
                    if let Some(peer) = &peer_node_id {
                        self.registry.record_link_error(peer, &self.local_node_id);
                    }
                    return Err(e);
                }
            };
            let (up, down) = match copy_bidirectional_with_sizes(
                &mut inbound,
                &mut out,
                rillane_core::performance::relay_buffer(),
                rillane_core::performance::relay_buffer(),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    if let Some(peer) = &peer_node_id {
                        self.registry.record_link_error(peer, &self.local_node_id);
                        self.registry.record_link_error(&self.local_node_id, peer);
                    }
                    return Err(e.into());
                }
            };
            if let Some(peer) = &peer_node_id {
                self.registry
                    .record_link_bytes(peer, &self.local_node_id, up);
                self.registry
                    .record_link_bytes(&self.local_node_id, peer, down);
            }
            return Ok(());
        }

        if !matches!(self.local_role, NodeRole::Relay | NodeRole::Hybrid) {
            return Err(anyhow!(
                "node role {} cannot act as relay (forward hop)",
                self.local_role
            ));
        }

        // Relay hop: forward to next node.
        let next = env.path[1].clone();
        if let Some(next_rec) = self.registry.get_node(&next) {
            if next_rec.role == NodeRole::Client {
                return Err(anyhow!("invalid next hop role client: {next}"));
            }
        }
        if let Some(peer) = &peer_node_id {
            self.registry
                .record_link_connection(peer, &self.local_node_id);
        }
        self.registry
            .record_link_connection(&self.local_node_id, &next);
        let next_addr = self
            .registry
            .get_node_addr(&next)
            .ok_or_else(|| anyhow!("next hop {next} not found in registry"))?;

        let mut outbound = match self.connect_next(next_addr).await {
            Ok(v) => v,
            Err(e) => {
                self.registry.record_link_error(&self.local_node_id, &next);
                if let Some(peer) = &peer_node_id {
                    self.registry.record_link_error(peer, &self.local_node_id);
                }
                return Err(e);
            }
        };
        let fwd = MeshEnvelope::new(
            env.flow_id,
            env.target_host,
            env.target_port,
            env.path[1..].to_vec(),
        );
        write_envelope(&mut outbound, &fwd).await?;

        let (up, down) = match copy_bidirectional_with_sizes(
            &mut inbound,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.registry.record_link_error(&self.local_node_id, &next);
                self.registry.record_link_error(&next, &self.local_node_id);
                if let Some(peer) = &peer_node_id {
                    self.registry.record_link_error(peer, &self.local_node_id);
                    self.registry.record_link_error(&self.local_node_id, peer);
                }
                return Err(e.into());
            }
        };
        self.registry
            .record_link_bytes(&self.local_node_id, &next, up);
        self.registry
            .record_link_bytes(&next, &self.local_node_id, down);
        if let Some(peer) = &peer_node_id {
            self.registry
                .record_link_bytes(peer, &self.local_node_id, up);
            self.registry
                .record_link_bytes(&self.local_node_id, peer, down);
        }
        Ok(())
    }

    pub(crate) async fn connect_next(&self, addr: SocketAddr) -> Result<Box<dyn MeshStream>> {
        // net_mark unified dialing (SO_MARK escape face, networking.md §2; default 0 is a no-op)
        let stream = rillane_core::net_mark::connect_tcp(addr).await?;
        if let Some(tls) = &self.tls {
            let s = tls.connect(stream).await?;
            Ok(Box::new(s))
        } else {
            Ok(Box::new(stream))
        }
    }

    pub async fn dial_and_tunnel(
        &self,
        next_hop: &NodeId,
        envelope: &MeshEnvelope,
        io: &mut dyn IoStream,
        pad_spec: Option<&rillane_core::PaddingSpec>,
        flow_id: &rillane_core::FlowId,
    ) -> Result<()> {
        let addr = self
            .registry
            .get_node_addr(next_hop)
            .ok_or_else(|| anyhow!("next hop {next_hop} not found in registry"))?;
        self.registry
            .record_link_connection(&self.local_node_id, next_hop);
        let mut stream = match self.connect_next(addr).await {
            Ok(v) => v,
            Err(e) => {
                self.registry
                    .record_link_error(&self.local_node_id, next_hop);
                return Err(e);
            }
        };
        // P1-4 §4.2: execution point = after serialization, before writing to the
        // wire -- absent spec (unselected/parse failure E9) means legacy write_envelope;
        // on hit, write a padded frame (length hitting the target shape)
        let payload = match pad_spec {
            Some(spec) => pad_envelope_frame(envelope, spec, flow_id)?,
            None => None,
        };
        match payload {
            Some(padded) => write_frame(&mut stream, &padded).await?,
            None => write_envelope(&mut stream, envelope).await?,
        }
        let (up, down) = match copy_bidirectional_with_sizes(
            io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.registry
                    .record_link_error(&self.local_node_id, next_hop);
                self.registry
                    .record_link_error(next_hop, &self.local_node_id);
                return Err(e.into());
            }
        };
        self.registry
            .record_link_bytes(&self.local_node_id, next_hop, up);
        self.registry
            .record_link_bytes(next_hop, &self.local_node_id, down);
        Ok(())
    }

    // ── P0-4 §4: UDP-face datagram handling (called by serve_udp; direct in tests) ──

    /// Single datagram handling (§4 state machine): decode -> dispatch to uplink
    /// FULL/CACHED or downlink return flow. Forwarding and replies share the
    /// node-level shared face socket `sock` (§1/D-2: neighbor-hop source addresses
    /// are stable).
    pub async fn handle_udp_datagram(
        &self,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        buf: &[u8],
    ) -> Result<()> {
        let face = self
            .udp
            .as_ref()
            .ok_or_else(|| anyhow!("mesh UDP face not enabled (call with_udp first)"))?;
        // §4 step 1 + §13-3: decode rejection/oversize -> malformed drop
        if buf.len() > UDP_ENVELOPE_MAX {
            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!(
                "udp envelope: datagram of {} bytes exceeds upper bound {} (§13-3)",
                buf.len(),
                UDP_ENVELOPE_MAX
            );
        }
        let env = match decode_udp_envelope(buf) {
            Ok(v) => v,
            Err(e) => {
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        // P2-7 M1 §3.4/§3.7 E4: anti-replay window (after decode, before dispatch;
        // v1 frames with seq_present=false fail-open); replay/out-of-window silently
        // dropped and counted -- §3.6 reject-and-count invariant (not mixed with
        // malformed/unknown_flow)
        if !face.replay_check(env.flow_id, env.dir, env.seq, env.seq_present) {
            face.metrics.replay_dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        match env.dir {
            UdpDir::Up => self.udp_uplink(face, sock, from, env).await,
            UdpDir::Down => self.udp_downlink(face, sock, env).await,
        }
    }

    /// Uplink (dir=Up) state machine (§4 steps 2-4).
    pub(crate) async fn udp_uplink(
        &self,
        face: &Arc<UdpFace>,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        env: UdpEnvelope,
    ) -> Result<()> {
        match env.path_mode {
            UdpPathMode::Full => {
                // The §4 step 2 path check applies only to FULL: CACHED structurally
                // never has a path field (§4 step 2 lists it before the branch, but per
                // step 4's CACHED semantics the nonempty/alignment checks are only
                // decidable for FULL).
                if env.path.is_empty() {
                    anyhow::bail!("udp: FULL path empty (already forbidden on encode, defensive)");
                }
                if env.path[0] != self.local_node_id {
                    anyhow::bail!(
                        "udp envelope path[0] mismatch: expected {}, got {}",
                        self.local_node_id,
                        env.path[0]
                    );
                }
                if !matches!(
                    self.local_role,
                    NodeRole::Relay | NodeRole::Hybrid | NodeRole::Exit
                ) {
                    anyhow::bail!("node role {} cannot act as udp face", self.local_role);
                }
                if env.path.len() == 1 {
                    if !matches!(self.local_role, NodeRole::Exit | NodeRole::Hybrid) {
                        anyhow::bail!(
                            "node role {} cannot act as exit (target hop)",
                            self.local_role
                        );
                    }
                    self.exit_uplink(face, sock, from, env, true).await
                } else {
                    // Relay forwarding (§4 step 3 / D-4): strip self and re-encode,
                    // do not downgrade to CACHED. Role in {Relay, Hybrid} -- §4 does not
                    // spell out this check, but it matches the TCP-face forward hop
                    // semantics (same point in handle_stream): exit-only nodes do not relay.
                    if !matches!(self.local_role, NodeRole::Relay | NodeRole::Hybrid) {
                        anyhow::bail!(
                            "node role {} cannot act as relay (forward hop)",
                            self.local_role
                        );
                    }
                    let next = env.path[1].clone();
                    if let Some(rec) = self.registry.get_node(&next) {
                        if rec.role == NodeRole::Client {
                            anyhow::bail!("invalid next hop role client: {next}");
                        }
                    }
                    let next_addr = self
                        .registry
                        .get_node_addr(&next)
                        .ok_or_else(|| anyhow!("next hop {next} not found in registry"))?;
                    let first = !face.contains(&env.flow_id);
                    face.associate(env.flow_id, Some((next.clone(), next_addr)), from);
                    let fwd = UdpEnvelope {
                        version: env.version,
                        dir: UdpDir::Up,
                        flow_id: env.flow_id,
                        target_host: env.target_host,
                        target_port: env.target_port,
                        path_mode: UdpPathMode::Full,
                        hop_index: env.hop_index.saturating_add(1), // §14-1 +1 per hop
                        // P2-7 M1 §3.3: forwarding preserves the inbound seq (end-to-end
                        // semantics, not per-hop renumbering)
                        seq: env.seq,
                        seq_present: env.seq_present,
                        path: env.path[1..].to_vec(),
                        payload: env.payload,
                    };
                    let wire = match encode_udp_envelope(&fwd) {
                        Ok(w) => w,
                        Err(e) => {
                            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                            return Err(e);
                        }
                    };
                    if let Err(e) = sock.send_to(&wire, &next_addr).await {
                        self.registry.record_link_error(&self.local_node_id, &next);
                        return Err(e.into());
                    }
                    if first {
                        // §7: record_link_connection is recorded once only for the FULL first packet
                        self.registry
                            .record_link_connection(&self.local_node_id, &next);
                    }
                    self.registry
                        .record_link_bytes(&self.local_node_id, &next, wire.len() as u64);
                    face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            }
            UdpPathMode::Cached => {
                // §4 step 4: look up the cache; miss = unknown_flow drop (touch already
                // counted, §10 T4)
                let Some(entry) = face.cache.touch(&env.flow_id) else {
                    return Ok(());
                };
                match entry.next_hop {
                    None => self.exit_uplink(face, sock, from, env, false).await,
                    Some((next, next_addr)) => {
                        if env.hop_index >= MAX_UDP_HOPS {
                            // §14-1: circuit breaker for CACHED loops
                            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                            anyhow::bail!(
                                "udp: hop_index {} exceeds bound {MAX_UDP_HOPS} (§14-1 loop breaker)",
                                env.hop_index
                            );
                        }
                        let fwd = UdpEnvelope {
                            version: env.version,
                            dir: UdpDir::Up,
                            flow_id: env.flow_id,
                            target_host: env.target_host,
                            target_port: env.target_port,
                            path_mode: UdpPathMode::Cached,
                            hop_index: env.hop_index + 1, // already passed the bound check
                            seq: env.seq,
                            seq_present: env.seq_present, // §3.3 forwarding preserves seq
                            path: env.path,               // CACHED always empty
                            payload: env.payload,
                        };
                        let wire = match encode_udp_envelope(&fwd) {
                            Ok(w) => w,
                            Err(e) => {
                                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                                return Err(e);
                            }
                        };
                        if let Err(e) = sock.send_to(&wire, &next_addr).await {
                            self.registry.record_link_error(&self.local_node_id, &next);
                            return Err(e.into());
                        }
                        self.registry.record_link_bytes(
                            &self.local_node_id,
                            &next,
                            wire.len() as u64,
                        );
                        face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Downlink (dir=Down, received by relay) (§4 downlink): look up cache ->
    /// `send_to(cache.prev)`; re-encoding only +1 hop_index (CACHED has no path field,
    /// path untouched); miss -> unknown_flow drop.
    pub(crate) async fn udp_downlink(
        &self,
        face: &Arc<UdpFace>,
        sock: &Arc<UdpSocket>,
        env: UdpEnvelope,
    ) -> Result<()> {
        let Some(entry) = face.cache.touch(&env.flow_id) else {
            return Ok(());
        };
        if env.hop_index >= MAX_UDP_HOPS {
            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!(
                "udp: hop_index {} exceeds bound {MAX_UDP_HOPS} (§14-1 loop breaker)",
                env.hop_index
            );
        }
        let fwd = UdpEnvelope {
            version: env.version,
            dir: UdpDir::Down,
            flow_id: env.flow_id,
            target_host: env.target_host,
            target_port: env.target_port,
            path_mode: env.path_mode,
            hop_index: env.hop_index.saturating_add(1), // §14-1: +1 per relay (symmetric uplink/downlink)
            seq: env.seq,
            seq_present: env.seq_present, // §3.3 forwarding preserves seq
            path: env.path,
            payload: env.payload,
        };
        let wire = match encode_udp_envelope(&fwd) {
            Ok(w) => w,
            Err(e) => {
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        // Reply via the shared face socket (§1/D-2: stable source address toward the
        // previous hop). The registry has no addr->node reverse lookup, so the downlink
        // direction does not record record_link_bytes -- consistent with the TCP face's
        // "only account for known node id directions" policy.
        sock.send_to(&wire, &entry.prev).await?;
        face.metrics.forwarded_down.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Exit branch (§4): one connected socket per flow toward the real target
    /// (reusing P0-3 LocalRelay semantics); the downlink task encapsulates replies
    /// from the shared face socket (§13-1 lifecycle).
    /// `is_full` = FULL re-association (insert/refresh cache); the CACHED touch has
    /// already been done upstream.
    pub(crate) async fn exit_uplink(
        &self,
        face: &Arc<UdpFace>,
        face_sock: &Arc<UdpSocket>,
        from: SocketAddr,
        env: UdpEnvelope,
        is_full: bool,
    ) -> Result<()> {
        let target = (env.target_host.clone(), env.target_port);
        let existing_target = face.flows.get(&env.flow_id).map(|f| f.target.clone());
        let need_create = existing_target.as_ref() != Some(&target);
        if need_create {
            // §13-4: FULL re-association to a new target -> retire the old socket/task
            // first, then rebuild the flow for the new target. Re-association keeps the
            // old down_seq to continue (anti-replay window must not reset to zero; see
            // ExitFlow.down_seq)
            let resumed_down_seq = existing_target
                .as_ref()
                .and_then(|_| face.flows.get(&env.flow_id))
                .map(|f| Arc::clone(&f.down_seq))
                .unwrap_or_else(|| Arc::new(AtomicU32::new(0)));
            if existing_target.is_some() {
                face.retire_flow(&env.flow_id);
            }
            // §7: the flow's first outbound bytes from exit go through quota; Err -> drop
            // (do not tear down the chain). The counter field is not in §13-2, to be
            // decided in the P0-5 observation round; not mixed into malformed.
            self.registry
                .check_quota(&self.local_node_id, env.payload.len() as u64)?;
            // §13-5 single-task loop: lookup_host gets a bounded timeout (see
            // EXIT_LOOKUP_TIMEOUT); unresolvable hosts no longer block the whole face
            // indefinitely -- timeout/no-address is treated as a drop (FULL retransmit
            // rebuilds).
            let addr = match tokio::time::timeout(
                self.dns_lookup_timeout,
                lookup_host((env.target_host.as_str(), env.target_port)),
            )
            .await
            {
                Ok(Ok(mut addrs)) => addrs.next().ok_or_else(|| {
                    anyhow!(
                        "no resolved address for {}:{}",
                        env.target_host,
                        env.target_port
                    )
                })?,
                Ok(Err(e)) => {
                    return Err(anyhow!(
                        "dns lookup failed for {}:{}: {e}",
                        env.target_host,
                        env.target_port
                    ));
                }
                Err(_) => {
                    return Err(anyhow!(
                        "dns lookup timed out for {}:{}",
                        env.target_host,
                        env.target_port
                    ));
                }
            };
            let bind_addr = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let flow_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            flow_sock.connect(addr).await?;
            if let Err(e) = flow_sock.send(&env.payload).await {
                // Target unreachable: the table entry is not yet established, drop the socket directly (no §13-1 reclaim needed)
                return Err(e.into());
            }
            if is_full {
                face.associate(env.flow_id, None, from);
            }
            // P2-7 M1 §3.3: the downlink sequence source is created with the flow;
            // re-association keeps the old value to continue -- resetting to zero while
            // the client window is not yet removed would be judged backward-rejected
            // (transient drops); continuing has no gap.
            let down_seq = resumed_down_seq;
            let task = tokio::spawn(exit_downlink_loop(
                Arc::clone(face),
                Arc::clone(&flow_sock),
                Arc::clone(face_sock),
                env.flow_id,
                target.clone(),
                down_seq.clone(),
            ));
            face.flows.insert(
                env.flow_id,
                ExitFlow {
                    sock: flow_sock,
                    task,
                    target,
                    down_seq,
                },
            );
        } else if is_full {
            // Re-association: same flow, same target -> only refresh prev/expiry (§3/§13-4)
            face.associate(env.flow_id, None, from);
        }
        if !need_create {
            // Take the Arc before awaiting -- avoid holding a DashMap Ref across await
            // (the downlink task may concurrently remove).
            // P1 fix: need_create=false only guarantees the entry exists at read time;
            // the downlink task on a separate worker may concurrently forget_flow
            // between two gets (§13-1 trigger point 2). Previously an .expect panic here
            // would kill the whole serve_udp task -- UDP face down for the entire node.
            // Hit -> send directly; miss = entry concurrently torn down -> drop this
            // packet (the client resends FULL within <=30s/64 packets to rebuild, §5;
            // UDP semantics tolerate loss), never panic.
            face.send_existing_flow(&env.flow_id, &env.payload).await?;
            return Ok(());
        }
        face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    // ── P0-4 §4/§13-5: same-port dual-stack UDP serve (shares listen_address with TCP spawn) ──

    /// Single-task serve loop: `recv_from -> handle_udp_datagram` sequential
    /// processing, no per-packet spawn (§13-5/D-11); the once-per-second lazy sweep is
    /// folded into this loop (§3: not a separate task).
    pub fn spawn_udp(self: &Arc<Self>, bind: SocketAddr) -> JoinHandle<Result<()>> {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.serve_udp(bind).await })
    }

    pub(crate) async fn serve_udp(&self, bind: SocketAddr) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(bind).await?);
        let face = self
            .udp
            .as_ref()
            .ok_or_else(|| anyhow!("mesh UDP face not enabled (call with_udp before spawn_udp)"))?;
        let mut buf = vec![0u8; 65535];
        let mut last_sweep = Instant::now();
        loop {
            // timeout polls recv first (a packet is always taken); the lazy sweep only
            // triggers after a full second with no packet -- under continuous traffic the
            // last_sweep catch-up sweep keeps the "once per second" bound from drifting
            // under load.
            match tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if let Err(e) = self.handle_udp_datagram(&sock, from, &buf[..n]).await {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh UDP datagram dropped"
                        );
                    }
                    if last_sweep.elapsed() >= Duration::from_secs(1) {
                        face.sweep();
                        last_sweep = Instant::now();
                    }
                }
                Ok(Err(e)) => {
                    // Transient errors (EINTR signal interrupt / ENOBUFS buffer
                    // exhausted / EAGAIN would-block) do not terminate the serve task
                    // -- otherwise one transient failure stalls UDP for the whole face.
                    if is_transient_recv_error(&e) {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh UDP recv_from transient error, skipping this packet"
                        );
                        continue;
                    }
                    return Err(e.into());
                }
                Err(_) => {
                    face.sweep();
                    last_sweep = Instant::now();
                }
            }
        }
    }
}

async fn connect_target(host: &str, port: u16) -> Result<TcpStream> {
    // lookup_host accepts "host:port" and yields SocketAddr entries.
    let mut addrs = lookup_host((host, port)).await?;
    let addr = addrs
        .next()
        .ok_or_else(|| anyhow!("no resolved address for {host}:{port}"))?;
    // Resolution keeps lookup_host first-address semantics; the connect side uses
    // net_mark unified dialing (SO_MARK escape face, networking.md §2; default 0 is a no-op)
    Ok(rillane_core::net_mark::connect_tcp(addr).await?)
}

pub(crate) async fn read_envelope<R>(stream: &mut R) -> Result<MeshEnvelope>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let len = stream.read_u32().await? as usize;
    if len == 0 || len > MAX_HEADER_BYTES {
        return Err(anyhow!("invalid mesh header length {}", len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    // P1-4 §2.4: receive-side padding removal (unpadded frames use pure JSON parsing, consistent with legacy behavior)
    decode_envelope_payload(&buf)
}

pub(crate) async fn write_envelope<W>(stream: &mut W, env: &MeshEnvelope) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let buf = encode_mesh_envelope_binary(env)?;
    write_frame(stream, &buf).await
}

/// P1-4 §2.4: `[len: u32][payload]` frame write (shared by envelopes and padded frames).
/// P3-5 performance-io.md §2-D2: two-segment `write_vectored` submission + short-write
/// advancement -- plaintext TcpStream commits in one syscall; rustls `TlsStream` has no
/// vectored implementation (`is_write_vectored()=false`), tokio's default falls back
/// to single-segment writes, behaviorally equivalent to the current two `write_all`
/// calls. A zero-byte short write is reported as connection closed.
pub(crate) async fn write_frame<W>(stream: &mut W, payload: &[u8]) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if payload.len() > MAX_HEADER_BYTES {
        return Err(anyhow!("mesh header too large: {} bytes", payload.len()));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    let parts: [&[u8]; 2] = [&len_be, payload];
    let (mut si, mut so) = (0usize, 0usize);
    while si < parts.len() {
        let cur = &parts[si][so..];
        let next = parts.get(si + 1).copied().unwrap_or(&[]);
        let bufs = [std::io::IoSlice::new(cur), std::io::IoSlice::new(next)];
        let n = stream.write_vectored(&bufs).await?;
        if n == 0 {
            return Err(anyhow!(
                "mesh frame write: wrote 0 bytes (connection closed)"
            ));
        }
        let mut rem = n;
        while rem > 0 && si < parts.len() {
            let avail = parts[si].len() - so;
            if rem < avail {
                so += rem;
                rem = 0;
            } else {
                rem -= avail;
                si += 1;
                so = 0;
            }
        }
    }
    Ok(())
}

fn peer_node_id_from_server_tls_stream(
    stream: &tokio_rustls::server::TlsStream<TcpStream>,
) -> Result<NodeId> {
    let conn = stream.get_ref().1;
    let certs = conn.peer_certificates().ok_or_else(|| {
        anyhow!("mTLS client auth required but peer did not present a certificate")
    })?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("peer certificate chain is empty"))?;
    let (_, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| anyhow!("invalid peer certificate: {e}"))?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .ok_or_else(|| anyhow!("peer certificate missing CommonName (CN)"))?
        .as_str()
        .map_err(|_| anyhow!("peer certificate CN is not valid UTF-8"))?;
    Ok(cn.to_string())
}
