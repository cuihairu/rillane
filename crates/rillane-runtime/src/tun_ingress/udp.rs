//! UDP uplink plane: bypass decision, first-packet attribution/route/
//! associate, established-flow send, and failure classification.
//!
//! Split out of `tun_ingress.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl TunIngress {
    /// Uplink packet handling: count -> bypass -> dispatch by proto (TCP dropped before T4 + counted)
    pub(crate) async fn handle_uplink(
        &self,
        pkt: Bytes,
        info: PacketInfo,
        downlink_tx: &mpsc::Sender<Bytes>,
    ) {
        {
            let mut st = self.stats.lock().unwrap();
            st.packets_received += 1;
            st.bytes_received += pkt.len() as u64;
        }
        let Some(dst_ip) = info.dst_ip else {
            self.increment_parse_errors();
            return;
        };
        // Bypass (in-process fallback, §2.7)
        if self.matches_bypass(dst_ip).await {
            self.increment_bypass_dropped();
            return;
        }
        if info.is_udp() {
            match parse_udp_datagram(&pkt) {
                Ok(dgram) => self.handle_udp_packet(dgram, downlink_tx).await,
                Err(e) => {
                    debug!(target: "rillane::tun", error = %e, "UDP datagram parse failed, dropped (E9)");
                    self.increment_parse_errors();
                }
            }
        } else if info.is_tcp() {
            self.handle_tcp_packet(pkt, downlink_tx).await;
        } else {
            // ICMP etc.: MVP drops + counts (E9)
            debug!(target: "rillane::tun", proto = ?info.protocol, "non-UDP/TCP packet dropped");
            self.increment_parse_errors();
        }
    }

    /// Bypass decision (§2.7 three sources): default rules (private/loopback/multicast) U
    /// user bypass_rules U auto-bypass set (egress/control/mesh/tun subnets)
    pub(crate) async fn matches_bypass(&self, dst: IpAddr) -> bool {
        if default_bypass_rules().iter().any(|r| r.matches(dst, None)) {
            return true;
        }
        if self
            .config
            .routing
            .bypass_rules
            .iter()
            .any(|r| r.matches(dst, None))
        {
            return true;
        }
        self.route_manager.lock().await.is_auto_bypass_ip(dst)
    }

    /// UDP uplink (§2.2): established flows send directly; first packet: attribute -> route -> associate -> evict ->
    /// insert -> spawn downlink task -> send (in exactly this order -- annotations precede routing so routing can honor
    /// process.* conditions; an entry is created only on successful association, leaving no residue on failure)
    pub(crate) async fn handle_udp_packet(
        &self,
        dgram: UdpDatagram<'_>,
        downlink_tx: &mpsc::Sender<Bytes>,
    ) {
        let src = SocketAddr::new(dgram.src, dgram.sport);
        let dst = SocketAddr::new(dgram.dst, dgram.dport);
        let key = TunFlowKey {
            proto: Proto::Udp,
            src,
            dst,
        };
        let mut target = udp_target(dst);

        // Established flow: renew + send directly (DashMap guards must not cross await -- clone relay before dropping)
        if let Some(entry) = self.flow_table.get(&key) {
            let relay = entry.relay.clone();
            let target = entry.target.clone();
            drop(entry);
            if let Some(relay) = relay {
                let now = Instant::now();
                if let Some(mut e) = self.flow_table.get_mut(&key) {
                    e.last_active = now;
                    e.expiry = now + Duration::from_secs(self.config.udp_idle_secs);
                }
                self.send_uplink(&relay, &key, &target, dgram.payload).await;
            }
            // relay = None: entry is being torn down, drop
            return;
        }

        // ---- First packet ----
        // 1. Process attribution (§2.5: scan only when Process rules are configured; a miss is counted, not an error)
        let process = if self.config.has_process_rules {
            let p = self.attributor.attribute(src, dst, SockProto::Udp).await;
            if p.is_none() {
                self.stats.lock().unwrap().process_attr_miss += 1;
            }
            p
        } else {
            None
        };
        let mut metadata = FlowMetadata::default();
        if let Some(p) = &process {
            metadata
                .annotations
                .insert("process.name".to_string(), p.comm.clone());
            metadata
                .annotations
                .insert("process.pid".to_string(), p.pid.to_string());
            // Windows face carries the full image path (Linux /proc face leaves it None)
            if let Some(path) = &p.path {
                metadata
                    .annotations
                    .insert("process.path".to_string(), path.clone());
            }
        }

        // G0-3 sniff: reassemble cross-packet QUIC Initial to extract SNI, overwrite target.host, then route by
        // domain (only QUIC carries domain semantics on the UDP plane; other UDP keeps the IP target).
        // Non-QUIC (NotInitial) / Initial without CRYPTO (NoCrypto) are still routed by IP
        // target; ordinary UDP first packets such as DNS are never dropped; routing is deferred only when fragments are incomplete.
        if let Some(mut sniffer) = self.quic_sniffers.get_mut(&key) {
            match sniffer.push(dgram.payload) {
                QuicSniffStep::NotInitial | QuicSniffStep::NoCrypto => {
                    self.quic_sniffers.remove(&key);
                }
                QuicSniffStep::Incomplete => {
                    debug!(target: "rillane::tun", dst = %dst, "QUIC ClientHello fragments incomplete");
                    return;
                }
                QuicSniffStep::Host(sni) => {
                    debug!(target: "rillane::tun", sni = %sni, dst = %dst, "TUN UDP sniffed QUIC SNI");
                    target.host.clone_from(&sni);
                    self.quic_sniffers.remove(&key);
                }
            }
        } else {
            let mut sniffer = QuicCryptoReassembler::new();
            match sniffer.push(dgram.payload) {
                QuicSniffStep::NotInitial | QuicSniffStep::NoCrypto => {}
                QuicSniffStep::Incomplete => {
                    self.quic_sniffers.insert(key, sniffer);
                    return;
                }
                QuicSniffStep::Host(sni) => {
                    debug!(target: "rillane::tun", sni = %sni, dst = %dst, "TUN UDP sniffed QUIC SNI");
                    target.host.clone_from(&sni);
                }
            }
        }

        // 2. Route (enter the engine with process.* annotations -- MatchCondition::Process takes effect here)
        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata,
        };
        let decision = match self.router().route(ctx.clone()).await {
            Ok(d) => d,
            Err(e) => {
                error!(target: "rillane::tun", error = %e, dst = %dst, "TUN UDP flow routing failed, packet dropped");
                return;
            }
        };

        // 3. Outbound association (no entry created on failure)
        let relay = match self.udp_connector.associate(ctx, &decision).await {
            Ok(r) => r,
            Err(e) => {
                error!(target: "rillane::tun", error = %e, dst = %dst, "TUN UDP associate failed, packet dropped");
                return;
            }
        };

        // 4. Flow table full -> evict earliest expiry (same as P0-4 R10)
        if self.flow_table.len() >= self.config.max_flows {
            self.evict_earliest();
        }

        // 5. Create entry + downlink task
        debug!(
            target: "rillane::tun",
            dst = %dst,
            node = ?decision.path,
            process = ?process.as_ref().map(|p| p.comm.as_str()),
            "TUN UDP flow established"
        );
        let now = Instant::now();
        let cancel = Arc::new(Notify::new());
        self.flow_table.insert(
            key,
            TunFlowEntry {
                decision,
                target: target.clone(),
                relay: Some(relay.clone()),
                process,
                last_active: now,
                expiry: now + Duration::from_secs(self.config.udp_idle_secs),
                cancel: cancel.clone(),
            },
        );
        let mtu = self.config.tun.mtu as usize;
        tokio::spawn(downlink_task(
            key,
            relay.clone(),
            cancel,
            Arc::clone(&self.flow_table),
            downlink_tx.clone(),
            Arc::clone(&self.stats),
            Arc::clone(&self.ipv4_id),
            mtu,
            self.config.udp_idle_secs,
        ));

        // 6. Send the first packet payload uplink
        self.send_uplink(&relay, &key, &target, dgram.payload).await;
    }

    /// Uplink send + classify_failure handling (P0-3 §3.6): Route-family errors remove the mapping for re-routing,
    /// Timeout/Connection-family errors keep the mapping for idle reclaim
    pub(crate) async fn send_uplink(
        &self,
        relay: &Arc<dyn UdpRelay>,
        key: &TunFlowKey,
        target: &FlowTarget,
        payload: &[u8],
    ) {
        if let Err(e) = relay.send_to(target, payload).await {
            match classify_failure(&e) {
                FailureType::Route => {
                    debug!(target: "rillane::tun", error = %e, "uplink Route-family failure, removing mapping");
                    if let Some((_, entry)) = self.flow_table.remove(key) {
                        entry.cancel.notify_one();
                    }
                }
                ft => {
                    debug!(target: "rillane::tun", error = %e, ?ft, "uplink failure, mapping kept for idle reclaim");
                }
            }
        }
    }
}
