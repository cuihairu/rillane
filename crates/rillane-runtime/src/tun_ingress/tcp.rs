//! TCP uplink plane: SYN ingest, sticky route decision, poll-output
//! collection, and the Established handoff into `FlowOutput`.
//!
//! Split out of `tun_ingress.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl TunIngress {
    /// TCP uplink (§2.4/§2.9): first SYN attribution + sticky route -> ingest; SYN retransmits/other
    /// packets are ingested directly; poll outputs (downlink segments + Established handoff list) are collected uniformly
    pub(crate) async fn handle_tcp_packet(&self, pkt: Bytes, downlink_tx: &mpsc::Sender<Bytes>) {
        let seg = match parse_tcp_segment(&pkt) {
            Ok(s) => s,
            Err(e) => {
                debug!(target: "rillane::tun", error = %e, "TCP segment parse failed, dropped (E9)");
                self.increment_parse_errors();
                return;
            }
        };
        let server = SocketAddr::new(seg.dst, seg.dport);
        let key = TcpFlowKey {
            app: SocketAddr::new(seg.src, seg.sport),
            server,
        };
        let is_first_syn = seg.syn && !seg.ack;
        let outcome = if is_first_syn && !self.tcp.has_flow(&key) {
            if self.tcp.active_count() >= self.config.max_flows {
                warn!(
                    target: "rillane::tun",
                    server = %server,
                    max = self.config.max_flows,
                    "TCP flow table full, rejecting new connection"
                );
                return;
            }
            let Some((decision, process)) = self.tcp_route_decision(key.app, server, None).await
            else {
                return; // route failure: drop SYN (app retransmits or gives up, same as E9)
            };
            self.tcp.ingest_syn(pkt, key, decision, process)
        } else {
            // SYN retransmit (decision already sticky, no re-route) / mid-handshake / mid-stream join -- feed stack directly
            self.tcp.ingest(pkt, server.port())
        };
        match outcome {
            Ok(o) => self.tcp_finish(o, downlink_tx).await,
            Err(e) => {
                debug!(target: "rillane::tun", error = %e, "TCP stack ingest failed, dropped (E9)");
                self.increment_parse_errors();
            }
        }
    }

    /// TCP decision (§2.4 first SYN sticky; on Established fallback `known` carries SYN-side attribution):
    /// attribute (if needed) -> process.* annotations -> route. Returns None on failure (caller drops packet/flow)
    pub(crate) async fn tcp_route_decision(
        &self,
        app: SocketAddr,
        server: SocketAddr,
        known: Option<ProcessInfo>,
    ) -> Option<(RouteDecision, Option<ProcessInfo>)> {
        let mut process = known;
        if process.is_none() && self.config.has_process_rules {
            process = self.attributor.attribute(app, server, SockProto::Tcp).await;
            if process.is_none() {
                self.stats.lock().unwrap().process_attr_miss += 1;
            }
        }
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
        let ctx = FlowContext {
            id: FlowId::new(),
            target: tcp_target(server),
            metadata,
        };
        match self.router().route(ctx).await {
            Ok(d) => Some((d, process)),
            Err(e) => {
                error!(target: "rillane::tun", error = %e, server = %server, "TUN TCP flow routing failed, packet dropped");
                None
            }
        }
    }

    /// Poll output collection: downlink segments into the channel (run loop writes to tun; tests drive the same path) +
    /// Established handoff (spawn forward)
    pub(crate) async fn tcp_finish(&self, outcome: TcpOutcome, downlink_tx: &mpsc::Sender<Bytes>) {
        for pkt in outcome.tx_packets {
            if downlink_tx.send(pkt).await.is_err() {
                return; // run loop has exited -- no sink for further outputs
            }
        }
        for est in outcome.established {
            self.spawn_tcp_forward(est).await;
        }
    }

    /// Extra TCP stack poll (run loop TcpKick/Sweep arms; tests drive the same path)
    pub(crate) async fn drive_tcp(&self, downlink_tx: &mpsc::Sender<Bytes>) {
        let outcome = self.tcp.drive();
        self.tcp_finish(outcome, downlink_tx).await;
    }

    /// Established handoff (§2.4): use the sticky decision when present, fall back to routing when missing (mid-stream
    /// join) -> Flow{target, io: SmolTcpStream, metadata} -> output.forward. The whole handoff
    /// completes in an independent spawn task (including the G0-3 sniff wait) -- it does not block the run loop.
    pub(crate) async fn spawn_tcp_forward(&self, est: EstablishedTcp) {
        let EstablishedTcp {
            handle,
            key,
            decision,
            process,
        } = est;
        let (decision, process) = match decision {
            Some(d) => (d, process),
            None => match self.tcp_route_decision(key.app, key.server, process).await {
                Some(pair) => pair,
                None => {
                    self.tcp.abort(handle);
                    return;
                }
            },
        };
        let Some(output) = self.flow_output.get().cloned() else {
            // Not injected (construction time): tear down the flow (app side receives FIN/RST)
            self.tcp.abort(handle);
            return;
        };
        let tcp = Arc::clone(&self.tcp);
        let router = Arc::clone(&self.router());
        // RIL-143: policy values copied into the spawn task (the task must not borrow self's lifetime)
        let sniff_policy = self.config.sniff.clone();
        let mut target = tcp_target(key.server);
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
        tokio::spawn(async move {
            // G0-3 sniff: after handoff the ClientHello often arrives in a separate segment after Established
            // detection, so a single peek is often empty. Briefly poll for data arrival here
            // (without blocking the run loop; peek does not consume data, the first packet stays readable by forward),
            // then extract SNI/Host, overwrite target.host, and re-route by domain.
            let mut sniffed_domain = None;
            // RIL-143 sniff gate: off / scope miss means zero peeks (no first-packet latency cost);
            // on-demand = sniff only when the target is an IP literal (routing plane has no domain evidence); on the TUN plane
            // targets are always literals, so the default = no change to existing behavior. Byte/time dual bounds come from
            // the policy (default 16389B/120ms); peek does not consume data and the first packet remains
            // readable by forward -- bounded and non-consuming.
            if sniff_policy.applies(
                target.host.parse::<std::net::IpAddr>().is_ok(),
                key.server.port(),
            ) {
                let peeked = tcp
                    // Upper bound fits one maximum TLS record (policy max_bytes, default 16384+5
                    // record header), so an overlong ClientHello is not truncated and `sniff_tls_sni`'s
                    // whole-record requirement is satisfied.
                    .peek_socket_with_wait(
                        handle,
                        sniff_policy.max_bytes as usize,
                        Duration::from_millis(sniff_policy.timeout_ms),
                    )
                    .await;
                if !peeked.is_empty() {
                    let sniffed = sniff_tls_sni(&peeked)
                        .map(|h| (h, "tls_sni"))
                        .or_else(|| sniff_http_host(&peeked).map(|h| (h, "http_host")));
                    if let Some((host, source)) = sniffed {
                        // Provenance contract (RIL-143): the domain annotation records its evidence source --
                        // SNI/Host are first-packet plaintext metadata; no HTTPS decryption,
                        // no PID inference, no crossing authentication boundaries.
                        metadata
                            .annotations
                            .insert("sniff.source".to_string(), source.to_string());
                        metadata
                            .annotations
                            .insert("sniff.domain".to_string(), host.clone());
                        target.host.clone_from(&host);
                        sniffed_domain = Some(host);
                    }
                }
            }
            let decision = if let Some(ref host) = sniffed_domain {
                let ctx = FlowContext {
                    id: FlowId::new(),
                    target: target.clone(),
                    metadata: metadata.clone(),
                };
                match router.route(ctx).await {
                    Ok(d) => d,
                    Err(e) => {
                        error!(
                            target: "rillane::tun",
                            error = %e,
                            server = %key.server,
                            sni = %host,
                            "TUN TCP post-sniff re-route failed, tearing down flow"
                        );
                        tcp.abort(handle);
                        return;
                    }
                }
            } else {
                decision
            };
            debug!(
                target: "rillane::tun",
                server = %key.server,
                node = ?decision.path,
                process = ?process.as_ref().map(|p| p.comm.as_str()),
                sni = ?sniffed_domain,
                "TUN TCP flow established (handoff)"
            );
            let flow = Flow {
                id: FlowId::new(),
                target,
                io: Box::new(SmolTcpStream::new(Arc::clone(&tcp), handle)),
                metadata,
            };
            let stack = Arc::clone(&tcp);
            if let Err(e) = output.forward(decision, flow).await {
                debug!(target: "rillane::tun", error = %e, "TUN TCP forward ended (error)");
            }
            stack.retire(handle);
        });
    }
}
