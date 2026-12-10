//! Device lifecycle and the §2.9 single-threaded packet loop.
//!
//! Split out of `tun_ingress.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change. Methods are `pub(crate)`
//! only because a child-module impl block is otherwise invisible to the
//! parent module and to `tests` -- the public API is unchanged.

use super::*;

impl TunIngress {
    /// Internal run method: device lifecycle + §2.9 packet loop + teardown
    pub(crate) async fn run_internal(self: Arc<Self>) -> Result<()> {
        // Up-front fail-fast: when set_endpoints was not injected (refactor drift/caller omission), fail at
        // startup with Err instead of panicking per packet at router()/flow_output at runtime.
        if self.flow_router.get().is_none() || self.flow_output.get().is_none() {
            anyhow::bail!(
                "flow_router/flow_output not injected -- call set_endpoints before run()"
            );
        }
        // tun guard held throughout (a single task exclusively owns the device; the foundation of the §2.9 event-enum pattern)
        let mut tun_guard = self.tun.lock().await;
        tun_guard
            .create_interface()
            .await
            .context("failed to create TUN interface")?;
        let iface_name = tun_guard.name().to_string();

        // §2.7 auto-bypass assembly: literal set (build time) U domain-resolution set (at run() start,
        // no DNS at build time) U tun subnet (built into RouteManager)
        let mut bypass = self.config.auto_bypass_literals.clone();
        for host in &self.config.auto_bypass_hosts {
            match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(addrs) => {
                    for a in addrs {
                        bypass.push(RouteDestination::host(a.ip()));
                    }
                }
                Err(e) => {
                    warn!(target: "rillane::tun", host = %host, error = %e, "auto-bypass host resolution failed (egress server reachability is the caller's responsibility)");
                }
            }
        }
        {
            let mut rm = self.route_manager.lock().await;
            rm.set_interface_name(iface_name.clone());
            rm.set_auto_bypass(bypass);
        }

        tun_guard
            .up_interface()
            .await
            .context("failed to bring up TUN interface")?;
        tun_guard
            .configure_ip()
            .await
            .context("failed to configure TUN IP")?;
        // §5 "startup apply = CLI apply": run() applies apply_desired(false) at startup
        // idempotently (same method as rillanectl route apply -- no two route write paths);
        // device up state is written back (consumed by the status endpoint).
        // RIL-044: bounded retry -- on Windows the netsh address set -> adapter row /
        // route.exe visibility window is real (first imac run hit it), on Linux the
        // first attempt succeeds and the retry is dead weight. apply_desired is
        // idempotent and self-rolling-back, so a failed attempt leaves no residue.
        {
            let rm = self.route_manager.lock().await;
            rm.set_device_up(true);
            let mut attempts = 0usize;
            loop {
                attempts += 1;
                match rm.apply_desired(false).await {
                    Ok(_) => break,
                    Err(f) if attempts < 5 => {
                        warn!(
                            target: "rillane::tun",
                            attempt = attempts,
                            error = %format!("{:#}", f.error),
                            "startup route apply failed, retrying"
                        );
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    Err(f) => {
                        return Err(f
                            .error
                            .context(format!("failed to apply routes ({attempts} attempts)")));
                    }
                }
            }
        }

        info!(target: "rillane::tun", name = %iface_name, "TunIngress started");

        let result = self.packet_loop(&mut tun_guard).await;

        // Teardown (reverse-order rollback; best effort, does not mask the main result)
        for entry in self.flow_table.iter() {
            entry.cancel.notify_one();
        }
        self.flow_table.clear();
        // T4: fully wind down the TCP stack (app connections exit with EOF; device is about to be destroyed, no more segments out)
        self.tcp.shutdown_all();
        {
            // Route restore + device state reset (after clear the device is nominally still up -- §5 "after clear
            // the data plane idles"; here at teardown the device is about to be destroyed, so the bookkeeping is zeroed too,
            // and a later CLI apply gets E10 instead of a bare ip error)
            let mut rm = self.route_manager.lock().await;
            if let Err(e) = rm.clear().await {
                warn!(target: "rillane::tun", error = %e, "failed to clear routes");
            }
            rm.set_device_up(false);
            rm.clear_interface_name();
        }
        if let Err(e) = tun_guard.down_interface().await {
            warn!(target: "rillane::tun", error = %e, "failed to bring down TUN interface");
        }
        if let Err(e) = tun_guard.destroy_interface().await {
            warn!(target: "rillane::tun", error = %e, "failed to destroy TUN interface");
        }
        drop(tun_guard);

        info!(target: "rillane::tun", name = %iface_name, "TunIngress stopped");
        result
    }

    /// §2.9 packet loop: single loop over three events -- read tun / write downlink / sweep
    pub(crate) async fn packet_loop(
        &self,
        tun_guard: &mut tokio::sync::MutexGuard<'_, PlatformTunProvider>,
    ) -> Result<()> {
        let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut warm = tokio::time::interval(NEIGHBOR_WARM_INTERVAL);
        warm.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            // No biased: random polling prevents read/write starvation in either direction (the guard is
            // exclusively held by this loop, so there is no lock contention surface)
            let event = tokio::select! {
                _ = self.shutdown.notified() => LoopEvent::Shutdown,
                read = tun_guard.read_packet() => LoopEvent::Read(read),
                pkt = downlink_rx.recv() => LoopEvent::Downlink(pkt),
                _ = sweep.tick() => LoopEvent::Sweep,
                _ = self.tcp.kick_notify().notified() => LoopEvent::TcpKick,
                _ = warm.tick() => LoopEvent::WarmNeighbors,
            };
            match event {
                LoopEvent::Shutdown => {
                    info!(target: "rillane::tun", "shutdown signal received, exiting packet loop");
                    break;
                }
                LoopEvent::Read(Ok((bytes, info))) => {
                    self.handle_uplink(bytes, info, &downlink_tx).await;
                }
                LoopEvent::Read(Err(e)) => {
                    // E8: device closed/error -> terminate (tun-dataplane.md §1.1)
                    error!(target: "rillane::tun", error = %e, "TUN packet read failed (E8), exiting packet loop");
                    break;
                }
                LoopEvent::Downlink(Some(bytes)) => {
                    let n = bytes.len();
                    if let Err(e) = tun_guard.write_packet(bytes).await {
                        error!(target: "rillane::tun", error = %e, "TUN packet write failed (E8), exiting packet loop");
                        break;
                    }
                    let mut st = self.stats.lock().unwrap();
                    st.packets_sent += 1;
                    st.bytes_sent += n as u64;
                }
                LoopEvent::Downlink(None) => break, // all downlink channel senders gone (defensive branch)
                LoopEvent::Sweep => {
                    self.sweep_expired_flows_at(Instant::now());
                    // TCP plane: idle reclaim + extra poll (§2.9 timer-driven progress -- retransmit/delayed ACK/
                    // close-state convergence reuse the existing sweep period, no separate timer task)
                    let n = self
                        .tcp
                        .sweep(Duration::from_secs(self.config.tcp_idle_secs));
                    if n > 0 {
                        debug!(target: "rillane::tun", evicted = n, "idle TCP flows expired and reclaimed");
                    }
                    self.drive_tcp(&downlink_tx).await;
                }
                LoopEvent::TcpKick => self.drive_tcp(&downlink_tx).await,
                LoopEvent::WarmNeighbors => self.warm_neighbors(&downlink_tx).await,
            }
        }
        Ok(())
    }
}
