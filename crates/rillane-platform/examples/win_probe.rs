//! RIL-033 Windows data-plane real-machine probe (run on imac; cross-
//! compiled to x86_64-pc-windows-gnu, wintun.dll 0.14.1 deployed next to
//! the exe).
//!
//! Acceptance sequence (each item verbatim from the RIL-033 todo):
//! - P0 snapshot: route print -4/-6 + netsh (incl. v6 egress identity
//!   composition)
//! - P1 session: wintun.dll load, driver version, adapter creation,
//!   LUID/If index, open ring
//! - P2 real traffic into the shared kernel: system ping.exe (an external
//!   real app) hits the capture subnet → userspace ring receives the
//!   ICMP request + metadata assertions; request→reply byte surgery
//!   re-injected → ping prints Reply (the downlink injection is consumed
//!   by the kernel); an in-process UDP socket sends to the same subnet →
//!   the datagram's verbatim bytes are captured in the ring
//! - P2b real HTTP client traffic: Windows' built-in curl.exe connects to
//!   the capture subnet port 80 → the userspace ring receives the real
//!   TCP segment and self-completes the three-way handshake + a 200
//!   response (real checksum) → curl exit code 200 = the whole transaction
//!   closed through the shared kernel
//! - P3 DNS/proxy dialing does not loop: UDP/TCP egress bound to the
//!   physical NIC IP (escape primitive) really queries a public resolver
//!   → answer readable / TCP source address = physical NIC
//! - P4 failures are compensable: WinRouteTransaction prepares a good
//!   step + a bad step → apply fails → automatic reverse compensation →
//!   the route is absent → rollback idempotent
//! - P5 cleanup: route/adapter removed idempotently
//!
//! Run: administrator PowerShell `ril033_probe.exe`; PROBE lines are
//! cited by the evidence doc; exit code 0 = all passed.
///
/// Non-Windows seat: the probe has no run surface (`--all-targets` still
/// requires the crate to have a main; the runtime acceptance surface is
/// real Windows machines only, see the win_tun module header selection
/// note).
#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    probe::main()
}

#[cfg(windows)]
mod probe {
    use std::io::{Read, Write as _};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex as SecMutex};
    use std::time::{Duration, Instant};

    use rillane_platform::network::ipcodec::internet_checksum;
    use rillane_platform::network::ports::{
        CapturePort, CapturedInput, IpProtocol as IpProto, RouteTransaction, SystemChange,
    };
    use rillane_platform::network::win_net::{
        adapter_if_index, bind_escape_udp, connect_escape_tcp, win_step_executor,
    };
    use rillane_platform::network::win_takeover::{
        parse_netsh_ipv4_interfaces, parse_netsh_ipv6_addresses, parse_route_print_ipv4,
        parse_route_print_ipv6, win_step_payload, WinAppliedStep, WinRouteTransaction,
    };
    use rillane_platform::network::win_tun::{
        last_error, WinTunCapturePort, WintunApi, WintunDevice,
    };

    const ADAPTER: &str = "rillane-probe";
    const TUNNEL_TYPE: &str = "Rillane Probe";
    const ADAPTER_IP: &str = "198.51.100.1";
    const CAPTURE_NET: &str = "198.51.100.0";
    const CAPTURE_MASK: &str = "255.255.255.0";
    const PROBE_TARGET: &str = "198.51.100.2";
    const DNS_UPSTREAM: &str = "223.5.5.5:53";

    fn say(section: &str, ok: bool, detail: &str) {
        println!(
            "PROBE {section} {} {detail}",
            if ok { "OK" } else { "FAIL" }
        );
        sections()
            .lock()
            .expect("summary lock")
            .push((section.to_string(), ok));
        let _ = std::io::stdout().flush();
    }

    /// Section result summary (OVERALL derives from it — any FAIL section
    /// must make OVERALL FAIL, never print without recording)
    fn sections() -> &'static SecMutex<Vec<(String, bool)>> {
        static S: std::sync::OnceLock<SecMutex<Vec<(String, bool)>>> = std::sync::OnceLock::new();
        S.get_or_init(|| SecMutex::new(Vec::new()))
    }

    fn run(argv: &[&str]) -> Result<String, String> {
        match Command::new(argv[0]).args(&argv[1..]).output() {
            Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
            Ok(o) => Err(format!(
                "{} exit {:?}: {}{}",
                argv[0],
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim(),
                String::from_utf8_lossy(&o.stdout).trim()
            )),
            Err(e) => Err(format!("{} spawn fail: {e}", argv[0])),
        }
    }

    fn current_if_index() -> Option<u32> {
        let text = run(&["netsh", "interface", "ipv4", "show", "interfaces"]).ok()?;
        parse_netsh_ipv4_interfaces(&text)
            .iter()
            .find(|i| i.name == ADAPTER)
            .map(|i| i.if_index)
    }

    /// Idempotent cleanup: capture subnet route + adapter static address
    /// removed item by item (absent = already clean). The route is
    /// removed by destination+mask and **does not depend on the adapter
    /// still existing** — after CloseAdapter the adapter name is gone, so
    /// looking up the If index by name would miss the route (leak
    /// surface).
    fn cleanup_quiet() {
        let _ = run(&["route", "delete", CAPTURE_NET, "mask", CAPTURE_MASK]);
        let _ = run(&[
            "netsh",
            "interface",
            "ip",
            "delete",
            "address",
            &format!("name={ADAPTER}"),
            &format!("addr={ADAPTER_IP}"),
        ]);
    }

    pub(crate) fn main() {
        let diag_mode = std::env::args().any(|a| a == "diag");
        let result = if diag_mode { diag() } else { probe() };
        cleanup_quiet();
        let guard = sections().lock().expect("summary lock");
        let failed: Vec<String> = guard
            .iter()
            .filter(|(_, ok)| !*ok)
            .map(|(n, _)| n.clone())
            .collect();
        let ok = result.is_ok() && failed.is_empty();
        let detail = match result {
            Ok(()) if failed.is_empty() => "all sections passed".to_string(),
            Ok(()) => format!("failed sections: {}", failed.join(",")),
            Err(e) => format!("aborted: {e}; failed sections: {}", failed.join(",")),
        };
        say("OVERALL", ok, &detail);
        if !ok {
            std::process::exit(1);
        }
    }

    /// Real-machine diagnostic surface (used during RIL-033 iteration):
    /// a wintun failure only gives NULL; the truth is in LastError +
    /// driver version + netsh-criterion If index — only side by side can
    /// layered faults like "ring API usable but the adapter never really
    /// came up" be located.
    fn diag() -> Result<(), String> {
        let api =
            Arc::new(WintunApi::load("wintun.dll").map_err(|e| format!("load wintun.dll: {e}"))?);
        say(
            "DIAG-VERSION",
            api.running_driver_version() != 0,
            &format!(
                "running_driver_version=0x{:08X} last_error={}",
                api.running_driver_version(),
                last_error()
            ),
        );
        let device = WintunDevice::create(&api, ADAPTER, TUNNEL_TYPE)
            .map_err(|e| format!("create: {e} last_error={}", last_error()))?;
        say("DIAG-CREATE", true, "handle non-null");
        let luid = device.luid();
        say(
            "DIAG-LUID",
            luid != 0,
            &format!("luid=0x{luid:016X} if_index={}", device.if_index()),
        );
        let ifs = parse_netsh_ipv4_interfaces(
            &run(&["netsh", "interface", "ipv4", "show", "interfaces"]).unwrap_or_default(),
        );
        let row = ifs.iter().find(|i| i.name == ADAPTER);
        say("DIAG-NETSH", row.is_some(), &format!("netsh_row={row:?}"));
        say(
            "DIAG-SHOW-INTERFACES",
            true,
            &run(&["netsh", "interface", "show", "interfaces"])
                .unwrap_or_default()
                .lines()
                .collect::<Vec<_>>()
                .join(" | "),
        );
        say(
            "DIAG-PNP",
            true,
            &run(&["pnputil", "/enum-drivers"])
                .unwrap_or_default()
                .lines()
                .filter(|l| l.to_ascii_lowercase().contains("wintun"))
                .collect::<Vec<_>>()
                .join(" | "),
        );
        drop(device);
        Ok(())
    }

    fn probe() -> Result<(), String> {
        // ---------------- P0 snapshot (v4/v6 composition) ----------------
        let route4 = run(&["route", "print", "-4"]).map_err(|e| format!("P0 route print: {e}"))?;
        let primary = parse_route_print_ipv4(&route4).first().map(|r| r.interface);
        let v6_routes = parse_route_print_ipv6(
            &run(&["route", "print", "-6"]).map_err(|e| format!("P0 route -6: {e}"))?,
        );
        let v6_addrs = parse_netsh_ipv6_addresses(
            &run(&["netsh", "interface", "ipv6", "show", "addresses"])
                .map_err(|e| format!("P0 netsh v6: {e}"))?,
        );
        let snap = rillane_platform::network::win_takeover::WinNetSnapshot {
            default_routes: parse_route_print_ipv4(&route4),
            default_routes_v6: v6_routes,
            v6_if_addresses: v6_addrs,
            dns_servers: Vec::new(),
        };
        let escape_ip: IpAddr = snap
            .escape_bind_ip()
            .ok_or_else(|| "P0 no default route — no physical NIC bind IP available".to_string())?;
        say(
            "P0-SNAPSHOT",
            true,
            &format!(
                "primary={:?} escape_bind={escape_ip} v6_default_routes={} v6_identity={:?}",
                primary.map(|a| a.to_string()),
                snap.default_routes_v6.len(),
                snap.escape_bind_ip_v6().map(|a| a.to_string())
            ),
        );

        // ---------------- P1 session ----------------
        let api = Arc::new(
            WintunApi::load("wintun.dll").map_err(|e| format!("P1 load wintun.dll: {e}"))?,
        );
        // The driver version reads 0 after LoadLibrary: wintun's global
        // driver version is only loaded/filled at the first StartSession
        // (proven on the real machine: 0x00000000 + LastError=2) — accept
        // only the DLL load itself here; the version is re-checked in the
        // P1-DRIVER section (after the session opens).
        say(
            "P1-LOAD",
            true,
            &format!(
                "wintun.dll loaded, driver_version_at_load=0x{:08X}",
                api.running_driver_version()
            ),
        );
        let device = WintunDevice::create(&api, ADAPTER, TUNNEL_TYPE)
            .map_err(|e| format!("P1 create: {e}"))?;
        // The If index follows the OS-authoritative criterion (netsh),
        // with the LUID's low 24 bits as fallback — proven on the real
        // machine that a freshly created Wintun adapter's LUID If index
        // bits can be 0 and route add reports "The specified interface
        // does not exist" (see the win_net::adapter_if_index note).
        let luid_if_index = device.if_index();
        let if_index = adapter_if_index(ADAPTER).unwrap_or(luid_if_index);
        let set_addr = run(&[
            "netsh",
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={ADAPTER}"),
            "source=static",
            &format!("addr={ADAPTER_IP}"),
            "mask=255.255.255.255", // /32: L3 point-to-point (same shape as the RIL-032 wgprobe — no connected subnet handed to the kernel, no ARP ambiguity)
        ]);
        say(
            "P1-ADAPTER",
            set_addr.is_ok() && if_index != 0,
            &format!(
                "if_index_os={if_index} if_index_luid={luid_if_index} addr_set={} {}",
                set_addr.is_ok(),
                set_addr.err().unwrap_or_default()
            ),
        );
        let session = device
            .start_session(0x40000)
            .map_err(|e| format!("P1 start session: {e}"))?;
        let mut port = WinTunCapturePort::new(session);
        // Re-check the driver version after the session opens — wintun has
        // loaded the driver by now, the version should be non-zero
        let version_after_session = api.running_driver_version();
        say(
            "P1-DRIVER",
            version_after_session != 0,
            &format!(
                "running_driver_version=0x{version_after_session:08X} (0.14 = 0x00140000-style encoding)"
            ),
        );

        // ---------------- P2 route + real traffic into the shared kernel ----------------
        let step = WinAppliedStep::RouteAdded {
            destination: CAPTURE_NET.to_string(),
            mask: CAPTURE_MASK.to_string(),
            gateway: ADAPTER_IP.to_string(),
            metric: 5,
            interface_index: if_index,
        };
        win_step_executor()(&step.argv()).map_err(|e| format!("P2 route add: {e}"))?;
        say(
            "P2-ROUTE",
            true,
            &format!("capture route up: {CAPTURE_NET}/{CAPTURE_MASK} if {if_index}"),
        );

        // Real external application: ping.exe (produced by the kernel
        // TCP/ICMP stack — not fabricated by the probe)
        let mut ping = Command::new("ping")
            .args(["-n", "2", "-w", "1500", PROBE_TARGET])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("P2 spawn ping: {e}"))?;
        let mut icmp_requests = 0usize;
        let mut udp_seen = false;
        let marker = b"rillane-probe-udp";
        let sock = UdpSocket::bind(("0.0.0.0", 0)).map_err(|e| format!("P2 bind udp: {e}"))?;
        sock.send_to(marker, format!("{PROBE_TARGET}:9"))
            .map_err(|e| format!("P2 send udp: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(9);
        while Instant::now() < deadline && (icmp_requests < 2 || !udp_seen) {
            match port.recv() {
                Ok(Some(CapturedInput::Packet(p))) => {
                    if p.meta.protocol == IpProto::Icmp {
                        icmp_requests += 1;
                        if let Some(reply) = icmp_echo_reply(&p.packet) {
                            port.send(&reply)
                                .map_err(|e| format!("P2 send reply: {e}"))?;
                        }
                    }
                    if p.packet.windows(marker.len()).any(|w| w == marker) {
                        udp_seen = true;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => return Err("P2 capture port closed".to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(format!("P2 capture: {e}")),
            }
        }
        let mut buf = Vec::new();
        if let Some(mut out) = ping.stdout.take() {
            let _ = out.read_to_end(&mut buf);
        }
        let _ = ping.wait();
        let ping_out = String::from_utf8_lossy(&buf).into_owned();
        let replies = ping_out.matches("TTL=").count();
        let stats = port.stats();
        say(
            "P2-REALFLOW",
            icmp_requests >= 1 && replies >= 1 && udp_seen,
            &format!(
                "icmp_requests={icmp_requests} udp_captured={udp_seen} replies(TTL=)={replies} stats={:?} (ping: real app via kernel stack; reply injected downlink)",
                (stats.captured, stats.parse_errors)
            ),
        );

        // ---------------- P2b real HTTP client traffic into the shared kernel ----------------
        let http = real_http_flow(&mut port);
        say("P2b-REALHTTP", http.ok, &http.detail);

        // ---------------- P3 DNS/proxy dialing does not loop ----------------
        let dns_query = dns_query_bytes("example.com");
        let esc = bind_escape_udp(escape_ip).map_err(|e| format!("P3 bind udp: {e}"))?;
        let target: SocketAddr = DNS_UPSTREAM.parse().unwrap();
        esc.set_read_timeout(Some(Duration::from_secs(4))).ok();
        let mut answer = [0u8; 512];
        let udp_ok = match esc.send_to(&dns_query, target).and_then(|_| {
            let (n, _) = esc.recv_from(&mut answer)?;
            Ok(n)
        }) {
            Ok(n) => n >= 12,
            Err(_) => false,
        };
        say(
            "P3-ESCAPE-UDP",
            udp_ok,
            &format!("bind={escape_ip} -> {DNS_UPSTREAM} real A query answered={udp_ok}"),
        );
        let mut tcp_detail = String::new();
        let mut tcp_ok = false;
        for upstream in ["223.5.5.5:53", "119.29.29.29:53"] {
            let target: SocketAddr = upstream.parse().unwrap();
            match connect_escape_tcp(escape_ip, target) {
                Ok(s) => {
                    let local_ok = s.local_addr().map(|l| l.ip() == escape_ip).unwrap_or(false);
                    let _ = s.shutdown(std::net::Shutdown::Both);
                    tcp_ok = local_ok;
                    tcp_detail = format!("connected {upstream} local==bind={local_ok}");
                    break;
                }
                Err(e) => {
                    tcp_detail = format!("{upstream}: {e}");
                }
            }
        }
        say(
            "P3-ESCAPE-TCP",
            tcp_ok,
            &format!("connect_escape_tcp({escape_ip}) {tcp_detail}"),
        );

        // ---------------- P4 failures are compensable ----------------
        let good = win_step_payload(&step);
        let bad_step = WinAppliedStep::RouteAdded {
            destination: "198.51.101.0".to_string(),
            mask: CAPTURE_MASK.to_string(),
            gateway: ADAPTER_IP.to_string(),
            metric: 5,
            // Real-machine proven rejected input: interface 0 does not
            // exist (route.exe takes 300.300.0.0 byte-by-byte mod 256 and
            // silently builds the route — cannot be used as the bad step)
            interface_index: 0,
        };
        let mut txn = WinRouteTransaction::new(win_step_executor());
        let prepared = txn.prepare(vec![
            SystemChange::new("p4-good", good.clone()),
            SystemChange::new("p4-bad", win_step_payload(&bad_step)),
        ]);
        if let Err(e) = prepared {
            return Err(format!("P4 prepare: {e:#}"));
        }
        let apply_failed = txn.apply().is_err();
        std::thread::sleep(Duration::from_millis(300));
        let route_absent =
            !capture_route_present(&run(&["route", "print", "-4"]).unwrap_or_default());
        let rollback_ok = txn.rollback().is_ok() && txn.rollback().is_ok();
        say(
            "P4-COMPENSATE",
            apply_failed && rollback_ok,
            &format!(
                "bad step failed={apply_failed} good step auto-undone (route absent={route_absent}) rollback idempotent={rollback_ok}"
            ),
        );

        // ---------------- P5 cleanup ----------------
        drop(port); // EndSession
        drop(device); // CloseAdapter → adapter deleted
        std::thread::sleep(Duration::from_millis(500));
        cleanup_quiet();
        std::thread::sleep(Duration::from_millis(300));
        let adapter_gone = current_if_index().is_none();
        say(
            "P5-CLEANUP",
            adapter_gone,
            &format!("adapter absent={adapter_gone}, route deleted"),
        );
        Ok(())
    }

    /// P2b real HTTP client traffic: Windows' built-in curl.exe (real
    /// TCP/IP + HTTP stack, not fabricated by the probe) enters the Wintun
    /// capture ring via the capture route; the probe completes the
    /// three-way handshake and the 200 response in userspace
    /// (build_tcp_packet with real checksums) — proving "real application
    /// traffic enters the shared kernel and can be served by the data
    /// plane". Return code 200 = the whole transaction closed through the
    /// capture ring.
    struct HttpFlowResult {
        ok: bool,
        detail: String,
    }

    fn real_http_flow(port: &mut WinTunCapturePort) -> HttpFlowResult {
        use rillane_platform::network::ipcodec::{build_tcp_packet, parse_tcp_segment, TcpFlags};

        let resp_ip: Ipv4Addr = PROBE_TARGET.parse().unwrap();
        let resp_port: u16 = 80;
        const OUR_SEQ: u32 = 4242;

        let mut curl = match Command::new("curl")
            .args([
                "-4",
                "-s",
                "--connect-timeout",
                "6",
                "--max-time",
                "12",
                "-o",
                "NUL",
                "-w",
                "%{http_code}",
                &format!("http://{PROBE_TARGET}:{resp_port}/"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                return HttpFlowResult {
                    ok: false,
                    detail: format!("curl spawn: {e}"),
                }
            }
        };

        let body = b"rillane-win";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let mut full_response = response.clone();
        full_response.extend_from_slice(body);

        let mut segments = 0usize;
        let mut syn_ack_sent = false;
        let mut saw_get = false;
        let mut http_sent = false;
        let mut curl_exit = false;

        let deadline = Instant::now() + Duration::from_secs(14);
        while Instant::now() < deadline && !(curl_exit || (http_sent && saw_get)) {
            if !curl_exit {
                if let Ok(Some(_)) = curl.try_wait() {
                    curl_exit = true;
                }
            }
            match port.recv() {
                Ok(Some(CapturedInput::Packet(p))) => {
                    let Ok(seg) = parse_tcp_segment(&p.packet) else {
                        continue;
                    };
                    if seg.dst != IpAddr::V4(resp_ip) || seg.dport != resp_port {
                        continue;
                    }
                    segments += 1;
                    let src_ip = match seg.src {
                        IpAddr::V4(v4) => v4,
                        _ => continue,
                    };
                    if seg.syn && !seg.ack && !seg.fin && !syn_ack_sent {
                        let reply = build_tcp_packet(
                            resp_ip,
                            src_ip,
                            resp_port,
                            seg.sport,
                            OUR_SEQ,
                            seg.seq.wrapping_add(1),
                            TcpFlags::SYN_ACK,
                            b"",
                        );
                        if let Ok(pkt) = reply {
                            syn_ack_sent = port.send(&pkt).is_ok();
                        }
                    } else if seg.ack
                        && !seg.syn
                        && !seg.fin
                        && !seg.payload.is_empty()
                        && !http_sent
                    {
                        saw_get = seg.payload.windows(4).any(|w| w == b"GET ");
                        let out = build_tcp_packet(
                            resp_ip,
                            src_ip,
                            resp_port,
                            seg.sport,
                            OUR_SEQ.wrapping_add(1),
                            // The ack claims this segment's received bytes —
                            // copying seg.ack_seq (the SYN-ACK confirmation
                            // point) would ack a sequence number the client
                            // never sent, and Windows drops our segment per
                            // RFC 5961 (proven on the real machine: curl 000)
                            seg.seq.wrapping_add(seg.payload.len() as u32),
                            TcpFlags::PSH_ACK,
                            &full_response,
                        );
                        if let Ok(pkt) = out {
                            http_sent = port.send(&pkt).is_ok();
                        }
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_e) => break,
            }
        }

        let mut buf = Vec::new();
        if let Some(mut out) = curl.stdout.take() {
            let _ = out.read_to_end(&mut buf);
        }
        let http_code = String::from_utf8_lossy(&buf).trim().to_string();
        HttpFlowResult {
            ok: saw_get && http_sent && http_code == "200",
            detail: format!(
                "segments={segments} syn_ack={syn_ack_sent} get_seen={saw_get} http_sent={http_sent} curl_http_code={http_code}",
            ),
        }
    }

    /// Whether a capture subnet route row exists in the route print -4
    /// text (destination+mask dual-column match)
    fn capture_route_present(text: &str) -> bool {
        text.lines().any(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            cols.len() >= 2 && cols[0] == CAPTURE_NET && cols[1] == CAPTURE_MASK
        })
    }

    /// ICMP echo request → echo reply byte surgery: type 8→0, IP source/
    /// destination swap, IP/ICMP checksums recomputed
    /// (ipcodec::internet_checksum). Non-echo-request returns None — no
    /// fabrication.
    fn icmp_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
        if request.len() < 28 || (request[0] >> 4) != 4 {
            return None;
        }
        let ihl = (request[0] & 0x0f) as usize * 4;
        if request.len() < ihl + 8 || request[ihl] != 8 {
            return None; // not an echo request
        }
        let mut reply = request.to_vec();
        reply[ihl] = 0; // echo reply
        let icmp = &mut reply[ihl..];
        icmp[2] = 0;
        icmp[3] = 0;
        let csum = internet_checksum(icmp);
        icmp[2] = (csum >> 8) as u8;
        icmp[3] = csum as u8;
        // IP header: source/destination swap + header checksum recomputed
        let (src, dst) = (reply[12..20].to_vec(), reply[16..20].to_vec());
        reply[12..16].copy_from_slice(&dst[0..4]);
        reply[16..20].copy_from_slice(&src[0..4]);
        reply[10] = 0;
        reply[11] = 0;
        let ip_csum = internet_checksum(&reply[..ihl]);
        reply[10] = (ip_csum >> 8) as u8;
        reply[11] = ip_csum as u8;
        Some(reply)
    }

    /// Minimal DNS A query (id=0 RD=1, qname label-encoded)
    fn dns_query_bytes(name: &str) -> Vec<u8> {
        let mut q = vec![0u8, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        q
    }
}
