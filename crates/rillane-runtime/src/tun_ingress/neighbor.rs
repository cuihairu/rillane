//! Windows NUD-gated neighbour warmer (no-op on other platforms).
//!
//! Split out of `tun_ingress.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl TunIngress {
    /// Keep the kernel's neighbor entries for observed flow destinations
    /// Reachable on NUD-gated media (Windows wintun, media=IP). A MAC-less
    /// adapter never completes neighbor resolution, and Windows queues
    /// unicast emission behind it — measured on the RIL-044 machine a
    /// flow's first SYN drains seconds to minutes after the client socket
    /// died, so attribution (which must run while the socket row is alive)
    /// never sees a live row and process rules cannot match. One valid
    /// inbound packet from the destination IP counts as a reachability
    /// confirmation and releases the queued SYN immediately; periodic
    /// warmers hold that state across the ~10s NUD decay.
    ///
    /// The warm set is observation-driven: the distinct IPv4 unicast
    /// destinations of live flows. A cold destination (no prior flow) still
    /// loses its first connection attempt to the gate — the SYN is queued
    /// before the daemon can know the destination — but the queued SYN
    /// creates the flow entry, the next warm tick confirms reachability,
    /// and every later connection to that destination delivers instantly.
    /// The warmer packet itself is a minimal ICMP echo reply (src =
    /// destination, dst = the TUN address): the kernel confirms
    /// reachability on receipt, then drops the reply as unmatched — it is
    /// invisible to applications. On non-Windows platforms TUN interfaces
    /// are point-to-point with no neighbor resolution, so this is a no-op.
    pub(crate) async fn warm_neighbors(&self, downlink_tx: &mpsc::Sender<Bytes>) {
        #[cfg(not(windows))]
        {
            let _ = downlink_tx;
        }
        #[cfg(windows)]
        {
            let Some(tun_addr) = self.config.tun.ipv4_addr else {
                return;
            };
            let mut dsts: Vec<Ipv4Addr> = Vec::new();
            for entry in self.flow_table.iter() {
                let dst = entry.key().dst.ip();
                if let IpAddr::V4(d) = dst {
                    if Self::is_warmable_v4(d) && d != tun_addr && !dsts.contains(&d) {
                        dsts.push(d);
                    }
                }
            }
            for d in dsts {
                let pkt = Bytes::copy_from_slice(&Self::craft_neighbor_warmer(d, tun_addr));
                if downlink_tx.send(pkt).await.is_err() {
                    return;
                }
            }
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// Build one minimal IPv4 ICMP echo reply used as a neighbor
    /// reachability warmer: `src` = the destination to confirm, `dst` = the
    /// TUN address. Header and ICMP checksums are computed so the kernel's
    /// receive path accepts the packet far enough to record the
    /// reachability proof before dropping the unmatched reply.
    pub(crate) fn craft_neighbor_warmer(src: Ipv4Addr, dst: Ipv4Addr) -> [u8; 28] {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL 5
        pkt[1] = 0x00; // DSCP/ECN
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes()); // total length
        pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // identification
        pkt[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/fragment offset
        pkt[8] = 64; // TTL
        pkt[9] = 1; // protocol: ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        // checksum over the full 20-byte header (the csum field itself is
        // still zero here)
        let ip_csum = Self::checksum16(&pkt[..20]).to_be_bytes();
        pkt[10..12].copy_from_slice(&ip_csum);
        // ICMP echo reply: type 0, code 0, identifier 0, sequence 0; the
        // checksum covers the full 8-byte header with its own field zeroed
        pkt[20] = 0;
        pkt[21] = 0;
        let icmp_csum = Self::checksum16(&pkt[20..28]).to_be_bytes();
        pkt[22..24].copy_from_slice(&icmp_csum);
        pkt
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// 16-bit one's-complement checksum over `bytes` (RFC 1071)
    pub(crate) fn checksum16(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            let word = match pair {
                [a, b] => u16::from_be_bytes([*a, *b]),
                [a] => u16::from_be_bytes([*a, 0]),
                _ => 0,
            };
            sum += word as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum >> 16) + (sum & 0xFFFF);
        }
        !(sum as u16)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// Warm candidates exclude broadcast/multicast/unspecified/loopback:
    /// broadcast and multicast bypass neighbor resolution entirely (they
    /// arrive unqueued on NUD-gated media — NBNS/LLMNR flows prove it on
    /// the RIL-044 machine), and loopback never traverses the interface.
    pub(crate) fn is_warmable_v4(d: Ipv4Addr) -> bool {
        !(d.is_broadcast() || d.is_multicast() || d.is_unspecified() || d.is_loopback())
    }
}
