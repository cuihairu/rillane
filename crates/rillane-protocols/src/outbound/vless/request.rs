//! Split from outbound/vless.rs (>2000-line redline batch 2026-12-05): REALITY/flow
//! legality gates + request-header byte construction. Contents moved verbatim; no
//! behavior or API change.
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use rillane_config::RealityConfig;

use crate::outbound::vision::FLOW_VISION;

/// REALITY transport legality gate (shared by the TCP/UDP faces, RIL-107):
/// illegal combos are rejected by name at dial time — the ws/grpc/h2/
/// httpupgrade overlays are not delivered (quality over quantity) and
/// plaintext combos are illegal (REALITY is a TLS handshake face); silent
/// downgrade is refused.
pub(crate) fn gate_reality_transport(
    reality: &Option<RealityConfig>,
    network: &str,
    tls: bool,
) -> Result<()> {
    if reality.is_none() {
        return Ok(());
    }
    if network != "tcp" {
        return Err(anyhow!(
            "vless+reality only supports network=tcp (ws/grpc/h2/httpupgrade overlays not delivered): silent downgrade refused"
        ));
    }
    if !tls {
        return Err(anyhow!(
            "vless+reality requires TLS (REALITY is a TLS handshake face): silent downgrade to plaintext VLESS refused — connecting to the real server would always fail"
        ));
    }
    Ok(())
}

/// Vision flow gate (RIL-108): flow accepts only the exact `xtls-rprx-vision`
/// and requires network=tcp + a TLS/REALITY overlay (verified after the outer
/// TLS 1.3 handshake, matching xray); other values are rejected by name as
/// before — silently downgrading to plain VLESS cannot reach a server that
/// expects Vision framing and yields no error.
pub(crate) fn gate_vless_flow(flow: &Option<String>, tls: bool, network: &str) -> Result<()> {
    let Some(f) = flow else {
        return Ok(());
    };
    if f != FLOW_VISION {
        return Err(anyhow!(
            "VLESS flow {f} unknown (only {FLOW_VISION} supported): silent downgrade refused — the server expects matching framing semantics, the connection will fail without any error"
        ));
    }
    if network != "tcp" {
        return Err(anyhow!(
            "VLESS flow={FLOW_VISION} only supports network=tcp (ws/grpc/h2/httpupgrade overlays do not carry framing): silent downgrade refused"
        ));
    }
    if !tls {
        return Err(anyhow!(
            "VLESS flow={FLOW_VISION} requires a TLS/REALITY overlay (framing sits on top of the outer TLS): silent downgrade to plaintext VLESS refused"
        ));
    }
    Ok(())
}

/// Request header bytes (shared by TCP/UDP, G0-4): Version(0x00) + UUID +
/// OptLen(0) + Command (0x01 TCP / 0x02 UDP, xray RequestCommand) + Port(BE)
/// and Address. AddressType uses the xray values (common/net/destination.go):
/// 1=IPv4 2=domain 3=IPv6 (corrected against the real peer in the RIL-107
/// contract test: the previous Trojan/SOCKS5 convention of 3=domain 4=IPv6
/// would always cross streams for domain targets on a real Xray server).
pub(crate) fn build_vless_request_bytes(
    uuid: [u8; 16],
    target_host: &str,
    target_port: u16,
    command: u8,
    addons: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64 + target_host.len());

    // Version
    out.push(0x00);
    // UUID
    out.extend_from_slice(&uuid);
    // OptLen = addons.len() (Vision requests carry flow addons, xray Addons
    // protobuf; other flows / no flow = 0)
    out.push(addons.len() as u8);
    out.extend_from_slice(addons);
    // Command: 0x01 TCP / 0x02 UDP
    out.push(command);
    // Port (BE)
    out.extend_from_slice(&target_port.to_be_bytes());

    // Address
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(anyhow!("target domain too long (>255)"));
        }
        out.push(0x02);
        out.push(host_bytes.len() as u8);
        out.extend_from_slice(host_bytes);
    }

    Ok(out)
}
