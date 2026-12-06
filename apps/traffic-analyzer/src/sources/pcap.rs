// Classic libpcap file source (RIL-156). Hand-rolled reader — the tool's
// dependency tree stays trivial (pcap file parsing is a fixed, documented
// byte format). What the acceptance clause needs from this source:
// - snaplen-shortened packets (incl_len < orig_len) are named truncations;
// - a file ending inside a packet (header promises more bytes than exist)
//   is named with the byte offset;
// - packets this reader cannot descend into (unknown link type, non-IP,
//   fragmented, non-TCP/UDP) stay counted but carry a named field gap —
//   absence of endpoints is a finding, never silence.
//
// Flows are bidirectional aggregates keyed canonically, so a connection's
// two directions land in one row.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{DiagKind, Diagnostic, PacketFlowRow, Row, SourceFormat, SourceReport};

/// True when the bytes start with one of the four classic-pcap magics
/// (big/little endian × µs/ns). Also used by the dispatcher.
pub fn magic_of(bytes: &[u8]) -> Option<[u8; 4]> {
    if bytes.len() < 4 {
        return None;
    }
    let m = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match m {
        [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4]
        | [0x4d, 0x3c, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d] => Some(m),
        _ => None,
    }
}

pub(crate) fn u16_at(bytes: &[u8], pos: usize, big: bool) -> Option<u16> {
    if pos + 2 > bytes.len() {
        return None;
    }
    let raw = [bytes[pos], bytes[pos + 1]];
    Some(if big {
        u16::from_be_bytes(raw)
    } else {
        u16::from_le_bytes(raw)
    })
}

fn u32_at(bytes: &[u8], pos: usize, big: bool) -> Option<u32> {
    if pos + 4 > bytes.len() {
        return None;
    }
    let raw = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
    Some(if big {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

pub fn ingest(name: &str, bytes: &[u8]) -> SourceReport {
    let mut report = SourceReport::new(name, SourceFormat::Pcap);
    let Some(magic) = magic_of(bytes) else {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            name,
            "not a classic pcap file (magic bytes unrecognized)",
        ));
        return report;
    };
    let big = matches!(magic, [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]);
    let nanosecond = matches!(magic, [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]);
    let linktype = u32_at(bytes, 20, big).unwrap_or(0);
    if crate::sources::linktype_name(linktype).is_none() {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::FieldGap,
            name,
            format!(
                "link type {linktype} is not parsed by this tool — per-packet L2/L3/L4 fields (endpoints, transport) are absent from every flow below"
            ),
        ));
    }

    let mut flows: BTreeMap<String, PacketFlowRow> = BTreeMap::new();
    let mut snaplen_cuts = 0u64;
    let mut unparseable = 0u64;
    let mut pos = 24usize;
    let mut packet_index = 0u64;
    while pos < bytes.len() {
        if pos + 16 > bytes.len() {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Truncation,
                format!("{name}@{pos}"),
                format!(
                    "record header is {} of 16 bytes — the capture file ends mid-header; this final record is lost",
                    bytes.len() - pos
                ),
            ));
            break;
        }
        let incl = u32_at(bytes, pos + 8, big).unwrap_or(0) as usize;
        let orig = u32_at(bytes, pos + 12, big).unwrap_or(0) as usize;
        let ts_sec = u32_at(bytes, pos, big).unwrap_or(0) as u128;
        let ts_frac = u32_at(bytes, pos + 4, big).unwrap_or(0) as u128;
        let data_start = pos + 16;
        if incl > orig {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                format!("{name}@{pos}"),
                format!(
                    "record {packet_index} declares {incl} captured bytes but {orig} original — invalid record header; remaining file not analyzed"
                ),
            ));
            break;
        }
        if data_start + incl > bytes.len() {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Truncation,
                format!("{name}@{data_start}"),
                format!(
                    "record {packet_index} promises {incl} bytes, {} remain — the file was cut off inside this packet",
                    bytes.len() - data_start
                ),
            ));
            break;
        }
        let data = &bytes[data_start..data_start + incl];
        let ts_ns = if nanosecond {
            ts_sec * 1_000_000_000 + ts_frac
        } else {
            ts_sec * 1_000_000_000 + ts_frac * 1_000
        };
        if incl < orig {
            snaplen_cuts += 1;
        }
        match parse_packet(data, linktype) {
            PacketOutcome::Flow(key, transport) => {
                let row = flows
                    .entry(key_text(&key))
                    .or_insert_with(|| PacketFlowRow {
                        key: key_text(&key),
                        transport: transport.clone(),
                        packets: 0,
                        captured_bytes: 0,
                        wire_bytes: 0,
                        first_ns: None,
                        last_ns: None,
                        unparseable_packets: 0,
                    });
                row.transport = transport;
                row.packets += 1;
                row.captured_bytes += incl as u64;
                row.wire_bytes += orig as u64;
                if row.first_ns.is_none() {
                    row.first_ns = Some(ts_ns);
                }
                row.last_ns = Some(ts_ns);
            }
            PacketOutcome::NoEndpoints(reason) => {
                unparseable += 1;
                // One named gap per reason, not per packet: a million
                // fragments would otherwise flood the report.
                let reason = reason_text(&reason);
                if !report.diagnostics.iter().any(|d| d.note == reason) {
                    report.diagnostics.push(Diagnostic::new(
                        DiagKind::FieldGap,
                        format!("{name} (capture-wide)"),
                        reason,
                    ));
                }
            }
        }
        pos = data_start + incl;
        packet_index += 1;
    }

    if snaplen_cuts > 0 {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::Truncation,
            format!("{name} (capture-wide)"),
            format!(
                "{snaplen_cuts} of {packet_index} packets are snaplen-shortened (stored fewer bytes than the wire carried) — payload bytes past the cut are invisible to this tool"
            ),
        ));
    }
    if unparseable > 0 {
        let attributed: u64 = flows.values().map(|f| f.packets).sum();
        report.diagnostics.push(Diagnostic::new(
            DiagKind::FieldGap,
            format!("{name} (capture-wide)"),
            format!(
                "{unparseable} of {} parsed packets carry no endpoints (reasons named above); their bytes are counted capture-wide but not attributed to any flow",
                attributed + unparseable
            ),
        ));
    }
    report.rows.extend(flows.into_values().map(Row::PacketFlow));
    report
}

/// Canonical bidirectional flow key: endpoints sorted so both directions of
/// one connection aggregate into a single row.
type FlowKey = (u8, String, u16, String, u16);

fn key_text(key: &FlowKey) -> String {
    format!(
        "{} {}:{} <-> {}:{}",
        transport_name(key.0),
        key.1,
        key.2,
        key.3,
        key.4
    )
}

fn transport_name(proto: u8) -> &'static str {
    match proto {
        6 => "tcp",
        17 => "udp",
        _ => "ip-proto-other",
    }
}

enum PacketOutcome {
    Flow(FlowKey, String),
    NoEndpoints(NoEndpointsReason),
}

enum NoEndpointsReason {
    UnknownLinkType(u32),
    NotIp,
    Ipv4HeaderShort,
    Ipv6HeaderShort,
    Fragmented,
    NonTcpUdp(u8),
    TransportHeaderShort,
    ExtHeaderShort,
}

fn reason_text(reason: &NoEndpointsReason) -> String {
    match reason {
        NoEndpointsReason::UnknownLinkType(t) => {
            format!("link type {t} is not parsed — packets counted without endpoints")
        }
        NoEndpointsReason::NotIp => {
            "packet is not IP (unrecognized L2 payload) — counted without endpoints".to_string()
        }
        NoEndpointsReason::Ipv4HeaderShort => {
            "IPv4 header cut off by snaplen — counted without endpoints".to_string()
        }
        NoEndpointsReason::Ipv6HeaderShort => {
            "IPv6 header cut off by snaplen — counted without endpoints".to_string()
        }
        NoEndpointsReason::Fragmented => {
            "IP fragments carry no transport endpoints — counted without endpoints".to_string()
        }
        NoEndpointsReason::NonTcpUdp(proto) => {
            format!("IP protocol {proto} is not TCP/UDP — counted without endpoints")
        }
        NoEndpointsReason::TransportHeaderShort => {
            "transport header cut off by snaplen — counted without endpoints".to_string()
        }
        NoEndpointsReason::ExtHeaderShort => {
            "IPv6 extension header cut off by snaplen — counted without endpoints".to_string()
        }
    }
}

fn parse_packet(data: &[u8], linktype: u32) -> PacketOutcome {
    if crate::sources::linktype_name(linktype).is_none() {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::UnknownLinkType(linktype));
    }
    let Some((payload, ethertype)) = crate::sources::l3_payload(data, linktype) else {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::NotIp);
    };
    match ethertype {
        0x0800 => parse_ipv4(payload),
        0x86dd => parse_ipv6(payload),
        _ => PacketOutcome::NoEndpoints(NoEndpointsReason::NotIp),
    }
}

fn parse_ipv4(data: &[u8]) -> PacketOutcome {
    if data.len() < 20 {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::Ipv4HeaderShort);
    }
    let ihl = (data[0] & 0x0f) as usize * 4;
    if ihl < 20 || data.len() < ihl {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::Ipv4HeaderShort);
    }
    let proto = data[9];
    let (frag_offset, mf) = {
        let raw = u16::from_be_bytes([data[6], data[7]]);
        (raw & 0x1fff, raw & 0x2000 != 0)
    };
    let src = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    if mf || frag_offset != 0 {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::Fragmented);
    }
    endpoints(proto, &data[ihl..], &src.to_string(), &dst.to_string())
}

fn parse_ipv6(data: &[u8]) -> PacketOutcome {
    if data.len() < 40 {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::Ipv6HeaderShort);
    }
    let mut proto = data[6];
    let mut offset = 40usize;
    // Walk hop-by-hop / routing / destination options; fragmentation means
    // the reassembled endpoints are unknown to this per-packet reader.
    loop {
        match proto {
            0 | 43 | 60 => {
                if offset + 2 > data.len() {
                    return PacketOutcome::NoEndpoints(NoEndpointsReason::ExtHeaderShort);
                }
                proto = data[offset];
                // ExtHdrLen counts 8-octet units past the first 8.
                let ext_len = data[offset + 1] as usize * 8 + 8;
                offset += ext_len;
                if offset > data.len() {
                    return PacketOutcome::NoEndpoints(NoEndpointsReason::ExtHeaderShort);
                }
            }
            44 => return PacketOutcome::NoEndpoints(NoEndpointsReason::Fragmented),
            _ => break,
        }
    }
    let groups: Vec<u16> = (0..8)
        .map(|i| u16::from_be_bytes([data[8 + i * 2], data[9 + i * 2]]))
        .collect();
    let src = Ipv6Addr::new(
        groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7],
    );
    let groups: Vec<u16> = (0..8)
        .map(|i| u16::from_be_bytes([data[24 + i * 2], data[25 + i * 2]]))
        .collect();
    let dst = Ipv6Addr::new(
        groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7],
    );
    endpoints(proto, &data[offset..], &src.to_string(), &dst.to_string())
}

/// Parse one L2 frame into (canonical flow key, transport name), or the
/// named reason it carries no endpoints. Shared with the pcapng source so
/// both capture formats name gaps identically.
pub fn parse_packet_full(data: &[u8], linktype: u32) -> Result<(String, String), String> {
    match parse_packet(data, linktype) {
        PacketOutcome::Flow(key, transport) => Ok((key_text(&key), transport)),
        PacketOutcome::NoEndpoints(reason) => Err(reason_text(&reason)),
    }
}

fn endpoints(proto: u8, transport: &[u8], src: &str, dst: &str) -> PacketOutcome {
    if proto != 6 && proto != 17 {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::NonTcpUdp(proto));
    }
    if transport.len() < 4 {
        return PacketOutcome::NoEndpoints(NoEndpointsReason::TransportHeaderShort);
    }
    let sport = u16::from_be_bytes([transport[0], transport[1]]);
    let dport = u16::from_be_bytes([transport[2], transport[3]]);
    // Canonical direction: the numerically smaller endpoint sorts first, so
    // both directions aggregate into one row.
    let (a_addr, a_port, b_addr, b_port) = if (src, sport) <= (dst, dport) {
        (src, sport, dst, dport)
    } else {
        (dst, dport, src, sport)
    };
    PacketOutcome::Flow(
        (
            proto,
            a_addr.to_string(),
            a_port,
            b_addr.to_string(),
            b_port,
        ),
        transport_name(proto).to_string(),
    )
}
