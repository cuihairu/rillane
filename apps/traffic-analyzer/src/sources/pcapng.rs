// Pcapng file source (RIL-156). Hand-rolled reader over the block format:
// sections (SHB) fix the byte order, interface description blocks (IDB)
// carry link type + timestamp resolution, enhanced packet blocks (EPB) carry
// packets, interface statistics blocks (ISB) carry the interface's own
// received/dropped counters. Acceptance mapping:
// - ISB drop counter > 0 → named loss;
// - ISB received counter exceeding stored packets → named loss;
// - EPB captured < original → snaplen truncation (counted);
// - file ending inside a block → named truncation with byte offset;
// - unknown link types / non-IP packets → named field gaps (pcap.rs readers).

use std::collections::BTreeMap;

use crate::model::{DiagKind, Diagnostic, PacketFlowRow, Row, SourceFormat, SourceReport};
use crate::sources::linktype_name;
use crate::sources::pcap::u16_at;

/// SHB block type.
const BLOCK_SHB: u32 = 0x0a0d_0d0a;
/// Interface description block.
const BLOCK_IDB: u32 = 0x0000_0001;
/// Enhanced packet block.
const BLOCK_EPB: u32 = 0x0000_0006;
/// Interface statistics block.
const BLOCK_ISB: u32 = 0x0000_0005;
/// IDB option: timestamp resolution.
const OPT_IF_TSRESOL: u16 = 8;
/// ISB options: received / dropped counters.
const OPT_ISB_IFRECV: u16 = 4;
const OPT_ISB_IFDROP: u16 = 5;

/// Distinguishes pcapng from pcap: an SHB starts with this block type (a
/// byte-order palindrome) and carries the byte-order magic at offset 8.
pub fn looks_like_pcapng(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && u32_at(bytes, 0, true) == Some(BLOCK_SHB)
        && (bytes[8..12] == [0x1a, 0x2b, 0x3c, 0x4d] || bytes[8..12] == [0x4d, 0x3c, 0x2b, 0x1a])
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

fn u64_at(bytes: &[u8], pos: usize, big: bool) -> Option<u64> {
    if pos + 8 > bytes.len() {
        return None;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[pos..pos + 8]);
    Some(if big {
        u64::from_be_bytes(raw)
    } else {
        u64::from_le_bytes(raw)
    })
}

struct Interface {
    linktype: u32,
    /// Per spec: high bit set → 2^-n seconds; else 10^-n. Default 10^-6.
    tsresol_neg: u32,
    tsresol_binary: bool,
}

impl Interface {
    fn to_ns(&self, ts: u128) -> u128 {
        // ts counts units of 10^-n (or 2^-n) seconds; scale to nanoseconds.
        if self.tsresol_binary {
            ts * 1_000_000_000 / 2u128.pow(self.tsresol_neg.min(63))
        } else {
            ts * 1_000_000_000 / 10u128.pow(self.tsresol_neg.min(19))
        }
    }
}

impl Default for Interface {
    fn default() -> Self {
        Interface {
            linktype: 1,
            tsresol_neg: 6,
            tsresol_binary: false,
        }
    }
}

pub fn ingest(name: &str, bytes: &[u8]) -> SourceReport {
    let mut report = SourceReport::new(name, SourceFormat::Pcapng);
    if !looks_like_pcapng(bytes) {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            name,
            "not a pcapng file (no section header block with a known byte-order magic)",
        ));
        return report;
    }
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut flows: BTreeMap<String, PacketFlowRow> = BTreeMap::new();
    let mut snaplen_cuts = 0u64;
    let mut unparseable = 0u64;
    let mut stored_packets = 0u64;
    // ISB counter findings, aggregated per interface.
    let mut isb_recv: BTreeMap<u32, u64> = BTreeMap::new();
    let mut isb_drop: BTreeMap<u32, u64> = BTreeMap::new();

    let mut big = true;
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 8 > bytes.len() {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Truncation,
                format!("{name}@{pos}"),
                format!(
                    "block header is {} of 8 bytes — the file ends mid-block-header; any remaining records are lost",
                    bytes.len() - pos
                ),
            ));
            break;
        }
        let block_type = u32_at(bytes, pos, big).unwrap_or(0);
        let total_len = u32_at(bytes, pos + 4, big).unwrap_or(0) as usize;
        if total_len < 12 || !total_len.is_multiple_of(4) {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                format!("{name}@{pos}"),
                format!(
                    "block declares invalid total length {total_len} — remaining file not analyzed"
                ),
            ));
            break;
        }
        if pos + total_len > bytes.len() {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Truncation,
                format!("{name}@{pos}"),
                format!(
                    "block promises {total_len} bytes, {} remain — the file was cut off inside this block",
                    bytes.len() - pos
                ),
            ));
            break;
        }
        let body = &bytes[pos..pos + total_len];
        match block_type {
            BLOCK_SHB => {
                // Byte-order magic sits at body offset 8.
                if body[8..12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                    big = true;
                } else if body[8..12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                    big = false;
                }
            }
            BLOCK_IDB => {
                let linktype = u16_at(body, 8, big).unwrap_or(0) as u32;
                let mut iface = Interface {
                    linktype,
                    ..Interface::default()
                };
                // Options start after block header (8) + linktype (2) +
                // reserved (2).
                let mut opt = 12usize;
                while opt + 4 <= body.len() - 4 {
                    let code = u16_at(body, opt, big).unwrap_or(0);
                    let opt_len = u16_at(body, opt + 2, big).unwrap_or(0) as usize;
                    if code == 0 {
                        break;
                    }
                    if code == OPT_IF_TSRESOL && opt_len >= 1 {
                        let raw = body[opt + 4];
                        iface.tsresol_binary = raw & 0x80 != 0;
                        iface.tsresol_neg = (raw & 0x7f) as u32;
                    }
                    opt += 4 + opt_len.div_ceil(4) * 4;
                }
                if linktype_name(linktype).is_none() {
                    report.diagnostics.push(Diagnostic::new(
                        DiagKind::FieldGap,
                        format!("{name} interface {}", interfaces.len()),
                        format!(
                            "link type {linktype} is not parsed by this tool — packets on this interface carry no endpoints"
                        ),
                    ));
                }
                interfaces.push(iface);
            }
            BLOCK_EPB => {
                stored_packets += 1;
                let iface_id = u32_at(body, 8, big).unwrap_or(0);
                let ts = (u64_at(body, 12, big).unwrap_or(0)) as u128;
                let captured = u32_at(body, 20, big).unwrap_or(0) as usize;
                let original = u32_at(body, 24, big).unwrap_or(0) as usize;
                let data_start = 28usize;
                if captured > original {
                    report.diagnostics.push(Diagnostic::new(
                        DiagKind::Unsupported,
                        format!("{name}@{pos}"),
                        format!(
                            "packet block declares {captured} captured bytes but {original} original — invalid block; remaining file not analyzed"
                        ),
                    ));
                    break;
                }
                if data_start + captured > body.len() - 4 {
                    report.diagnostics.push(Diagnostic::new(
                        DiagKind::Unsupported,
                        format!("{name}@{pos}"),
                        "packet block body is shorter than its captured length — invalid block; remaining file not analyzed",
                    ));
                    break;
                }
                let iface = interfaces.get(iface_id as usize);
                let ts_ns = iface.map(|i| i.to_ns(ts)).unwrap_or(0);
                if captured < original {
                    snaplen_cuts += 1;
                }
                if let Some(iface) = iface {
                    let data = &body[data_start..data_start + captured];
                    match crate::sources::pcap::parse_packet_full(data, iface.linktype) {
                        Ok((key, transport)) => {
                            let row = flows.entry(key.clone()).or_insert_with(|| PacketFlowRow {
                                key,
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
                            row.captured_bytes += captured as u64;
                            row.wire_bytes += original as u64;
                            if row.first_ns.is_none() {
                                row.first_ns = Some(ts_ns);
                            }
                            row.last_ns = Some(ts_ns);
                        }
                        Err(reason) => {
                            unparseable += 1;
                            if !report.diagnostics.iter().any(|d| d.note == reason) {
                                report.diagnostics.push(Diagnostic::new(
                                    DiagKind::FieldGap,
                                    format!("{name} (capture-wide)"),
                                    reason,
                                ));
                            }
                        }
                    }
                } else {
                    report.diagnostics.push(Diagnostic::new(
                        DiagKind::FieldGap,
                        format!("{name}@{pos}"),
                        format!(
                            "packet block references interface {iface_id} which has no description block — packet counted without endpoints"
                        ),
                    ));
                    unparseable += 1;
                }
            }
            BLOCK_ISB => {
                let iface_id = u32_at(body, 8, big).unwrap_or(0);
                // Options start after block header (8) + interface id (4) +
                // timestamp (8).
                let mut opt = 20usize;
                while opt + 4 <= body.len() - 4 {
                    let code = u16_at(body, opt, big).unwrap_or(0);
                    let opt_len = u16_at(body, opt + 2, big).unwrap_or(0) as usize;
                    if code == 0 {
                        break;
                    }
                    if opt_len >= 8 {
                        let value = u64_at(body, opt + 4, big).unwrap_or(0);
                        match code {
                            OPT_ISB_IFRECV => {
                                isb_recv.insert(iface_id, value);
                            }
                            OPT_ISB_IFDROP => {
                                isb_drop.insert(iface_id, value);
                            }
                            _ => {}
                        }
                    }
                    opt += 4 + opt_len.div_ceil(4) * 4;
                }
            }
            _ => {}
        }
        pos += total_len;
    }

    // Loss findings from the interface's own counters.
    for (iface_id, dropped) in &isb_drop {
        if *dropped > 0 {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Loss,
                format!("{name} interface {iface_id}"),
                format!(
                    "interface statistics report {dropped} dropped packets — they were seen by the capture but are not stored in this file"
                ),
            ));
        }
    }
    for (iface_id, received) in &isb_recv {
        if *received > stored_packets {
            report.diagnostics.push(Diagnostic::new(
                DiagKind::Loss,
                format!("{name} interface {iface_id}"),
                format!(
                    "interface statistics report {received} received packets but the file stores only {stored_packets} — {} packets are unaccounted for",
                    received - stored_packets
                ),
            ));
        }
    }
    if snaplen_cuts > 0 {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::Truncation,
            format!("{name} (capture-wide)"),
            format!(
                "{snaplen_cuts} of {stored_packets} packets are snaplen-shortened (stored fewer bytes than the wire carried) — payload bytes past the cut are invisible to this tool"
            ),
        ));
    }
    if unparseable > 0 {
        report.diagnostics.push(Diagnostic::new(
            DiagKind::FieldGap,
            format!("{name} (capture-wide)"),
            format!(
                "{unparseable} of {stored_packets} packets carry no endpoints (reasons named above); their bytes are counted capture-wide but not attributed to any flow"
            ),
        ));
    }
    report.rows.extend(flows.into_values().map(Row::PacketFlow));
    report
}
