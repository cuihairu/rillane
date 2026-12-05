// Source adapters (RIL-156): each offline source folds into rows plus
// diagnostics. One dispatcher sniffs the format and routes to the reader.

pub mod pcap;
pub mod pcapng;
pub mod rest;

use crate::model::SourceReport;

/// Ingest any supported file: sniff by magic for capture formats, else
/// parse as REST/FFI response records.
pub fn ingest_file(name: &str, bytes: &[u8]) -> SourceReport {
    if pcap::magic_of(bytes).is_some() {
        return pcap::ingest(name, bytes);
    }
    if pcapng::looks_like_pcapng(bytes) {
        return pcapng::ingest(name, bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => rest::ingest(name, text),
        Err(_) => {
            let mut report =
                crate::model::SourceReport::new(name, crate::model::SourceFormat::RestJson);
            report.diagnostics.push(crate::model::Diagnostic::new(
                crate::model::DiagKind::Unsupported,
                name,
                "file is neither a capture (pcap/pcapng magic) nor UTF-8 response records",
            ));
            report
        }
    }
}

/// Link types this reader descends into; anything else stays counted but
/// carries a named field gap.
pub fn linktype_name(linktype: u32) -> Option<&'static str> {
    match linktype {
        0 => Some("null/loopback"),
        1 => Some("ethernet"),
        101 | 12 | 14 => Some("raw-ip"),
        113 => Some("linux-sll"),
        276 => Some("linux-sll2"),
        _ => None,
    }
}

/// Walk the L2 header of one frame; returns (L3 payload, ethertype).
/// `None` for unrecognized payloads under *recognized* link types (unknown
/// link types are rejected by the caller before this runs).
pub fn l3_payload(data: &[u8], linktype: u32) -> Option<(&[u8], u16)> {
    match linktype {
        // NULL/loopback: 4-byte address-family header; the IP version nibble
        // is authoritative across BSD variants.
        0 => {
            let b = data.get(4..)?;
            let ethertype = match b.first()? >> 4 {
                4 => 0x0800,
                6 => 0x86dd,
                _ => return None,
            };
            Some((b, ethertype))
        }
        // Ethernet II: 14-byte header, optional 802.1Q/802.1ad VLAN tags.
        1 => {
            if data.len() < 14 {
                return None;
            }
            let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut offset = 14usize;
            for _ in 0..2 {
                if ethertype != 0x8100 && ethertype != 0x88a8 {
                    break;
                }
                // TCI (2 bytes) + inner ethertype (2 bytes).
                let inner = data.get(offset + 2..offset + 4)?;
                ethertype = u16::from_be_bytes([inner[0], inner[1]]);
                offset += 4;
            }
            Some((data.get(offset..)?, ethertype))
        }
        // Raw IP: the version nibble is the only demarcation.
        101 | 12 | 14 => {
            let ethertype = match data.first()? >> 4 {
                4 => 0x0800,
                6 => 0x86dd,
                _ => return None,
            };
            Some((data, ethertype))
        }
        // Linux cooked capture v1: 16-byte header, protocol at [14..16].
        113 => {
            if data.len() < 16 {
                return None;
            }
            Some((&data[16..], u16::from_be_bytes([data[14], data[15]])))
        }
        // Linux cooked capture v2: 20-byte header, protocol u32 at [0..4].
        276 => {
            if data.len() < 20 {
                return None;
            }
            Some((
                &data[20..],
                u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as u16,
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linktype_names_cover_supported_set() {
        for lt in [0u32, 1, 101, 12, 14, 113, 276] {
            assert!(linktype_name(lt).is_some(), "linktype {lt}");
        }
        assert!(linktype_name(7).is_none());
    }

    #[test]
    fn ethernet_vlan_double_tag_peels() {
        // ethertype 0x88a8 → TCI+0x8100 → TCI+0x0800 IPv4.
        let mut frame = vec![0u8; 14 + 4 + 4 + 20];
        frame[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[22] = 0x45; // IPv4 version/IHL
        let (payload, ethertype) = l3_payload(&frame, 1).unwrap();
        assert_eq!(ethertype, 0x0800);
        assert_eq!(payload[0] >> 4, 4);
    }

    #[test]
    fn sll2_protocol_is_first_word() {
        let mut frame = vec![0u8; 20 + 40];
        frame[0..4].copy_from_slice(&0x86ddu32.to_be_bytes());
        frame[20] = 0x60; // IPv6 version
        let (payload, ethertype) = l3_payload(&frame, 276).unwrap();
        assert_eq!(ethertype, 0x86dd);
        assert_eq!(payload[0] >> 4, 6);
    }

    #[test]
    fn null_linktype_version_nibble_demarcates() {
        let mut frame = vec![0u8; 4 + 20];
        frame[4] = 0x45;
        let (payload, ethertype) = l3_payload(&frame, 0).unwrap();
        assert_eq!(ethertype, 0x0800);
        assert_eq!(payload.len(), 20);
    }
}
