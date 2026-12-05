//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): RFC 1035 wire codec + domain normalization (D-1). Contents moved verbatim; no behavior or API change.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, bail, ensure, Result};

use crate::network::dns::DnsRecordType;

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
// ---------------------------------------------------------------------------

/// Domain normalization: trim + strip trailing dots + ASCII lowercase fold;
/// empty domain / too long / empty label → Invalid.
///
/// Cache keys, partition matching, and wire encoding all use this canonical
/// form — the precondition for hit/decision consistency.
pub fn normalize_domain(domain: &str) -> Result<String, ResolveError> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return Err(ResolveError::InvalidDomain(domain.to_string()));
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolveError::InvalidDomain(domain.to_string()));
        }
    }
    Ok(d)
}

/// Resolution errors (§5-E2/NxDomain distinction surface)
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("domain does not exist (NXDOMAIN): {0}")]
    NxDomain(String),
    #[error("all upstreams failed: {0}")]
    UpstreamFailure(String),
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
}

// ---------------------------------------------------------------------------
// wire format (D-1 / §5-E5/E6)
// ---------------------------------------------------------------------------

/// Decoded query message
#[derive(Debug, Clone)]
pub struct DnsWireQuery {
    pub id: u16,
    pub domain: String,
    pub qtype: DnsRecordType,
}

/// Decoded response message
#[derive(Debug, Clone)]
pub struct DnsWireResponse {
    pub id: u16,
    pub rcode: u8,
    pub answers: Vec<DnsAnswer>,
}

/// Response record (engine-side data shape)
#[derive(Debug, Clone, PartialEq)]
pub struct DnsAnswer {
    pub domain: String,
    pub rtype: DnsRecordType,
    pub ttl: u32,
    pub data: DnsAnswerData,
}

/// Answer data (MVP supported set; `Other` is not written back in responses)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswerData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other,
}

impl DnsAnswer {
    /// A record convenience constructor (test/construction surface)
    pub fn a(domain: &str, ip: Ipv4Addr, ttl: u32) -> Self {
        Self {
            domain: domain.to_string(),
            rtype: DnsRecordType::A,
            ttl,
            data: DnsAnswerData::A(ip),
        }
    }

    /// IP set within the answer (cross_check disagreement decision surface, §5-E7)
    pub(crate) fn ips(&self) -> Option<IpAddr> {
        match self.data {
            DnsAnswerData::A(v4) => Some(IpAddr::V4(v4)),
            DnsAnswerData::Aaaa(v6) => Some(IpAddr::V6(v6)),
            _ => None,
        }
    }
}

/// Encode a domain name (label form; caller must normalize first — an encode
/// failure is a construction-time error)
fn encode_name(out: &mut Vec<u8>, domain: &str) -> Result<()> {
    let mut total = 1usize;
    for label in domain.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid domain label: {label:?}"
        );
        total += 1 + label.len();
        ensure!(total <= 255, "domain name too long (>255): {domain:?}");
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Read a domain name (supports compression pointers; §5-E5 jump limit 32,
/// total length limit 255)
///
/// Returns `(domain, offset where the name ends)` — after the first pointer,
/// jumps are counted; the resume position is recorded in `next` for
/// sequential reads.
fn read_name(buf: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        ensure!(pos < buf.len(), "name read out of bounds");
        let len = buf[pos];
        match len & 0xC0 {
            0 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let l = len as usize;
                ensure!(pos + 1 + l <= buf.len(), "label out of bounds");
                labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + l]).into_owned());
                pos += 1 + l;
                let total: usize = labels.iter().map(|s| s.len() + 1).sum();
                ensure!(total <= 255, "name too long (>255)");
            }
            0xC0 => {
                ensure!(pos + 2 <= buf.len(), "compression pointer out of bounds");
                let target = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
                if next.is_none() {
                    next = Some(pos + 2);
                }
                pos = target;
                jumps += 1;
                ensure!(
                    jumps <= 32,
                    "compression pointer jump limit exceeded (loop suspected)"
                );
            }
            _ => bail!("reserved label type (01/10)"),
        }
    }
    Ok((labels.join("."), next.unwrap_or(pos)))
}

/// Encode a query (header + single QD, RD=1, D-1)
pub fn encode_query(id: u16, domain: &str, qtype: DnsRecordType) -> Result<Vec<u8>> {
    let norm = normalize_domain(domain).map_err(|e| anyhow!("{e}"))?;
    let mut out = Vec::with_capacity(norm.len() + 16);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    encode_name(&mut out, &norm)?;
    out.extend_from_slice(&qtype.as_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

/// Decode a query (listener-side entry)
pub fn decode_query(buf: &[u8]) -> Result<DnsWireQuery> {
    ensure!(buf.len() >= 12, "query message shorter than header");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    ensure!(
        flags & 0x8000 == 0,
        "received a response, not a query (QR=1)"
    );
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    ensure!(qd >= 1, "query has no question section (QD=0)");
    let (domain, pos) = read_name(buf, 12)?;
    ensure!(pos + 4 <= buf.len(), "question section out of bounds");
    let qtype = DnsRecordType::from_u16(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    Ok(DnsWireQuery { id, domain, qtype })
}

/// Decode a response (upstream-side entry; §5-E6 caller verifies id)
pub fn decode_response(buf: &[u8]) -> Result<DnsWireResponse> {
    ensure!(buf.len() >= 12, "response message shorter than header");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    ensure!(flags & 0x8000 != 0, "not a response message (QR=0)");
    let rcode = (flags & 0x000F) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let (_, p) = read_name(buf, pos)?;
        ensure!(p + 4 <= buf.len(), "question section out of bounds");
        pos = p + 4;
    }
    let mut answers = Vec::with_capacity(an.min(64));
    for _ in 0..an {
        let (name, p) = read_name(buf, pos)?;
        pos = p;
        ensure!(
            pos + 10 <= buf.len(),
            "response fixed section out of bounds"
        );
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        ensure!(pos + rdlen <= buf.len(), "rdata out of bounds");
        let data = match rtype {
            1 if rdlen == 4 => DnsAnswerData::A(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[pos..pos + 16]);
                DnsAnswerData::Aaaa(Ipv6Addr::from(octets))
            }
            5 => {
                let (cname, _) = read_name(buf, pos)?;
                DnsAnswerData::Cname(cname)
            }
            _ => DnsAnswerData::Other,
        };
        answers.push(DnsAnswer {
            domain: name,
            rtype: DnsRecordType::from_u16(rtype),
            ttl,
            data,
        });
        pos += rdlen;
    }
    Ok(DnsWireResponse { id, rcode, answers })
}

/// Encode a response (listener-side exit; `Other` data is not written back,
/// QR|RD|RA set)
pub fn encode_response(
    id: u16,
    domain: &str,
    qtype: DnsRecordType,
    rcode: u8,
    answers: &[DnsAnswer],
) -> Vec<u8> {
    // Build the record body first (type derived from the data variant,
    // preventing rtype/rdata mismatch)
    let mut body: Vec<(String, u16, u32, Vec<u8>)> = Vec::with_capacity(answers.len());
    for a in answers {
        let (rtype, rdata) = match &a.data {
            DnsAnswerData::A(v4) => (1u16, v4.octets().to_vec()),
            DnsAnswerData::Aaaa(v6) => (28u16, v6.octets().to_vec()),
            DnsAnswerData::Cname(c) => {
                let cn = match normalize_domain(c) {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let mut tmp = Vec::new();
                if encode_name(&mut tmp, &cn).is_err() {
                    continue;
                }
                (5u16, tmp)
            }
            DnsAnswerData::Other => continue,
        };
        let name = match normalize_domain(&a.domain) {
            Ok(n) => n,
            Err(_) => continue,
        };
        body.push((name, rtype, a.ttl, rdata));
    }
    let qname = normalize_domain(domain).unwrap_or_else(|_| "_invalid".to_string());
    let mut out = Vec::with_capacity(12 + qname.len() + 16 + body.len() * 40);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8180u16 | (u16::from(rcode) & 0x000F)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1 (echo the question section)
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0u8; 4]); // NS/AR = 0
    let _ = encode_name(&mut out, &qname); // must succeed after normalization
    out.extend_from_slice(&qtype.as_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    for (name, rtype, ttl, rdata) in body {
        let _ = encode_name(&mut out, &name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}
