//! DNS static hosts mapping (G2-15, todo.md): `network.dns.hosts` domain
//! -> IP static table; local DNS face A/AAAA queries hit and answer directly
//! (real mapped address, no upstream hit, no fake-ip round — the hit = static
//! direct-answer semantic; the address is not in the fake-ip pool so
//! ingress reverse lookup does not intervene, routing follows the address
//! semantic).
//!
//! Semantics:
//! - keys are case-insensitive exact match (DNS is case-insensitive); M1
//!   explicitly does NOT implement wildcard/suffix keys (a miss follows the
//!   upstream path, behavior is predictable);
//! - values must be IPv4/IPv6 literals; A queries get IPv4, AAAA gets IPv6;
//!   a name hits but the family has no address -> empty answer (NOERROR 0
//!   answers, does not leak upstream).

use std::collections::BTreeMap;
use std::net::IpAddr;

/// Static hosts table: keys are lowercase domains, values are the mapped
/// addresses for each domain.
pub struct DnsHosts {
    entries: BTreeMap<String, Vec<IpAddr>>,
}

impl DnsHosts {
    /// Build from a config map. Keys are trimmed + lowercased; blank keys are
    /// rejected; values must be IPv4/IPv6 literals (parsed after trim).
    /// An empty map = empty table (legal, equivalent to None).
    pub fn from_map(map: &BTreeMap<String, String>) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        for (k, v) in map {
            let key = k.trim().to_ascii_lowercase();
            if key.is_empty() {
                return Err(format!("hosts key must not be empty: {k:?}"));
            }
            let ip: IpAddr = v
                .trim()
                .parse()
                .map_err(|_| format!("hosts value must be an IPv4/IPv6 literal: {k:?} -> {v:?}"))?;
            entries.entry(key).or_insert_with(Vec::new).push(ip);
        }
        Ok(Self { entries })
    }

    /// Lookup (exact, lowercase): `None` = name not in the table (the caller
    /// continues with fake-ip/upstream); `Some(ips)` = name in the table —
    /// A takes IPv4, AAAA takes IPv6 (family mismatch is an empty Vec, the
    /// caller answers empty).
    pub fn lookup(&self, domain: &str, want_v4: bool) -> Option<Vec<IpAddr>> {
        let key = domain.trim().to_ascii_lowercase();
        self.entries.get(&key).map(|ips| {
            ips.iter()
                .filter(|ip| ip.is_ipv4() == want_v4)
                .copied()
                .collect()
        })
    }

    /// Number of domains in the table (observability face).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty (observability face).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample() -> DnsHosts {
        let mut map = BTreeMap::new();
        map.insert("a.test".to_string(), "10.0.0.1".to_string());
        map.insert("v6.test".to_string(), "::1".to_string());
        DnsHosts::from_map(&map).expect("should build")
    }

    #[test]
    fn from_map_parses_and_normalizes() {
        let mut map = BTreeMap::new();
        map.insert("  MiXeD.Test ".to_string(), " 10.0.0.2 ".to_string());
        let t = DnsHosts::from_map(&map).expect("should build");
        assert_eq!(t.len(), 1);
        // Lowercased key should match
        assert_eq!(
            t.lookup("mixed.test", true),
            Some(vec![IpAddr::from([10, 0, 0, 2])])
        );
        assert!(sample().len() == 2);
        // Empty map = empty table
        let empty = DnsHosts::from_map(&BTreeMap::new()).expect("should build");
        assert!(empty.is_empty());
    }

    #[test]
    fn lookup_filters_family_and_misses() {
        let t = sample();
        // A hits v4; AAAA name hits but family mismatch -> Some(empty) (the
        // caller answers empty, no upstream leak)
        assert_eq!(
            t.lookup("a.test", true),
            Some(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
        );
        assert_eq!(t.lookup("a.test", false), Some(Vec::new()));
        // v6 entry is symmetric
        assert_eq!(
            t.lookup("v6.test", false),
            Some(vec![IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])])
        );
        assert_eq!(t.lookup("v6.test", true), Some(Vec::new()));
        // Miss = None (continue with fake-ip/upstream)
        assert_eq!(t.lookup("other.test", true), None);
        // Case-insensitive
        assert_eq!(
            t.lookup("A.TEST", true).as_deref(),
            t.lookup("a.test", true).as_deref()
        );
    }

    #[test]
    fn from_map_rejects_bad_entries() {
        let mut map = BTreeMap::new();
        map.insert("bad.test".to_string(), "not-an-ip".to_string());
        assert!(
            DnsHosts::from_map(&map).is_err(),
            "invalid IP literal should be rejected"
        );

        let mut map = BTreeMap::new();
        map.insert("   ".to_string(), "10.0.0.1".to_string());
        assert!(
            DnsHosts::from_map(&map).is_err(),
            "blank key should be rejected"
        );

        let mut map = BTreeMap::new();
        map.insert("host.test".to_string(), "example.com".to_string());
        assert!(
            DnsHosts::from_map(&map).is_err(),
            "domain value should be rejected (M1 accepts IP literals only)"
        );
    }
}
