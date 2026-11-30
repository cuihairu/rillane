//! Fake-IP address pool (G1-10, todo.md): the DNS side assigns stable fake
//! addresses in the range to domains; the outbound side reverse-looks-up the
//! original domain by fake address to backfill routing.
//!
//! Semantics:
//! - The same domain always gets the same fake address (stable forward-table hits,
//!   valid for the process lifetime);
//! - Addresses are allocated in cursor order and wrap on exhaustion (counter modulo
//!   capacity); after wrapping, old domain entries stay in the forward table (the
//!   same domain still hits its old address), while the reverse table is overwritten
//!   by the new domain. In extreme long runs reverse may point to a newer domain;
//!   this is the documented wrap-around semantics;
//! - `in_range` checks whether an address belongs to this pool (a fast gate before
//!   inbound rewriting); `reverse` looks up the original domain (a hit rewrites the
//!   target host).
//!
//! **Dual-stack (RIL-142)**: an independent v6 pool can be attached alongside the
//! v4 pool ([`FakeIpTable::with_v6_cidr`], wired up when the
//! `network.dns.fake_ip.range6` config key is present) -- AAAA queries are answered
//! with stable fake addresses from the v6 range, with allocation, reverse lookup,
//! and pinning independent per family (address spaces do not overlap; the forward
//! table is shared by domain but records family-specific addresses; A and AAAA for
//! the same domain each get a stable address in their own family). With no v6 pool,
//! v6 allocation returns explicit [`FakeIpError::NoV6Pool`] (the DNS side falls back
//! to real resolution, no change for existing setups). [`reverse_host`] is the
//! unified funnel that recognizes both families (inbound target strings parse as
//! either IPv4 or IPv6), so inbound rewriting call sites need no changes.
//!
//! **Lifetime and resolution context (RIL-020)**: a session can `pin` a fake address
//! in use (held by an active flow) -- pinned addresses are never handed off by the
//! allocator: wrap-around allocation skips pinned entries, and when all addresses
//! are pinned it fails explicitly with `Exhausted` (it never steals an active
//! session's address -- acceptance: "old session references are not reused early").
//! While pinned, the binding is frozen: neither the domain nor the generation
//! context is rewritten by later allocations; `release` makes it reclaimable again.
//! `reverse` is a pure domain view (existing backfill paths are unchanged);
//! `reverse_with_context` returns [`ResolutionContext`] (domain plus the
//! configuration generation at allocation time), so callers can make routing
//! decisions in the correct generation (the consumer entry point for the RIL-006
//! plan contract). The legacy `alloc` (pin-unaware, no context) remains as an
//! existing entry point; all new integrations after RIL-020 use
//! [`FakeIpTable::alloc_with_generation`] (v6 uses
//! [`FakeIpTable::alloc_v6_with_generation`]).
//!
//! Allocation and lookups share one mutex (check + insert is atomic, so the two
//! tables cannot drift) -- allocation is a low-frequency path (once per domain),
//! reverse lookup once per flow, and the lock window only covers in-memory work.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Resolution context (RIL-020): the decision credentials carried by a fake
/// address binding -- domain plus the identity of the configuration generation at
/// allocation (or the most recent unpinned re-resolution) time. The routing side
/// builds plans in the correct generation (RIL-006 `RoutePlan::generation`);
/// a missing generation (empty string = legacy path without a generation source)
/// is represented explicitly, never fabricated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionContext {
    /// Bound domain (lowercase-normalized)
    pub domain: String,
    /// Config generation at allocation time (empty string = no generation source)
    pub generation_id: String,
}

/// Fake address allocation error (RIL-020/RIL-142): message wording may evolve,
/// `code()` is stable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FakeIpError {
    /// Pool full with every address pinned by active sessions -- never steal an
    /// in-use address, fail explicitly (the DNS side answers SERVFAIL; an active
    /// session's address is never handed to a new domain).
    #[error(
        "fake-ip pool full (capacity {capacity}) and every address pinned by active sessions; refusing to hand an in-use address to {domain:?}"
    )]
    Exhausted {
        /// Domain that triggered the allocation
        domain: String,
        /// Pool capacity (address count)
        capacity: u64,
    },
    /// v6 allocation requested while no v6 pool is configured (`range6` absent) --
    /// the caller (DNS engine) falls back to real resolution on this
    /// (legacy zero-difference path), never fabricating an address.
    #[error("fake-ip v6 pool not configured (range6 absent), refusing v6 allocation: {domain:?}")]
    NoV6Pool {
        /// Domain that triggered the allocation
        domain: String,
    },
}

impl FakeIpError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            FakeIpError::Exhausted { .. } => "fake_ip.pool.exhausted",
            FakeIpError::NoV6Pool { .. } => "fake_ip.pool.no_v6",
        }
    }
}

/// Single-address binding: domain + generation context + pinned flag
/// (RIL-020 upgrade from a bare domain).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Binding {
    domain: String,
    generation_id: String,
    pinned: bool,
}

/// Address family (RIL-142): v4/v6 each have their own pool bounds and cursor;
/// the forward/reverse tables are shared (keyed by domain/IpAddr respectively --
/// the family is carried by the address itself, so the spaces do not overlap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// v6 pool bounds and cursor (RIL-142): structurally identical to the v4 pool
/// (base/host_bits/cursor).
struct V6Pool {
    base: u128,
    host_bits: u32,
    cursor: AtomicU64,
}

/// Fake-IP pool: `base`/`host_bits` bound it (v4), with an optional v6 pool
/// (RIL-142) and `forward`/`reverse` bidirectional tables (shared by both families
/// with explicit key families).
pub struct FakeIpTable {
    base: u32,
    host_bits: u32,
    cursor: AtomicU64,
    v6: Option<V6Pool>,
    state: Mutex<PoolState>,
}

struct PoolState {
    /// forward key = (domain, family) -- interleaved A/AAAA queries each get a
    /// stable address in their own family (RIL-142: a single key would be
    /// overwritten by the later-queried family, breaking "same domain, same
    /// address per family").
    forward: HashMap<(String, u8), IpAddr>,
    reverse: HashMap<IpAddr, Binding>,
}

impl FakeIpTable {
    /// Build from a CIDR (e.g. `198.18.0.0/15`). IPv4 only; prefix <= 30 (pool
    /// has at least 4 addresses). Attach a v6 pool via
    /// [`FakeIpTable::with_v6_cidr`].
    pub fn from_cidr(cidr: &str) -> Result<Self, String> {
        let (ip_part, prefix_part) = cidr
            .split_once('/')
            .ok_or_else(|| format!("fake-ip range missing prefix length: {cidr:?}"))?;
        let ip: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("fake-ip range has an invalid address: {ip_part:?}"))?;
        let prefix: u32 = prefix_part
            .parse()
            .map_err(|_| format!("fake-ip range has an invalid prefix: {prefix_part:?}"))?;
        if prefix == 0 || prefix > 30 {
            return Err(format!(
                "fake-ip range prefix must be within 1..=30 (pool has at least 4 addresses): {cidr:?}"
            ));
        }
        let host_bits = 32 - prefix;
        Ok(Self {
            base: u32::from(ip) & Self::mask(host_bits),
            host_bits,
            cursor: AtomicU64::new(0),
            v6: None,
            state: Mutex::new(PoolState {
                forward: HashMap::new(),
                reverse: HashMap::new(),
            }),
        })
    }

    /// Attach a v6 pool (RIL-142): a valid IPv6 CIDR, prefix 1..=126 (pool has
    /// at least 4 addresses). Callable only once on a v4 table (repeat calls
    /// error).
    pub fn with_v6_cidr(mut self, cidr: &str) -> Result<Self, String> {
        if self.v6.is_some() {
            return Err(
                "fake-ip v6 pool already configured (cannot be attached twice)".to_string(),
            );
        }
        let (ip_part, prefix_part) = cidr
            .split_once('/')
            .ok_or_else(|| format!("fake-ip v6 range missing prefix length: {cidr:?}"))?;
        let ip: Ipv6Addr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("fake-ip v6 range has an invalid address: {ip_part:?}"))?;
        let prefix: u32 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("fake-ip v6 range has an invalid prefix: {prefix_part:?}"))?;
        if prefix == 0 || prefix > 126 {
            return Err(format!(
                "fake-ip v6 range prefix must be within 1..=126 (pool has at least 4 addresses): {cidr:?}"
            ));
        }
        let host_bits = 128 - prefix;
        let mask = if host_bits >= 128 {
            u128::MAX
        } else {
            u128::MAX << host_bits
        };
        self.v6 = Some(V6Pool {
            base: u128::from(ip) & mask,
            host_bits,
            cursor: AtomicU64::new(0),
        });
        Ok(self)
    }

    fn mask(host_bits: u32) -> u32 {
        if host_bits == 0 {
            u32::MAX
        } else {
            u32::MAX << host_bits
        }
    }

    /// Family bounds as parameters (base in unified u128 form, host_bits, capacity).
    fn family_params(&self, family: Family) -> (u128, u32, u64) {
        match family {
            Family::V4 => (
                u128::from(self.base),
                self.host_bits,
                1u64 << self.host_bits,
            ),
            Family::V6 => {
                let v6 = self
                    .v6
                    .as_ref()
                    .expect("v6 pool present (checked by caller)");
                (
                    v6.base,
                    v6.host_bits,
                    if v6.host_bits >= 64 {
                        u64::MAX
                    } else {
                        1u64 << v6.host_bits
                    },
                )
            }
        }
    }

    fn family_cursor(&self, family: Family) -> &AtomicU64 {
        match family {
            Family::V4 => &self.cursor,
            Family::V6 => &self.v6.as_ref().expect("v6 pool present").cursor,
        }
    }

    fn make_addr(&self, family: Family, offset: u128) -> IpAddr {
        match family {
            Family::V4 => IpAddr::V4(Ipv4Addr::from(u32::try_from(offset).expect("v4 offset"))),
            Family::V6 => IpAddr::V6(Ipv6Addr::from(offset)),
        }
    }

    /// Whether the address belongs to this pool (same network bits, including
    /// the network address itself).
    pub fn in_range(&self, ip: &Ipv4Addr) -> bool {
        (u32::from(*ip) & Self::mask(self.host_bits)) == self.base
    }

    /// Whether the address belongs to either family of this pool (RIL-142: a v6
    /// address is always false when no v6 pool is attached).
    pub fn in_range_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.in_range(v4),
            IpAddr::V6(v6) => match &self.v6 {
                Some(pool) => {
                    let mask = if pool.host_bits >= 128 {
                        u128::MAX
                    } else {
                        u128::MAX << pool.host_bits
                    };
                    u128::from(*v6) & mask == pool.base
                }
                None => false,
            },
        }
    }

    /// Assign a stable fake address for a domain (legacy entry point, pin-unaware):
    /// already-assigned domains hit directly; otherwise take the next address from
    /// the cursor (wrapping around) and write both tables. Domains are normalized to
    /// lowercase (DNS is case-insensitive). All new integrations after RIL-020 use
    /// [`FakeIpTable::alloc_with_generation`].
    pub fn alloc(&self, domain: &str) -> Ipv4Addr {
        let key = domain.to_ascii_lowercase();
        let mut state = self.state.lock().expect("fake-ip pool lock");
        if let Some(IpAddr::V4(ip)) = state.forward.get(&(key.clone(), Family::V4 as u8)) {
            return *ip;
        }
        let capacity = 1u64 << self.host_bits;
        let offset = (self.cursor.fetch_add(1, Ordering::Relaxed) % capacity) as u32;
        let ip = Ipv4Addr::from(self.base.wrapping_add(offset));
        state
            .forward
            .insert((key.clone(), Family::V4 as u8), IpAddr::V4(ip));
        state.reverse.insert(
            IpAddr::V4(ip),
            Binding {
                domain: key,
                generation_id: String::new(),
                pinned: false,
            },
        );
        ip
    }

    /// Assign a stable fake address for a domain with resolution context
    /// (RIL-020 entry point):
    /// - Re-allocating an existing domain: if pinned, the binding is **frozen**
    ///   (address and generation context are returned unchanged -- acceptance:
    ///   "old session references are not reused early"); if unpinned, the address
    ///   is unchanged but the generation context is refreshed to this allocation;
    /// - New domain: scan from the cursor, **skipping pinned addresses**; occupy the
    ///   first free or unpinned (reclaimable) address found. If all addresses are
    ///   pinned, return `Exhausted` (never steal an in-use address; the DNS side
    ///   answers SERVFAIL).
    pub fn alloc_with_generation(
        &self,
        domain: &str,
        generation_id: &str,
    ) -> Result<Ipv4Addr, FakeIpError> {
        match self.alloc_family(domain, generation_id, Family::V4)? {
            IpAddr::V4(ip) => Ok(ip),
            IpAddr::V6(_) => unreachable!("v4-family allocation always returns a v4 address"),
        }
    }

    /// Assign a stable fake v6 address for a domain with resolution context
    /// (RIL-142): semantics match [`FakeIpTable::alloc_with_generation`] (families
    /// are independent -- the v6 pool has its own cursor and bounds; pinning,
    /// freezing, and exhaustion are judged within the v6 pool). With no v6 pool
    /// configured (`range6` absent), return explicit [`FakeIpError::NoV6Pool`]
    /// (callers fall back to real resolution, never fabricating an address).
    pub fn alloc_v6_with_generation(
        &self,
        domain: &str,
        generation_id: &str,
    ) -> Result<Ipv6Addr, FakeIpError> {
        if self.v6.is_none() {
            return Err(FakeIpError::NoV6Pool {
                domain: domain.to_ascii_lowercase(),
            });
        }
        match self.alloc_family(domain, generation_id, Family::V6)? {
            IpAddr::V6(ip) => Ok(ip),
            IpAddr::V4(_) => unreachable!("v6-family allocation always returns a v6 address"),
        }
    }

    /// Family-generic allocation core (RIL-142, generalized from the v4 logic;
    /// scanning, pin skipping, and freezing semantics match RIL-020 verbatim,
    /// with each family having its own cursor and bounds).
    fn alloc_family(
        &self,
        domain: &str,
        generation_id: &str,
        family: Family,
    ) -> Result<IpAddr, FakeIpError> {
        let key = domain.to_ascii_lowercase();
        let mut state = self.state.lock().expect("fake-ip pool lock");
        let fkey = (key.clone(), family as u8);
        if let Some(ip) = state.forward.get(&fkey).copied() {
            let binding = state.reverse.get_mut(&ip).expect("tables stay consistent");
            if !binding.pinned {
                // Unpinned re-resolution: address stays stable, generation context
                // refreshed to the latest resolution
                binding.generation_id = generation_id.to_string();
            }
            return Ok(ip);
        }
        let (base, _host_bits, capacity) = self.family_params(family);
        // Scan from the cursor (skipping pinned entries); advance the cursor only
        // once an address is settled on
        let start = self.family_cursor(family).load(Ordering::Relaxed);
        for step in 0..capacity {
            let offset = (start + step) % capacity;
            let addr = self.make_addr(family, base.wrapping_add(u128::from(offset)));
            match state.reverse.get(&addr) {
                Some(b) if b.pinned => continue, // in use by an active session: never handed off
                Some(_) => {
                    // Unpinned reclaimable address: existing wrap semantics (the old
                    // domain entry stays in forward -- that domain still hits its old
                    // address -- while reverse is assigned to the new domain)
                    state.forward.insert(fkey, addr);
                    state.reverse.insert(
                        addr,
                        Binding {
                            domain: key,
                            generation_id: generation_id.to_string(),
                            pinned: false,
                        },
                    );
                    self.family_cursor(family)
                        .store(start + step + 1, Ordering::Relaxed);
                    return Ok(addr);
                }
                None => {
                    // Free address: occupy it directly
                    state.forward.insert(fkey, addr);
                    state.reverse.insert(
                        addr,
                        Binding {
                            domain: key,
                            generation_id: generation_id.to_string(),
                            pinned: false,
                        },
                    );
                    self.family_cursor(family)
                        .store(start + step + 1, Ordering::Relaxed);
                    return Ok(addr);
                }
            }
        }
        Err(FakeIpError::Exhausted {
            domain: key,
            capacity,
        })
    }

    /// Pin an address (call when an active flow holds a reference): while pinned,
    /// the allocator never hands off the address and the binding is frozen (domain
    /// and generation context are not rewritten). Returns false if the address is
    /// not in the pool (idempotent re-pin returns true).
    pub fn pin(&self, ip: &Ipv4Addr) -> bool {
        self.pin_ip(&IpAddr::V4(*ip))
    }

    /// Family-generic pin (RIL-142).
    pub fn pin_ip(&self, ip: &IpAddr) -> bool {
        let mut state = self.state.lock().expect("fake-ip pool lock");
        match state.reverse.get_mut(ip) {
            Some(binding) => {
                binding.pinned = true;
                true
            }
            None => false,
        }
    }

    /// Release a pin (call after the session drains): the address becomes
    /// reclaimable again; a no-op if it is not in the pool.
    pub fn release(&self, ip: &Ipv4Addr) {
        self.release_ip(&IpAddr::V4(*ip))
    }

    /// Family-generic unpin (RIL-142).
    pub fn release_ip(&self, ip: &IpAddr) {
        if let Some(binding) = self
            .state
            .lock()
            .expect("fake-ip pool lock")
            .reverse
            .get_mut(ip)
        {
            binding.pinned = false;
        }
    }

    /// Reverse-look-up a fake address back to its origin domain (for inbound
    /// rewriting; returns None if unallocated/out-of-pool).
    pub fn reverse(&self, ip: &Ipv4Addr) -> Option<String> {
        self.reverse_ip(&IpAddr::V4(*ip))
    }

    /// Family-generic reverse lookup (RIL-142).
    pub fn reverse_ip(&self, ip: &IpAddr) -> Option<String> {
        self.state
            .lock()
            .expect("fake-ip pool lock")
            .reverse
            .get(ip)
            .map(|b| b.domain.clone())
    }

    /// Reverse-look-up a fake address with its resolution context (RIL-020):
    /// domain plus the config generation at allocation time. A pinned address's
    /// context is frozen while pinned -- what active sessions see stays constant;
    /// out-of-pool/unallocated returns None (callers must not fabricate a domain
    /// association from that).
    pub fn reverse_with_context(&self, ip: &Ipv4Addr) -> Option<ResolutionContext> {
        self.reverse_with_context_ip(&IpAddr::V4(*ip))
    }

    /// Family-generic context reverse lookup (RIL-142).
    pub fn reverse_with_context_ip(&self, ip: &IpAddr) -> Option<ResolutionContext> {
        self.state
            .lock()
            .expect("fake-ip pool lock")
            .reverse
            .get(ip)
            .map(|b| ResolutionContext {
                domain: b.domain.clone(),
                generation_id: b.generation_id.clone(),
            })
    }

    /// Number of domains allocated in the pool (observability; both families combined).
    pub fn len(&self) -> usize {
        self.state.lock().expect("fake-ip pool lock").forward.len()
    }

    /// Whether the pool is empty (observability).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Exception domain table (RIL-142): full-label suffix matching (lowercase
/// normalized) -- `example.com` matches `example.com` and `a.example.com`, but not
/// `notexample.com`. A/AAAA queries that hit an exception skip pool allocation and
/// resolve for real as usual (synthetic answers never override the explicit
/// exception set). An empty table never matches (no change for existing setups).
pub struct FakeIpExceptions {
    suffixes: Vec<String>,
}

impl FakeIpExceptions {
    /// Build from the config exception list (bare domain suffixes; blanks and
    /// leading/trailing dots are normalized away).
    pub fn new(entries: &[String]) -> Self {
        Self {
            suffixes: entries
                .iter()
                .map(|e| e.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect(),
        }
    }

    /// Exception match (full-label suffix, case-insensitive; trailing-dot and
    /// multi-label roots tolerated).
    pub fn matches(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.suffixes
            .iter()
            .any(|e| d == *e || d.ends_with(&format!(".{e}")))
    }

    /// Number of entries (observability).
    pub fn len(&self) -> usize {
        self.suffixes.len()
    }

    /// Whether empty (observability).
    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty()
    }
}

/// Inbound target backfill (G1-10): when `host` is a fake address from this pool
/// (both IPv4 and IPv6 recognized since RIL-142), reverse-look-up the origin domain;
/// if `host` is a domain or an out-of-pool address, return None (pass through
/// unchanged). The inbound side uses it to restore the domain from a fake address
/// assigned by DNS, so routing rules can match by domain.
pub fn reverse_host(table: &FakeIpTable, host: &str) -> Option<String> {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    // A v6 literal contains a colon (an all-numeric string is v4); if parsing
    // fails, pass through as a domain
    let ip: IpAddr = trimmed.parse().ok()?;
    if !table.in_range_ip(&ip) {
        return None;
    }
    table.reverse_ip(&ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_cidr_parses_and_bounds() {
        let t = FakeIpTable::from_cidr("198.18.0.0/15").expect("should build");
        assert!(t.in_range(&Ipv4Addr::new(198, 18, 0, 1)));
        assert!(t.in_range(&Ipv4Addr::new(198, 19, 255, 255)));
        assert!(!t.in_range(&Ipv4Addr::new(198, 20, 0, 0)));
        assert!(!t.in_range(&Ipv4Addr::new(192, 168, 1, 1)));

        assert!(
            FakeIpTable::from_cidr("198.18.0.0").is_err(),
            "missing prefix"
        );
        assert!(
            FakeIpTable::from_cidr("198.18.0.0/x").is_err(),
            "invalid prefix"
        );
        assert!(
            FakeIpTable::from_cidr("host/24").is_err(),
            "invalid address"
        );
        assert!(
            FakeIpTable::from_cidr("198.18.0.0/0").is_err(),
            "prefix 0 rejected"
        );
        assert!(
            FakeIpTable::from_cidr("198.18.0.0/31").is_err(),
            "prefix >30 rejected"
        );
        assert!(FakeIpTable::from_cidr("::1/64").is_err(), "IPv6 rejected");
    }

    #[test]
    fn alloc_is_stable_and_reversible() {
        let t = FakeIpTable::from_cidr("198.18.0.0/15").expect("should build");
        let a = t.alloc("Example.COM");
        let b = t.alloc("example.com");
        assert_eq!(
            a, b,
            "same domain (case-insensitive) always gets the same address"
        );
        assert!(t.in_range(&a));
        assert_eq!(
            t.reverse(&a).as_deref(),
            Some("example.com"),
            "reverse restores the origin domain"
        );
        assert_eq!(t.len(), 1);

        let c = t.alloc("other.example");
        assert_ne!(a, c, "different domains get different addresses");
        assert_eq!(t.reverse(&c).as_deref(), Some("other.example"));
        assert_eq!(
            t.reverse(&Ipv4Addr::new(8, 8, 8, 8)),
            None,
            "out-of-pool reverse returns None"
        );
    }

    #[test]
    fn alloc_walks_pool_then_wraps() {
        // A /30 pool has exactly 4 addresses: five allocations trigger wrapping
        // (the 5th reuses the 1st address)
        let t = FakeIpTable::from_cidr("198.18.0.0/30").expect("should build");
        let first = t.alloc("d1");
        let mut seen = vec![first];
        for i in 2..=4 {
            seen.push(t.alloc(&format!("d{i}")));
        }
        for (i, ip) in seen.iter().enumerate() {
            assert!(t.in_range(ip), "d{} out of pool", i + 1);
        }
        let unique: std::collections::HashSet<_> = seen.iter().collect();
        assert_eq!(
            unique.len(),
            4,
            "addresses are distinct before the pool fills"
        );
        let wrapped = t.alloc("d5");
        assert_eq!(wrapped, first, "wrap reuses the first address");
    }

    #[test]
    fn reverse_host_rewrites_only_pool_ips() {
        let t = FakeIpTable::from_cidr("198.18.0.0/15").expect("should build");
        let ip = t.alloc("backfill.example");
        let ip_str = ip.to_string();

        assert_eq!(
            reverse_host(&t, &ip_str).as_deref(),
            Some("backfill.example"),
            "in-pool fake address backfills the domain"
        );
        assert_eq!(
            reverse_host(&t, "example.com"),
            None,
            "domain passes through"
        );
        assert_eq!(
            reverse_host(&t, "8.8.8.8"),
            None,
            "out-of-pool IP passes through"
        );
        assert_eq!(
            reverse_host(&t, "not an ip"),
            None,
            "non-address passes through"
        );
    }

    /// RIL-020 acceptance "old session references are not reused early": a pinned
    /// address is never handed off during wrap allocation, and the binding
    /// (domain + generation) is frozen; unpinned addresses are reclaimed as usual.
    #[test]
    fn pinned_binding_survives_wrap_and_freezes() {
        let t = FakeIpTable::from_cidr("198.18.0.0/30").expect("should build");
        let g1 = "gen-0001";
        let ip1 = t
            .alloc_with_generation("live.example", g1)
            .expect("first allocation");
        assert!(t.pin(&ip1), "pin the in-use address");

        // Fill the whole pool via wrap allocation: d2/d3 take unpinned ones among
        // the remaining 3 addresses (after d4 settles, only the pinned ip1 is left
        // unavailable)
        let mut others = Vec::new();
        for i in 2..=4 {
            others.push(
                t.alloc_with_generation(&format!("d{i}"), g1)
                    .expect("allocatable before all pinned"),
            );
        }
        assert!(
            others.iter().all(|ip| *ip != ip1),
            "pinned address is not handed off: {others:?}"
        );
        // Pinned binding frozen: domain and generation stay unchanged
        assert_eq!(
            t.reverse_with_context(&ip1),
            Some(ResolutionContext {
                domain: "live.example".to_string(),
                generation_id: g1.to_string(),
            }),
            "active sessions see a constant binding"
        );

        // After release the address becomes reclaimable
        t.release(&ip1);
        let reuser = t
            .alloc_with_generation("next.example", g1)
            .expect("reclaimable after release");
        assert_eq!(reuser, ip1, "reclaimed by a new domain after release");
        assert_eq!(
            t.reverse_with_context(&ip1).map(|c| c.domain),
            Some("next.example".to_string()),
            "after reclaim, reverse maps to the new domain"
        );
    }

    /// RIL-020 acceptance: pool full with everything pinned -> explicit Exhausted
    /// (never steal an in-use address; the stable reason code is machine-assertable).
    #[test]
    fn exhausted_when_all_addresses_pinned() {
        let t = FakeIpTable::from_cidr("198.18.0.0/30").expect("should build");
        let g = "gen-exhaust";
        let mut ips = Vec::new();
        for i in 1..=4 {
            let ip = t
                .alloc_with_generation(&format!("d{i}"), g)
                .expect("in-pool allocation");
            t.pin(&ip);
            ips.push(ip);
        }
        let err = t
            .alloc_with_generation("d5", g)
            .expect_err("all pinned must reject allocation");
        let FakeIpError::Exhausted { domain, capacity } = &err else {
            panic!("must be Exhausted: {err:?}")
        };
        assert_eq!(domain, "d5");
        assert_eq!(*capacity, 4);
        assert_eq!(err.code(), "fake_ip.pool.exhausted");
        // Pinned bindings are unaffected by the failed allocation
        assert_eq!(
            t.reverse(&ips[0]).as_deref(),
            Some("d1"),
            "pinned binding unaffected by the Exhausted allocation"
        );
    }

    /// RIL-020 resolution context: an unpinned re-resolution refreshes the
    /// generation; once pinned, re-resolution is frozen (neither address nor
    /// generation moves); same-generation allocation returns the same address
    /// (stable).
    #[test]
    fn context_refreshes_only_while_unpinned() {
        let t = FakeIpTable::from_cidr("198.18.0.0/15").expect("should build");
        let ip = t
            .alloc_with_generation("ctx.example", "gen-a")
            .expect("allocation");
        // Unpinned: re-resolution refreshes the generation, address unchanged
        let again = t
            .alloc_with_generation("ctx.example", "gen-b")
            .expect("re-allocation");
        assert_eq!(ip, again, "same domain always gets the same address");
        assert_eq!(
            t.reverse_with_context(&ip).map(|c| c.generation_id),
            Some("gen-b".to_string()),
            "unpinned re-resolution refreshes the generation"
        );
        // Pinned: re-resolution is frozen, generation stays
        t.pin(&ip);
        let _ = t
            .alloc_with_generation("ctx.example", "gen-c")
            .expect("re-allocation");
        assert_eq!(
            t.reverse_with_context(&ip),
            Some(ResolutionContext {
                domain: "ctx.example".to_string(),
                generation_id: "gen-b".to_string(),
            }),
            "binding frozen while pinned (generation does not drift on re-resolution)"
        );
        t.release(&ip);
    }

    /// RIL-020 acceptance negative guard "unknown domain origins are not linked to
    /// processes": reverse lookup of out-of-pool/unallocated addresses is always
    /// None -- callers get no domain credentials and cannot fabricate an unknown
    /// target onto some domain's session.
    #[test]
    fn reverse_context_never_invents_unknown_domains() {
        let t = FakeIpTable::from_cidr("198.18.0.0/30").expect("should build");
        let known = t
            .alloc_with_generation("known.example", "gen-k")
            .expect("allocation");
        let unknown: Ipv4Addr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            t.reverse_with_context(&unknown),
            None,
            "no credentials out of pool"
        );
        // In-pool but unallocated is also None (in_range but not in the tables;
        // known takes the first slot, the next is free)
        let in_range_unallocated = Ipv4Addr::from(u32::from(known).wrapping_add(1));
        assert!(t.in_range(&in_range_unallocated));
        assert_eq!(
            t.reverse_with_context(&in_range_unallocated),
            None,
            "no credentials for unallocated in-pool addresses"
        );
    }

    /// RIL-142 dual-stack: the v6 pool allocates/reverse-looks-up/pins
    /// independently and does not overlap the v4 pool; reverse_host is the unified
    /// funnel recognizing both families (including bracketed v6 literals).
    #[test]
    fn v6_pool_allocates_isolates_and_reverse_hosts() {
        let t = FakeIpTable::from_cidr("198.18.0.0/30")
            .expect("v4 pool")
            .with_v6_cidr("fd6e:fd93:5d8f::/126")
            .expect("v6 pool");

        // v6 allocation is stable and stays within the v6 range
        let a6 = t
            .alloc_v6_with_generation("dual.example", "g")
            .expect("v6 allocation");
        let a6_again = t
            .alloc_v6_with_generation("DUAL.EXAMPLE", "g")
            .expect("same domain (case-insensitive)");
        assert_eq!(a6, a6_again, "v6 same domain always gets the same address");
        assert!(
            t.in_range_ip(&IpAddr::V6(a6)),
            "v6 falls in the v6 pool range"
        );
        assert!(
            !t.in_range_ip(&IpAddr::V6("fe80::1".parse().unwrap())),
            "out-of-pool v6 is out of bounds"
        );
        assert_eq!(
            t.reverse_ip(&IpAddr::V6(a6)).as_deref(),
            Some("dual.example"),
            "v6 reverse restores the domain"
        );

        // v4 allocation works as usual and stays disjoint from v6 (family isolation)
        let a4 = t
            .alloc_with_generation("dual.example", "g")
            .expect("v4 allocation");
        assert!(t.in_range(&a4), "v4 falls in the v4 pool range");
        assert_ne!(
            IpAddr::from(a4),
            IpAddr::from(a6),
            "family address spaces are disjoint"
        );
        assert_eq!(
            t.reverse_with_context_ip(&IpAddr::V4(a4)).map(|c| c.domain),
            Some("dual.example".to_string()),
            "v4 reverse is unaffected by the v6 binding"
        );
        assert_eq!(
            t.reverse_with_context_ip(&IpAddr::V6(a6)).map(|c| c.domain),
            Some("dual.example".to_string()),
            "v6 reverse is unaffected by the v4 binding"
        );

        // reverse_host funnel: a bracketed v6 literal backfills the domain;
        // out-of-pool v6 passes through
        assert_eq!(
            reverse_host(&t, &format!("[{a6}]")).as_deref(),
            Some("dual.example"),
            "bracketed v6 literal backfills the domain"
        );
        assert_eq!(
            reverse_host(&t, "fe80::1"),
            None,
            "out-of-pool v6 passes through"
        );
    }

    /// RIL-142: with no v6 pool, v6 allocation returns explicit `NoV6Pool`
    /// (stable machine-facing code; the DNS engine falls back to real resolution
    /// on this); v6 reverse lookup is always None (nothing fabricated).
    #[test]
    fn v6_absent_alloc_is_explicit_no_v6() {
        let t = FakeIpTable::from_cidr("198.18.0.0/15").expect("should build");
        let err = t
            .alloc_v6_with_generation("v6.example", "g")
            .expect_err("missing v6 pool must reject explicitly");
        let FakeIpError::NoV6Pool { domain } = &err else {
            panic!("must be NoV6Pool: {err:?}")
        };
        assert_eq!(domain, "v6.example");
        assert_eq!(err.code(), "fake_ip.pool.no_v6");
        assert_eq!(
            t.reverse_ip(&IpAddr::V6("fd00::1".parse().unwrap())),
            None,
            "reverse without a v6 pool is always None"
        );
        assert!(
            FakeIpTable::from_cidr("198.18.0.0/30")
                .unwrap()
                .with_v6_cidr("fd00::/127")
                .is_err(),
            "v6 prefix >126 rejected (pool has at least 4 addresses)"
        );
        assert!(
            FakeIpTable::from_cidr("198.18.0.0/30")
                .unwrap()
                .with_v6_cidr("fd00::")
                .is_err(),
            "v6 missing prefix rejected"
        );
    }

    /// RIL-142 exception table: full-label suffix matching (case/trailing-dot
    /// tolerant); an empty table is always false.
    #[test]
    fn exceptions_match_full_label_suffixes() {
        let x = FakeIpExceptions::new(&[
            "Example.COM".to_string(),
            "  .internal. ".to_string(),
            "".to_string(),
        ]);
        assert!(x.matches("example.com"), "exact match");
        assert!(
            x.matches("a.Example.COM."),
            "subdomain match (trailing-dot tolerated)"
        );
        assert!(
            x.matches("x.internal"),
            "normalization strips blanks and surrounding dots"
        );
        assert!(!x.matches("notexample.com"), "not a full label, no match");
        assert!(!x.matches("other.dev"), "absent, no match");
        assert_eq!(x.len(), 2, "empty entries stripped");
        assert!(
            !FakeIpExceptions::new(&[]).matches("anything.example"),
            "empty table never matches"
        );
    }

    /// RIL-142: v6 pool pinning/wrapping/exhaustion semantics mirror v4 verbatim
    /// (judged independently per family).
    #[test]
    fn v6_pin_wrap_and_exhaustion_mirror_v4() {
        // A /126 pool has exactly 4 addresses
        let t = FakeIpTable::from_cidr("198.18.0.0/30")
            .expect("v4 pool (sentinel, not participating)")
            .with_v6_cidr("fd6e:fd93:5d8f::/126")
            .expect("v6 pool");
        let g = "gen-v6";
        let mut ips = Vec::new();
        for i in 1..=4 {
            let ip = t
                .alloc_v6_with_generation(&format!("d{i}.example"), g)
                .expect("v6 in-pool allocation");
            t.pin_ip(&IpAddr::V6(ip));
            ips.push(ip);
        }
        let err = t
            .alloc_v6_with_generation("d5.example", g)
            .expect_err("v6 all pinned must reject");
        let FakeIpError::Exhausted { capacity, .. } = &err else {
            panic!("must be Exhausted: {err:?}")
        };
        assert_eq!(*capacity, 4, "v6 pool capacity counted independently");
        assert!(
            ips.iter()
                .all(|ip| t.reverse_ip(&IpAddr::V6(*ip)).is_some()),
            "pinned v6 bindings unaffected by the Exhausted allocation"
        );
        // Reclaimable after releasing the first address
        t.release_ip(&IpAddr::V6(ips[0]));
        let reuser = t
            .alloc_v6_with_generation("next.example", g)
            .expect("reclaimable after release");
        assert_eq!(reuser, ips[0], "v6 reclaim reuses the released address");
    }
}
