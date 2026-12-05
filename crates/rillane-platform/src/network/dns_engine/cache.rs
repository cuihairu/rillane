//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): TTL-clamped cache + negative cache (D-4). Contents moved verbatim; no behavior or API change.

use super::wire::*;

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::network::dns::DnsCacheConfig;

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
// ---------------------------------------------------------------------------

struct CacheEntry {
    expires: Instant,
    seq: u64,
    data: CacheEntryData,
}

enum CacheEntryData {
    Positive(Vec<DnsAnswer>),
    Negative,
}

/// Cache hit shape
#[derive(Debug, Clone)]
pub(crate) enum CacheHit {
    Positive(Vec<DnsAnswer>),
    Negative,
}

/// TTL-clamped cache (key = normalized domain + qtype; negative cache has its
/// own switch)
pub(crate) struct DnsCache {
    max_entries: usize,
    min_ttl: u64,
    max_ttl: u64,
    enable_negative: bool,
    negative_ttl: u64,
    entries: HashMap<(String, u16), CacheEntry>,
    seq: u64,
}

impl DnsCache {
    pub(crate) fn new(cfg: &DnsCacheConfig) -> Self {
        Self {
            max_entries: cfg.max_entries.max(1),
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl.max(cfg.min_ttl),
            enable_negative: cfg.enable_negative_cache,
            negative_ttl: cfg.negative_ttl,
            entries: HashMap::new(),
            seq: 0,
        }
    }

    /// Look up a hit (expired entries removed on the spot; the `now` argument
    /// lets tests pin timing)
    pub(crate) fn get(&mut self, key: &(String, u16), now: Instant) -> Option<CacheHit> {
        let expired = self.entries.get(key)?.expires <= now;
        if expired {
            self.entries.remove(key);
            return None;
        }
        match &self.entries.get(key)?.data {
            CacheEntryData::Positive(a) => Some(CacheHit::Positive(a.clone())),
            CacheEntryData::Negative => Some(CacheHit::Negative),
        }
    }

    /// Insert into the positive cache (TTL clamped per answer; all-zero TTLs
    /// are not cached, §5-E3)
    pub(crate) fn insert_positive(
        &mut self,
        key: (String, u16),
        answers: &[DnsAnswer],
        now: Instant,
    ) {
        let mut clamped: Vec<DnsAnswer> = Vec::with_capacity(answers.len());
        let mut entry_ttl: Option<u64> = None;
        for a in answers {
            let raw = u64::from(a.ttl);
            if raw == 0 {
                continue;
            }
            let t = raw.clamp(self.min_ttl, self.max_ttl);
            let mut a = a.clone();
            a.ttl = u32::try_from(t).unwrap_or(u32::MAX);
            entry_ttl = Some(entry_ttl.map_or(t, |e: u64| e.min(t)));
            clamped.push(a);
        }
        let Some(ttl) = entry_ttl else {
            return;
        };
        self.evict_if_full(&key);
        self.seq += 1;
        self.entries.insert(
            key,
            CacheEntry {
                expires: now + Duration::from_secs(ttl),
                seq: self.seq,
                data: CacheEntryData::Positive(clamped),
            },
        );
    }

    /// Insert into the negative cache (independent switch and TTL)
    pub(crate) fn insert_negative(&mut self, key: (String, u16), now: Instant) {
        if !self.enable_negative {
            return;
        }
        self.evict_if_full(&key);
        self.seq += 1;
        self.entries.insert(
            key,
            CacheEntry {
                expires: now + Duration::from_secs(self.negative_ttl),
                seq: self.seq,
                data: CacheEntryData::Negative,
            },
        );
    }

    /// Evict the earliest insertion when full (seq order, D-4)
    fn evict_if_full(&mut self, key: &(String, u16)) {
        if self.entries.contains_key(key) || self.entries.len() < self.max_entries {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.entries.remove(&k);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}
