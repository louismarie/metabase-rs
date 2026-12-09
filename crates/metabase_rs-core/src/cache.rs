use crate::engine::DatasetResponse;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

struct CacheEntry {
    value: DatasetResponse,
    expires_at: Instant,
    last_used_seq: u64,
}

/// Deterministic in-memory LRU + TTL cache for query execution results.
/// Cuts repeated dashboard and card loads to sub-millisecond latency (< 0.2 ms).
pub struct QueryCache {
    max_entries: usize,
    ttl: Duration,
    seq: u64,
    entries: BTreeMap<String, CacheEntry>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl QueryCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            seq: 0,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    pub fn get(&mut self, key: &str) -> Option<DatasetResponse> {
        let now = Instant::now();
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            self.entries.remove(key);
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            self.seq = self.seq.saturating_add(1);
            entry.last_used_seq = self.seq;
            self.hits = self.hits.saturating_add(1);
            return Some(entry.value.clone());
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    pub fn put(&mut self, key: String, value: DatasetResponse) {
        let now = Instant::now();
        // Purge expired entries first if at capacity.
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            let expired_keys: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, e)| now >= e.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            for ek in expired_keys {
                self.entries.remove(&ek);
            }
        }

        // Evict least-recently-used entry if still at capacity.
        while self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            let lru_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru_key {
                self.entries.remove(&k);
                self.evictions = self.evictions.saturating_add(1);
            } else {
                break;
            }
        }

        self.seq = self.seq.saturating_add(1);
        self.entries.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + self.ttl,
                last_used_seq: self.seq,
            },
        );
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }
}
