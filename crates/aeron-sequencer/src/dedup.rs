use std::collections::{HashMap, VecDeque};

/// Deterministic exactly-once idempotency key (`(clientId, correlationId)` per `08` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DedupKey {
    pub client_id: i64,
    pub correlation_id: i64,
}

impl DedupKey {
    #[inline]
    pub const fn new(client_id: i64, correlation_id: i64) -> Self {
        Self {
            client_id,
            correlation_id,
        }
    }
}

/// Cached outcome captured at the log position where its response was produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupEntry {
    pub sequence_index: i64,
    pub log_position: i64,
    pub response: Vec<u8>,
}

/// Bounded FIFO deduplication cache whose capacity and entries serialize into snapshots.
#[derive(Debug, Clone)]
pub struct BoundedDedupCache {
    capacity: usize,
    order: VecDeque<DedupKey>,
    entries: HashMap<DedupKey, DedupEntry>,
    evictions: u64,
}

impl BoundedDedupCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(4096)),
            entries: HashMap::with_capacity(capacity.min(4096)),
            evictions: 0,
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to_bound();
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    #[inline]
    pub fn get(&self, key: &DedupKey) -> Option<&DedupEntry> {
        self.entries.get(key)
    }

    #[inline]
    pub fn contains(&self, key: &DedupKey) -> bool {
        self.entries.contains_key(key)
    }

    /// Inserts or replaces an entry, evicting oldest entries when exceeding `capacity`.
    pub fn insert(&mut self, key: DedupKey, entry: DedupEntry) {
        if self.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(entry);
            return;
        }
        self.order.push_back(key);
        self.entries.insert(key, entry);
        self.evict_to_bound();
    }

    fn evict_to_bound(&mut self) {
        while self.entries.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                if self.entries.remove(&oldest).is_some() {
                    self.evictions += 1;
                }
            } else {
                break;
            }
        }
    }

    /// Iterates entries in deterministic FIFO insertion order (oldest -> newest) for snapshotting.
    pub fn iter_fifo(&self) -> impl Iterator<Item = (&DedupKey, &DedupEntry)> {
        self.order
            .iter()
            .filter_map(move |k| self.entries.get(k).map(|v| (k, v)))
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
    }
}
