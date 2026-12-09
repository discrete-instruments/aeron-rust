use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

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

#[derive(Debug, Clone)]
struct StoredDedupEntry {
    seq: u64,
    entry: DedupEntry,
}

/// Bounded fair-per-client FIFO deduplication cache whose capacity and entries serialize into snapshots.
#[derive(Debug, Clone)]
pub struct BoundedDedupCache {
    capacity: usize,
    next_seq: u64,
    by_seq: BTreeMap<u64, DedupKey>,
    per_client: HashMap<i64, VecDeque<(u64, i64)>>,
    client_rank: BTreeSet<(usize, Reverse<u64>, i64)>,
    entries: HashMap<DedupKey, StoredDedupEntry>,
    evictions: u64,
}

impl BoundedDedupCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            next_seq: 0,
            by_seq: BTreeMap::new(),
            per_client: HashMap::new(),
            client_rank: BTreeSet::new(),
            entries: HashMap::with_capacity(capacity.min(4096)),
            evictions: 0,
        }
    }

    #[inline]
    fn rank_key(cid: i64, q: &VecDeque<(u64, i64)>) -> Option<(usize, Reverse<u64>, i64)> {
        q.front().map(|&(seq, _)| (q.len(), Reverse(seq), cid))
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
        self.entries.get(key).map(|s| &s.entry)
    }

    #[inline]
    pub fn contains(&self, key: &DedupKey) -> bool {
        self.entries.contains_key(key)
    }

    /// Inserts or replaces an entry, evicting oldest entries from the busiest client when exceeding `capacity`.
    pub fn insert(&mut self, key: DedupKey, entry: DedupEntry) {
        if self.capacity == 0 {
            return;
        }
        let old_seq = if let Some(old) = self.entries.remove(&key) {
            self.by_seq.remove(&old.seq);
            Some(old.seq)
        } else {
            None
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let q = self.per_client.entry(key.client_id).or_default();
        if let Some(rk) = Self::rank_key(key.client_id, q) {
            self.client_rank.remove(&rk);
        }
        if let Some(old_s) = old_seq {
            q.retain(|&(s, _)| s != old_s);
        }
        q.push_back((seq, key.correlation_id));
        if let Some(rk) = Self::rank_key(key.client_id, q) {
            self.client_rank.insert(rk);
        }
        self.by_seq.insert(seq, key);
        self.entries.insert(key, StoredDedupEntry { seq, entry });
        self.evict_to_bound();
    }

    fn evict_to_bound(&mut self) {
        while self.entries.len() > self.capacity {
            let Some((_, _, cid)) = self.client_rank.pop_last() else {
                break;
            };
            let mut empty = false;
            let popped = if let Some(q) = self.per_client.get_mut(&cid) {
                let p = q.pop_front();
                if let Some(rk) = Self::rank_key(cid, q) {
                    self.client_rank.insert(rk);
                }
                empty = q.is_empty();
                p
            } else {
                None
            };
            if empty {
                self.per_client.remove(&cid);
            }
            if let Some((seq, corr_id)) = popped {
                self.by_seq.remove(&seq);
                if self.entries.remove(&DedupKey::new(cid, corr_id)).is_some() {
                    self.evictions += 1;
                }
            }
        }
    }

    /// Iterates entries in deterministic FIFO insertion order (oldest -> newest) for snapshotting.
    pub fn iter_fifo(&self) -> impl Iterator<Item = (&DedupKey, &DedupEntry)> {
        self.by_seq
            .values()
            .filter_map(move |k| self.entries.get(k).map(|s| (k, &s.entry)))
    }

    pub fn clear(&mut self) {
        self.by_seq.clear();
        self.per_client.clear();
        self.client_rank.clear();
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(seq: i64) -> DedupEntry {
        DedupEntry {
            sequence_index: seq,
            log_position: seq * 64,
            response: vec![seq as u8],
        }
    }

    #[test]
    fn evicts_busiest_client_with_oldest_seq_tiebreak_and_handles_replace_resize_clear() {
        let mut cache = BoundedDedupCache::new(4);
        cache.insert(DedupKey::new(1, 1), mk(1));
        cache.insert(DedupKey::new(1, 2), mk(2));
        cache.insert(DedupKey::new(2, 1), mk(3));
        cache.insert(DedupKey::new(2, 2), mk(4));
        // Replace existing key (seq 0 -> 4) without growing cache; client 1's oldest is now (1, 2) at seq=1.
        cache.insert(DedupKey::new(1, 1), mk(10));
        assert_eq!(cache.len(), 4);
        assert_eq!(cache.evictions(), 0);

        // Client 1 and client 2 both have len 2; client 1's (1, 2) (seq=1) is older than client 2's (2, 1) (seq=2).
        cache.insert(DedupKey::new(3, 1), mk(5));
        assert_eq!(cache.len(), 4);
        assert_eq!(cache.evictions(), 1);
        assert!(!cache.contains(&DedupKey::new(1, 2)));
        assert!(cache.contains(&DedupKey::new(1, 1)));
        assert!(cache.contains(&DedupKey::new(2, 1)));

        // Shrink capacity and clear.
        cache.set_capacity(2);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.evictions(), 3);
        let fifo: Vec<_> = cache.iter_fifo().map(|(k, _)| *k).collect();
        assert_eq!(fifo.len(), 2);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.iter_fifo().count(), 0);
    }
}
