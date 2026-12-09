use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::counters::SnapshotServiceCounters;
use crate::{Result, SequencerError};

/// Lifecycle state reported by counter `559 SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum SnapshotActivityState {
    Idle = 0,
    Storing = 1,
    Loading = 2,
}

/// Snapshot descriptor stored by [`SnapshotService`] against a sequence index and log position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub snapshot_id: i64,
    pub claim: String,
    pub sequence_index: i64,
    pub log_position: i64,
    pub timestamp_ns: i64,
    pub valid: bool,
    pub size_bytes: usize,
}

/// Pluggable storage backend trait for Sequencer application snapshots (`08` §8).
pub trait SnapshotStorageModule: Send + Sync {
    fn put(&mut self, meta: SnapshotMetadata, payload: Vec<u8>) -> Result<()>;
    fn get(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, Vec<u8>)>;
    fn describe(&self, snapshot_id: i64) -> Result<SnapshotMetadata>;
    fn list(&self, claim: Option<&str>) -> Result<Vec<SnapshotMetadata>>;
    fn set_valid(&mut self, snapshot_id: i64, valid: bool) -> Result<()>;
    fn delete(&mut self, snapshot_id: i64) -> Result<()>;
}

/// Reference in-memory snapshot store supporting optional failure injection for error counter tests.
#[derive(Debug, Default)]
pub struct InMemorySnapshotStorage {
    entries: BTreeMap<i64, (SnapshotMetadata, Vec<u8>)>,
    pub inject_storage_error: Option<String>,
}

impl InMemorySnapshotStorage {
    pub fn new() -> Self {
        Self::default()
    }

    fn check_injected(&self) -> Result<()> {
        if let Some(ref msg) = self.inject_storage_error {
            return Err(SequencerError::Storage(msg.clone()));
        }
        Ok(())
    }
}

impl SnapshotStorageModule for InMemorySnapshotStorage {
    fn put(&mut self, meta: SnapshotMetadata, payload: Vec<u8>) -> Result<()> {
        self.check_injected()?;
        self.entries.insert(meta.snapshot_id, (meta, payload));
        Ok(())
    }

    fn get(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, Vec<u8>)> {
        self.check_injected()?;
        self.entries
            .get(&snapshot_id)
            .cloned()
            .ok_or_else(|| SequencerError::NotFound(format!("snapshot {snapshot_id} not found")))
    }

    fn describe(&self, snapshot_id: i64) -> Result<SnapshotMetadata> {
        self.check_injected()?;
        self.entries
            .get(&snapshot_id)
            .map(|(m, _)| m.clone())
            .ok_or_else(|| SequencerError::NotFound(format!("snapshot {snapshot_id} not found")))
    }

    fn list(&self, claim: Option<&str>) -> Result<Vec<SnapshotMetadata>> {
        self.check_injected()?;
        Ok(self
            .entries
            .values()
            .filter(|(m, _)| claim.map(|c| m.claim == c).unwrap_or(true))
            .map(|(m, _)| m.clone())
            .collect())
    }

    fn set_valid(&mut self, snapshot_id: i64, valid: bool) -> Result<()> {
        self.check_injected()?;
        let Some((meta, _)) = self.entries.get_mut(&snapshot_id) else {
            return Err(SequencerError::NotFound(format!(
                "snapshot {snapshot_id} not found"
            )));
        };
        meta.valid = valid;
        Ok(())
    }

    fn delete(&mut self, snapshot_id: i64) -> Result<()> {
        self.check_injected()?;
        if self.entries.remove(&snapshot_id).is_none() {
            return Err(SequencerError::NotFound(format!(
                "snapshot {snapshot_id} not found"
            )));
        }
        Ok(())
    }
}

/// File-backed [`SnapshotStorageModule`] storing metadata and raw payload side-by-side.
#[derive(Debug, Clone)]
pub struct FileSystemSnapshotStorage {
    root_dir: PathBuf,
}

impl FileSystemSnapshotStorage {
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        Ok(Self { root_dir })
    }

    fn payload_path(&self, id: i64) -> PathBuf {
        self.root_dir.join(format!("snapshot-{id}.bin"))
    }

    fn meta_path(&self, id: i64) -> PathBuf {
        self.root_dir.join(format!("snapshot-{id}.meta"))
    }

    fn encode_meta(meta: &SnapshotMetadata, crc32: u32) -> String {
        let claim = meta.claim.replace(['\r', '\n'], " ");
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            meta.snapshot_id,
            claim,
            meta.sequence_index,
            meta.log_position,
            meta.timestamp_ns,
            if meta.valid { 1 } else { 0 },
            meta.size_bytes,
            crc32
        )
    }

    fn decode_meta_with_crc(raw: &str) -> Result<(SnapshotMetadata, u32)> {
        let mut lines = raw.lines();
        let snapshot_id = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing snapshot_id".into()))?
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let claim = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing claim".into()))?
            .to_string();
        let sequence_index = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing sequence_index".into()))?
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let log_position = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing log_position".into()))?
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let timestamp_ns = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing timestamp_ns".into()))?
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let valid_raw = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing valid".into()))?;
        let valid = match valid_raw {
            "0" => false,
            "1" => true,
            _ => {
                return Err(SequencerError::Codec(format!(
                    "invalid valid flag '{valid_raw}'"
                )));
            }
        };
        let size_bytes = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing size_bytes".into()))?
            .parse::<usize>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let crc32 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing crc32".into()))?
            .parse::<u32>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        Ok((
            SnapshotMetadata {
                snapshot_id,
                claim,
                sequence_index,
                log_position,
                timestamp_ns,
                valid,
                size_bytes,
            },
            crc32,
        ))
    }

    fn read_meta_with_crc(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, u32)> {
        let raw = match fs::read_to_string(self.meta_path(snapshot_id)) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SequencerError::NotFound(format!(
                    "snapshot {snapshot_id} not found"
                )));
            }
            Err(e) => return Err(SequencerError::Storage(e.to_string())),
        };
        Self::decode_meta_with_crc(&raw)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl SnapshotStorageModule for FileSystemSnapshotStorage {
    fn put(&mut self, meta: SnapshotMetadata, payload: Vec<u8>) -> Result<()> {
        if meta.size_bytes != payload.len() {
            return Err(SequencerError::Storage(format!(
                "snapshot {} size mismatch: meta={} payload={}",
                meta.snapshot_id,
                meta.size_bytes,
                payload.len()
            )));
        }
        let crc = crate::codecs::crc32(&payload);
        write_atomic(&self.payload_path(meta.snapshot_id), &payload)?;
        write_atomic(
            &self.meta_path(meta.snapshot_id),
            Self::encode_meta(&meta, crc).as_bytes(),
        )?;
        Ok(())
    }

    fn get(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, Vec<u8>)> {
        let (meta, expected_crc) = self.read_meta_with_crc(snapshot_id)?;
        let data = fs::read(self.payload_path(snapshot_id))?;
        if data.len() != meta.size_bytes {
            return Err(SequencerError::Storage(format!(
                "snapshot {snapshot_id} corrupted length: expected={} actual={}",
                meta.size_bytes,
                data.len()
            )));
        }
        let actual_crc = crate::codecs::crc32(&data);
        if actual_crc != expected_crc {
            return Err(SequencerError::Storage(format!(
                "snapshot {snapshot_id} checksum mismatch: expected={expected_crc:#x} actual={actual_crc:#x}"
            )));
        }
        Ok((meta, data))
    }

    fn describe(&self, snapshot_id: i64) -> Result<SnapshotMetadata> {
        Ok(self.read_meta_with_crc(snapshot_id)?.0)
    }

    fn list(&self, claim: Option<&str>) -> Result<Vec<SnapshotMetadata>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("meta") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok((meta, _)) = Self::decode_meta_with_crc(&raw) {
                        if claim.map(|c| meta.claim == c).unwrap_or(true) {
                            out.push(meta);
                        }
                    }
                }
            }
        }
        out.sort_by_key(|m| m.snapshot_id);
        Ok(out)
    }

    fn set_valid(&mut self, snapshot_id: i64, valid: bool) -> Result<()> {
        let (mut meta, crc) = self.read_meta_with_crc(snapshot_id)?;
        meta.valid = valid;
        write_atomic(
            &self.meta_path(snapshot_id),
            Self::encode_meta(&meta, crc).as_bytes(),
        )?;
        Ok(())
    }

    fn delete(&mut self, snapshot_id: i64) -> Result<()> {
        let p = self.payload_path(snapshot_id);
        let m = self.meta_path(snapshot_id);
        match fs::remove_file(m) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SequencerError::NotFound(format!(
                    "snapshot {snapshot_id} not found"
                )));
            }
            Err(e) => return Err(SequencerError::Storage(e.to_string())),
        }
        match fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SequencerError::Storage(e.to_string())),
        }
    }
}

#[derive(Debug, Clone)]
pub enum QueuedSnapshotOp {
    Store {
        claim: String,
        sequence_index: i64,
        log_position: i64,
        timestamp_ns: i64,
        payload: Vec<u8>,
    },
    Delete {
        snapshot_id: i64,
    },
}

/// Snapshot Service managing snapshot persistence, admin verbs, replication, and counters (`08` §8).
pub struct SnapshotService<S: SnapshotStorageModule> {
    storage: S,
    counters: Arc<SnapshotServiceCounters>,
    next_snapshot_id: Option<i64>,
    sessions: HashSet<i64>,
    queue: VecDeque<QueuedSnapshotOp>,
    cycle_threshold_ns: i64,
}

impl<S: SnapshotStorageModule> SnapshotService<S> {
    pub fn new(storage: S) -> Self {
        let next_snapshot_id = match storage
            .list(None)
            .ok()
            .and_then(|v| v.iter().map(|m| m.snapshot_id).max())
        {
            Some(id) => id.checked_add(1),
            None => Some(1),
        };
        Self {
            storage,
            counters: Arc::new(SnapshotServiceCounters::new()),
            next_snapshot_id,
            sessions: HashSet::new(),
            queue: VecDeque::new(),
            cycle_threshold_ns: 50_000_000,
        }
    }

    pub fn with_counters(storage: S, counters: Arc<SnapshotServiceCounters>) -> Self {
        let mut s = Self::new(storage);
        s.counters = counters;
        s
    }

    #[inline]
    pub fn counters(&self) -> &SnapshotServiceCounters {
        &self.counters
    }

    #[inline]
    pub fn storage(&self) -> &S {
        &self.storage
    }

    #[inline]
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub fn set_cycle_threshold_ns(&mut self, ns: i64) {
        self.cycle_threshold_ns = ns;
    }

    pub fn set_service_state(&self, state: i64) {
        self.counters.service_state.set(state);
    }

    pub fn open_session(&mut self, session_id: i64) {
        if self.sessions.insert(session_id) {
            self.counters
                .active_sessions
                .set(self.sessions.len() as i64);
        }
    }

    pub fn close_session(&mut self, session_id: i64) {
        if self.sessions.remove(&session_id) {
            self.counters
                .active_sessions
                .set(self.sessions.len() as i64);
        }
    }

    pub fn enqueue(&mut self, op: QueuedSnapshotOp) {
        self.queue.push_back(op);
        self.counters
            .queued_operations
            .set(self.queue.len() as i64);
    }

    pub fn poll_queue(&mut self) -> Result<usize> {
        let start = std::time::Instant::now();
        let mut processed = 0usize;
        while let Some(op) = self.queue.pop_front() {
            self.counters
                .queued_operations
                .set(self.queue.len() as i64);
            match op {
                QueuedSnapshotOp::Store {
                    claim,
                    sequence_index,
                    log_position,
                    timestamp_ns,
                    payload,
                } => {
                    let _ = self.store(
                        &claim,
                        sequence_index,
                        log_position,
                        timestamp_ns,
                        payload,
                    )?;
                }
                QueuedSnapshotOp::Delete { snapshot_id } => {
                    self.delete(snapshot_id)?;
                }
            }
            processed += 1;
        }
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        Ok(processed)
    }

    fn record_cycle_ns(&self, elapsed_ns: i64) {
        self.counters.max_cycle_time.update_max(elapsed_ns);
        if self.cycle_threshold_ns > 0 && elapsed_ns > self.cycle_threshold_ns {
            self.counters.cycle_time_threshold_exceeded.increment();
        }
    }

    fn classify_storage_err(&self, err: &SequencerError) {
        if matches!(err, SequencerError::Storage(_) | SequencerError::Io(_)) {
            self.counters.storage_module_error_count.increment();
        }
    }

    pub fn store(
        &mut self,
        claim: &str,
        sequence_index: i64,
        log_position: i64,
        timestamp_ns: i64,
        payload: Vec<u8>,
    ) -> Result<SnapshotMetadata> {
        let start = std::time::Instant::now();
        self.counters.total_store_ops.increment();
        let Some(id) = self.next_snapshot_id else {
            self.counters.store_error_count.increment();
            return Err(SequencerError::OutOfBounds("snapshot_id overflow".into()));
        };
        self.counters.active_store_ops.increment();

        let meta = SnapshotMetadata {
            snapshot_id: id,
            claim: claim.to_string(),
            sequence_index,
            log_position,
            timestamp_ns,
            valid: true,
            size_bytes: payload.len(),
        };
        let res = self.storage.put(meta.clone(), payload);
        self.counters.active_store_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        match res {
            Ok(()) => {
                self.next_snapshot_id = id.checked_add(1);
                Ok(meta)
            }
            Err(e) => {
                self.counters.store_error_count.increment();
                self.classify_storage_err(&e);
                Err(e)
            }
        }
    }

    pub fn load(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, Vec<u8>)> {
        let start = std::time::Instant::now();
        self.counters.total_load_ops.increment();
        self.counters.active_load_ops.increment();
        let res = self.storage.get(snapshot_id);
        self.counters.active_load_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        match res {
            Ok((meta, data)) if meta.valid => Ok((meta, data)),
            Ok(_) => {
                self.counters.load_error_count.increment();
                Err(SequencerError::InvalidState(format!(
                    "snapshot {snapshot_id} is invalidated"
                )))
            }
            Err(e) => {
                self.counters.load_error_count.increment();
                self.classify_storage_err(&e);
                Err(e)
            }
        }
    }

    pub fn list(&self, claim: Option<&str>) -> Result<Vec<SnapshotMetadata>> {
        let start = std::time::Instant::now();
        self.counters.total_list_ops.increment();
        self.counters.active_list_ops.increment();
        let res = self.storage.list(claim);
        self.counters.active_list_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        res.inspect_err(|e| {
            self.counters.list_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    /// Resolves the newest valid snapshot for a given `claim` ordered by
    /// `(sequence_index, log_position, snapshot_id)`, ignoring wall clock timestamps (`08` §8).
    pub fn find_latest(&self, claim: &str) -> Result<Option<SnapshotMetadata>> {
        let start = std::time::Instant::now();
        self.counters.total_find_latest_ops.increment();
        self.counters.active_find_latest_ops.increment();
        let res = self.storage.list(Some(claim));
        self.counters.active_find_latest_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        match res {
            Ok(all) => Ok(all
                .into_iter()
                .filter(|m| m.valid)
                .max_by_key(|m| (m.sequence_index, m.log_position, m.snapshot_id))),
            Err(e) => {
                self.classify_storage_err(&e);
                Err(e)
            }
        }
    }

    pub fn describe(&self, snapshot_id: i64) -> Result<SnapshotMetadata> {
        let start = std::time::Instant::now();
        self.counters.total_describe_ops.increment();
        self.counters.active_describe_ops.increment();
        let res = self.storage.describe(snapshot_id);
        self.counters.active_describe_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        res.inspect_err(|e| {
            self.counters.describe_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn invalidate(&mut self, snapshot_id: i64) -> Result<()> {
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        self.counters.active_admin_ops.increment();
        let res = self.storage.set_valid(snapshot_id, false);
        self.counters.active_admin_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        res.inspect_err(|e| {
            self.counters.admin_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn revalidate(&mut self, snapshot_id: i64) -> Result<()> {
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        self.counters.active_admin_ops.increment();
        let res = self.storage.set_valid(snapshot_id, true);
        self.counters.active_admin_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        res.inspect_err(|e| {
            self.counters.admin_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn delete(&mut self, snapshot_id: i64) -> Result<()> {
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        self.counters.active_admin_ops.increment();
        let res = self.storage.delete(snapshot_id);
        self.counters.active_admin_ops.add(-1);
        self.record_cycle_ns(start.elapsed().as_nanos() as i64);
        res.inspect_err(|e| {
            self.counters.admin_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    /// Replicates a stored valid snapshot into a peer [`SnapshotService`].
    pub fn replicate_to<T: SnapshotStorageModule>(
        &mut self,
        snapshot_id: i64,
        peer: &mut SnapshotService<T>,
    ) -> Result<SnapshotMetadata> {
        self.counters.replicating_count.increment();
        let res = (|| {
            let (meta, payload) = self.load(snapshot_id)?;
            peer.store(
                &meta.claim,
                meta.sequence_index,
                meta.log_position,
                meta.timestamp_ns,
                payload,
            )
        })();
        self.counters.replicating_count.add(-1);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_id_exhaustion_persists_max_once_and_does_not_wrap_on_restart() {
        let mut storage = InMemorySnapshotStorage::new();
        storage
            .put(
                SnapshotMetadata {
                    snapshot_id: i64::MAX - 1,
                    claim: "c".into(),
                    sequence_index: 1,
                    log_position: 1,
                    timestamp_ns: 1,
                    valid: true,
                    size_bytes: 1,
                },
                vec![1],
            )
            .unwrap();

        let mut svc = SnapshotService::new(storage);
        let max_meta = svc.store("c", 2, 2, 2, vec![2]).unwrap();
        assert_eq!(max_meta.snapshot_id, i64::MAX);

        let err = svc.store("c", 3, 3, 3, vec![3]).unwrap_err();
        assert!(matches!(err, SequencerError::OutOfBounds(_)));
        assert_eq!(svc.load(i64::MAX).unwrap().1, vec![2]);

        // Restarting over exhausted storage stays exhausted rather than wrapping to 1.
        let mut reloaded_storage = InMemorySnapshotStorage::new();
        reloaded_storage
            .put(max_meta, vec![2])
            .unwrap();
        let mut restarted = SnapshotService::new(reloaded_storage);
        let restart_err = restarted.store("c", 4, 4, 4, vec![4]).unwrap_err();
        assert!(matches!(restart_err, SequencerError::OutOfBounds(_)));
        assert!(restarted.load(1).is_err());
    }
}
