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

    fn encode_meta(meta: &SnapshotMetadata) -> String {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}",
            meta.snapshot_id,
            meta.claim.replace('\n', " "),
            meta.sequence_index,
            meta.log_position,
            meta.timestamp_ns,
            if meta.valid { 1 } else { 0 },
            meta.size_bytes
        )
    }

    fn decode_meta(raw: &str) -> Result<SnapshotMetadata> {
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
        let valid = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing valid".into()))?
            == "1";
        let size_bytes = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing size_bytes".into()))?
            .parse::<usize>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        Ok(SnapshotMetadata {
            snapshot_id,
            claim,
            sequence_index,
            log_position,
            timestamp_ns,
            valid,
            size_bytes,
        })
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
        write_atomic(&self.payload_path(meta.snapshot_id), &payload)?;
        write_atomic(
            &self.meta_path(meta.snapshot_id),
            Self::encode_meta(&meta).as_bytes(),
        )?;
        Ok(())
    }

    fn get(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, Vec<u8>)> {
        let meta = self.describe(snapshot_id)?;
        let data = fs::read(self.payload_path(snapshot_id))?;
        Ok((meta, data))
    }

    fn describe(&self, snapshot_id: i64) -> Result<SnapshotMetadata> {
        let raw = fs::read_to_string(self.meta_path(snapshot_id))
            .map_err(|_| SequencerError::NotFound(format!("snapshot {snapshot_id} not found")))?;
        Self::decode_meta(&raw)
    }

    fn list(&self, claim: Option<&str>) -> Result<Vec<SnapshotMetadata>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("meta") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(meta) = Self::decode_meta(&raw) {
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
        let mut meta = self.describe(snapshot_id)?;
        meta.valid = valid;
        write_atomic(
            &self.meta_path(snapshot_id),
            Self::encode_meta(&meta).as_bytes(),
        )?;
        Ok(())
    }

    fn delete(&mut self, snapshot_id: i64) -> Result<()> {
        let p = self.payload_path(snapshot_id);
        let m = self.meta_path(snapshot_id);
        if !m.exists() {
            return Err(SequencerError::NotFound(format!(
                "snapshot {snapshot_id} not found"
            )));
        }
        let _ = fs::remove_file(p);
        fs::remove_file(m)?;
        Ok(())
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
    next_snapshot_id: i64,
    sessions: HashSet<i64>,
    queue: VecDeque<QueuedSnapshotOp>,
    cycle_threshold_ns: i64,
}

impl<S: SnapshotStorageModule> SnapshotService<S> {
    pub fn new(storage: S) -> Self {
        let next_snapshot_id = storage
            .list(None)
            .ok()
            .and_then(|v| v.iter().map(|m| m.snapshot_id).max())
            .map(|id| id + 1)
            .unwrap_or(1);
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
        self.counters.active_store_ops.increment();

        let id = self.next_snapshot_id;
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
                self.next_snapshot_id += 1;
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
