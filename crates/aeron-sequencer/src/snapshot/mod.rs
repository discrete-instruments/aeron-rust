use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::counters::{SeqCounter, SnapshotServiceCounters};
use crate::{Result, SequencerError};

/// Lifecycle state reported by counter `544 SEQUENCER_SNAPSHOT_SERVICE_STATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum SnapshotServiceState {
    Initializing = 0,
    Active = 1,
    Closing = 2,
    Closed = 3,
}

const MAX_META_FILE_BYTES: u64 = 64 * 1024;
const MAX_SNAPSHOT_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SNAPSHOT_ACTIVE_SESSIONS: usize = 16_384;
const MAX_SNAPSHOT_QUEUE: usize = 4096;

struct ActiveOpGuard<'a>(&'a SeqCounter);

impl<'a> ActiveOpGuard<'a> {
    fn new(counter: &'a SeqCounter) -> Self {
        counter.increment();
        Self(counter)
    }
}

impl<'a> Drop for ActiveOpGuard<'a> {
    fn drop(&mut self) {
        self.0.add(-1);
    }
}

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
            .filter(|(m, _)| claim.is_none_or(|c| m.claim == c))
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
        let header = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            meta.snapshot_id,
            meta.claim,
            meta.sequence_index,
            meta.log_position,
            meta.timestamp_ns,
            if meta.valid { 1 } else { 0 },
            meta.size_bytes,
            crc32
        );
        let meta_crc = crate::codecs::crc32(header.as_bytes());
        format!("{header}\n{meta_crc}")
    }

    fn decode_meta_with_crc(raw: &str) -> Result<(SnapshotMetadata, u32)> {
        let mut lines = raw.lines();
        let l0 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing snapshot_id".into()))?;
        let snapshot_id = l0
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let l1 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing claim".into()))?;
        let claim = l1.to_string();
        let l2 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing sequence_index".into()))?;
        let sequence_index = l2
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let l3 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing log_position".into()))?;
        let log_position = l3
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let l4 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing timestamp_ns".into()))?;
        let timestamp_ns = l4
            .parse::<i64>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let l5 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing valid".into()))?;
        let valid = match l5 {
            "0" => false,
            "1" => true,
            _ => {
                return Err(SequencerError::Codec(format!(
                    "invalid valid flag '{l5}'"
                )));
            }
        };
        let l6 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing size_bytes".into()))?;
        let size_bytes = l6
            .parse::<usize>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let l7 = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing crc32".into()))?;
        let crc32 = l7
            .parse::<u32>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let meta_crc_raw = lines
            .next()
            .ok_or_else(|| SequencerError::Codec("missing meta_crc".into()))?;
        let expected_meta_crc = meta_crc_raw
            .parse::<u32>()
            .map_err(|e| SequencerError::Codec(e.to_string()))?;
        let header = format!("{l0}\n{l1}\n{l2}\n{l3}\n{l4}\n{l5}\n{l6}\n{l7}");
        let actual_meta_crc = crate::codecs::crc32(header.as_bytes());
        if expected_meta_crc != actual_meta_crc {
            return Err(SequencerError::Storage(format!(
                "snapshot {snapshot_id} metadata checksum mismatch: expected={expected_meta_crc:#x} actual={actual_meta_crc:#x}"
            )));
        }
        if lines.next().is_some() {
            return Err(SequencerError::Codec(
                "unexpected trailing lines in snapshot metadata".into(),
            ));
        }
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

    fn read_regular_bytes(
        path: &Path,
        max_bytes: u64,
    ) -> std::result::Result<Vec<u8>, std::io::Error> {
        aeron_common::mapped_file::read_regular_file_bounded(path, max_bytes)
    }

    fn read_meta_with_crc(&self, snapshot_id: i64) -> Result<(SnapshotMetadata, u32)> {
        let path = self.meta_path(snapshot_id);
        let bytes = match Self::read_regular_bytes(&path, MAX_META_FILE_BYTES) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SequencerError::NotFound(format!(
                    "snapshot {snapshot_id} not found"
                )));
            }
            Err(e) => return Err(SequencerError::Storage(e.to_string())),
        };
        let raw =
            String::from_utf8(bytes).map_err(|e| SequencerError::Storage(e.to_string()))?;
        let (meta, crc) = Self::decode_meta_with_crc(&raw)?;
        if meta.snapshot_id != snapshot_id {
            return Err(SequencerError::Storage(format!(
                "snapshot metadata id mismatch: expected {snapshot_id}, got {}",
                meta.snapshot_id
            )));
        }
        Ok((meta, crc))
    }
}

fn check_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if !md.file_type().is_file() {
                return Err(SequencerError::Storage(format!(
                    "refusing non-regular target file {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SequencerError::Storage(e.to_string())),
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    check_not_symlink(path)?;
    aeron_common::mapped_file::write_atomic_nofollow(path, data, None).map_err(SequencerError::Io)
}

impl SnapshotStorageModule for FileSystemSnapshotStorage {
    fn put(&mut self, meta: SnapshotMetadata, payload: Vec<u8>) -> Result<()> {
        if meta.snapshot_id < 0 {
            return Err(SequencerError::Configuration(format!(
                "snapshot_id must be non-negative, got {}",
                meta.snapshot_id
            )));
        }
        if meta.claim.contains(['\r', '\n']) {
            return Err(SequencerError::Codec(
                "snapshot claim must not contain newline characters".into(),
            ));
        }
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
        let data = match Self::read_regular_bytes(
            &self.payload_path(snapshot_id),
            MAX_SNAPSHOT_PAYLOAD_BYTES,
        ) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SequencerError::Storage(format!(
                    "missing snapshot payload for snapshot {snapshot_id}"
                )));
            }
            Err(e) => return Err(SequencerError::Io(e)),
        };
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
                let stem_id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("snapshot-"))
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| {
                        SequencerError::Storage(format!(
                            "invalid snapshot meta filename: {}",
                            path.display()
                        ))
                    })?;
                let bytes = match Self::read_regular_bytes(&path, MAX_META_FILE_BYTES) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(SequencerError::Storage(e.to_string())),
                };
                let raw = String::from_utf8(bytes)
                    .map_err(|e| SequencerError::Storage(e.to_string()))?;
                let (meta, _) = Self::decode_meta_with_crc(&raw)
                    .map_err(|e| SequencerError::Storage(e.to_string()))?;
                if meta.snapshot_id != stem_id {
                    return Err(SequencerError::Storage(format!(
                        "snapshot metadata id {} mismatches filename id {stem_id}",
                        meta.snapshot_id
                    )));
                }
                if claim.is_none_or(|c| meta.claim == c) {
                    out.push(meta);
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
    Load {
        snapshot_id: i64,
    },
    Describe {
        snapshot_id: i64,
    },
    List {
        claim: Option<String>,
    },
    FindLatest {
        claim: String,
    },
    Invalidate {
        snapshot_id: i64,
    },
    Revalidate {
        snapshot_id: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueuedSnapshotResult {
    Stored(SnapshotMetadata),
    Loaded(SnapshotMetadata, Vec<u8>),
    Described(SnapshotMetadata),
    Listed(Vec<SnapshotMetadata>),
    FoundLatest(Option<SnapshotMetadata>),
    Invalidated,
    Revalidated,
    Deleted,
}

/// Snapshot Service managing snapshot persistence, admin verbs, replication, and counters (`08` §8).
pub struct SnapshotService<S: SnapshotStorageModule> {
    storage: S,
    counters: Arc<SnapshotServiceCounters>,
    next_snapshot_id: Option<i64>,
    sessions: HashSet<i64>,
    queue: VecDeque<QueuedSnapshotOp>,
    cycle_threshold_ns: i64,
    closed: bool,
}

impl<S: SnapshotStorageModule> SnapshotService<S> {
    pub fn new(storage: S) -> Self {
        let counters = Arc::new(SnapshotServiceCounters::new());
        counters
            .service_state
            .set(SnapshotServiceState::Active as i64);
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
            counters,
            next_snapshot_id,
            sessions: HashSet::new(),
            queue: VecDeque::new(),
            cycle_threshold_ns: 50_000_000,
            closed: false,
        }
    }

    pub fn try_new(storage: S) -> Result<Self> {
        Self::try_with_counters(storage, Arc::new(SnapshotServiceCounters::new()))
    }

    pub fn try_with_counters(
        storage: S,
        counters: Arc<SnapshotServiceCounters>,
    ) -> Result<Self> {
        counters
            .service_state
            .set(SnapshotServiceState::Initializing as i64);
        let list = match storage.list(None) {
            Ok(v) => v,
            Err(e) => {
                if matches!(e, SequencerError::Storage(_) | SequencerError::Io(_)) {
                    counters.storage_module_error_count.increment();
                }
                return Err(e);
            }
        };
        let next_snapshot_id = match list.iter().map(|m| m.snapshot_id).max() {
            Some(id) => id.checked_add(1),
            None => Some(1),
        };
        counters
            .service_state
            .set(SnapshotServiceState::Active as i64);
        Ok(Self {
            storage,
            counters,
            next_snapshot_id,
            sessions: HashSet::new(),
            queue: VecDeque::new(),
            cycle_threshold_ns: 50_000_000,
            closed: false,
        })
    }

    pub fn with_counters(storage: S, counters: Arc<SnapshotServiceCounters>) -> Self {
        let mut s = Self::new(storage);
        counters
            .service_state
            .set(SnapshotServiceState::Active as i64);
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

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn has_session(&self, session_id: i64) -> bool {
        self.sessions.contains(&session_id)
    }

    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.counters
            .service_state
            .set(SnapshotServiceState::Closing as i64);
        self.sessions.clear();
        self.counters.active_sessions.set(0);
        self.queue.clear();
        self.counters.queued_operations.set(0);
        self.closed = true;
        self.counters
            .service_state
            .set(SnapshotServiceState::Closed as i64);
    }

    fn ensure_open(&self) -> Result<()> {
        if self.closed {
            return Err(SequencerError::InvalidState(
                "snapshot service is closed".into(),
            ));
        }
        Ok(())
    }

    pub fn set_cycle_threshold_ns(&mut self, ns: i64) {
        self.cycle_threshold_ns = ns;
    }

    pub fn set_service_state(&self, state: i64) {
        self.counters.service_state.set(state);
    }

    pub fn open_session(&mut self, session_id: i64) {
        if self.closed {
            return;
        }
        if !self.sessions.contains(&session_id) && self.sessions.len() >= MAX_SNAPSHOT_ACTIVE_SESSIONS
        {
            return;
        }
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
        if self.closed || self.queue.len() >= MAX_SNAPSHOT_QUEUE {
            return;
        }
        self.queue.push_back(op);
        self.counters
            .queued_operations
            .set(self.queue.len() as i64);
    }

    fn dispatch_queued_op(&mut self, op: QueuedSnapshotOp) -> Result<QueuedSnapshotResult> {
        match op {
            QueuedSnapshotOp::Store {
                claim,
                sequence_index,
                log_position,
                timestamp_ns,
                payload,
            } => self
                .store(&claim, sequence_index, log_position, timestamp_ns, payload)
                .map(QueuedSnapshotResult::Stored),
            QueuedSnapshotOp::Delete { snapshot_id } => {
                self.delete(snapshot_id).map(|()| QueuedSnapshotResult::Deleted)
            }
            QueuedSnapshotOp::Load { snapshot_id } => self
                .load(snapshot_id)
                .map(|(m, d)| QueuedSnapshotResult::Loaded(m, d)),
            QueuedSnapshotOp::Describe { snapshot_id } => {
                self.describe(snapshot_id).map(QueuedSnapshotResult::Described)
            }
            QueuedSnapshotOp::List { claim } => {
                self.list(claim.as_deref()).map(QueuedSnapshotResult::Listed)
            }
            QueuedSnapshotOp::FindLatest { claim } => {
                self.find_latest(&claim).map(QueuedSnapshotResult::FoundLatest)
            }
            QueuedSnapshotOp::Invalidate { snapshot_id } => self
                .invalidate(snapshot_id)
                .map(|()| QueuedSnapshotResult::Invalidated),
            QueuedSnapshotOp::Revalidate { snapshot_id } => self
                .revalidate(snapshot_id)
                .map(|()| QueuedSnapshotResult::Revalidated),
        }
    }

    pub fn poll_queue_results(&mut self, max_ops: usize) -> Vec<Result<QueuedSnapshotResult>> {
        if self.closed {
            return Vec::new();
        }
        let start = std::time::Instant::now();
        let mut results = Vec::new();
        while results.len() < max_ops {
            let Some(op) = self.queue.pop_front() else {
                break;
            };
            self.counters
                .queued_operations
                .set(self.queue.len() as i64);
            results.push(self.dispatch_queued_op(op));
        }
        self.record_cycle_since(start);
        results
    }

    pub fn poll_queue(&mut self) -> Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let start = std::time::Instant::now();
        let mut processed = 0usize;
        while let Some(op) = self.queue.pop_front() {
            self.counters
                .queued_operations
                .set(self.queue.len() as i64);
            if let Err(e) = self.dispatch_queued_op(op) {
                self.record_cycle_since(start);
                return Err(e);
            }
            processed += 1;
        }
        self.record_cycle_since(start);
        Ok(processed)
    }

    fn record_cycle_since(&self, start: std::time::Instant) {
        let elapsed_ns = start.elapsed().as_nanos().min(i64::MAX as u128) as i64;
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
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_store_ops.increment();
        let Some(id) = self.next_snapshot_id else {
            self.counters.store_error_count.increment();
            return Err(SequencerError::OutOfBounds("snapshot_id overflow".into()));
        };
        let meta = SnapshotMetadata {
            snapshot_id: id,
            claim: claim.to_string(),
            sequence_index,
            log_position,
            timestamp_ns,
            valid: true,
            size_bytes: payload.len(),
        };
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_store_ops);
            self.storage.put(meta.clone(), payload)
        };
        self.record_cycle_since(start);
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
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_load_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_load_ops);
            self.storage.get(snapshot_id)
        };
        self.record_cycle_since(start);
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
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_list_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_list_ops);
            self.storage.list(claim)
        };
        self.record_cycle_since(start);
        res.inspect_err(|e| {
            self.counters.list_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    /// Resolves the newest valid snapshot for a given `claim` ordered by
    /// `(sequence_index, log_position, snapshot_id)`, ignoring wall clock timestamps (`08` §8).
    pub fn find_latest(&self, claim: &str) -> Result<Option<SnapshotMetadata>> {
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_find_latest_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_find_latest_ops);
            self.storage.list(Some(claim))
        };
        self.record_cycle_since(start);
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
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_describe_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_describe_ops);
            self.storage.describe(snapshot_id)
        };
        self.record_cycle_since(start);
        res.inspect_err(|e| {
            self.counters.describe_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn invalidate(&mut self, snapshot_id: i64) -> Result<()> {
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_admin_ops);
            self.storage.set_valid(snapshot_id, false)
        };
        self.record_cycle_since(start);
        res.inspect_err(|e| {
            self.counters.admin_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn revalidate(&mut self, snapshot_id: i64) -> Result<()> {
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_admin_ops);
            self.storage.set_valid(snapshot_id, true)
        };
        self.record_cycle_since(start);
        res.inspect_err(|e| {
            self.counters.admin_error_count.increment();
            self.classify_storage_err(e);
        })
    }

    pub fn delete(&mut self, snapshot_id: i64) -> Result<()> {
        self.ensure_open()?;
        let start = std::time::Instant::now();
        self.counters.total_admin_ops.increment();
        let res = {
            let _guard = ActiveOpGuard::new(&self.counters.active_admin_ops);
            self.storage.delete(snapshot_id)
        };
        self.record_cycle_since(start);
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
        self.ensure_open()?;
        let _guard = ActiveOpGuard::new(&self.counters.replicating_count);
        let (meta, payload) = self.load(snapshot_id)?;
        let res = peer.store(
            &meta.claim,
            meta.sequence_index,
            meta.log_position,
            meta.timestamp_ns,
            payload,
        );
        if let Err(ref e) = res {
            self.classify_storage_err(e);
        }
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

    #[test]
    fn fs_snapshot_validation_corruption_queue_and_close() {
        let base = std::env::temp_dir().join(format!(
            "aeron_seq_fs_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        {
            let mut fs_store = FileSystemSnapshotStorage::open(&base).unwrap();
            assert!(fs_store
                .put(
                    SnapshotMetadata {
                        snapshot_id: -1,
                        claim: "c".into(),
                        sequence_index: 0,
                        log_position: 0,
                        timestamp_ns: 0,
                        valid: true,
                        size_bytes: 1,
                    },
                    vec![1],
                )
                .is_err());
            assert!(fs_store
                .put(
                    SnapshotMetadata {
                        snapshot_id: 1,
                        claim: "bad\nclaim".into(),
                        sequence_index: 0,
                        log_position: 0,
                        timestamp_ns: 0,
                        valid: true,
                        size_bytes: 1,
                    },
                    vec![1],
                )
                .is_err());

            let mut svc = SnapshotService::try_new(fs_store).unwrap();
            assert_eq!(
                svc.counters().service_state.get(),
                SnapshotServiceState::Active as i64
            );
            svc.enqueue(QueuedSnapshotOp::Store {
                claim: "ok".into(),
                sequence_index: 10,
                log_position: 100,
                timestamp_ns: 500,
                payload: b"hello".to_vec(),
            });
            svc.enqueue(QueuedSnapshotOp::Describe { snapshot_id: 1 });
            let results = svc.poll_queue_results(8);
            assert_eq!(results.len(), 2);
            assert!(matches!(results[0], Ok(QueuedSnapshotResult::Stored(_))));
            assert!(matches!(results[1], Ok(QueuedSnapshotResult::Described(_))));

            // Remove payload -> get returns Storage error; corrupt meta -> list returns Storage error.
            fs::remove_file(base.join("snapshot-1.bin")).unwrap();
            assert!(matches!(svc.load(1), Err(SequencerError::Storage(_))));
            fs::write(base.join("snapshot-1.meta"), b"corrupt\nmetadata").unwrap();
            assert!(matches!(svc.list(None), Err(SequencerError::Storage(_))));
            assert!(svc.counters().list_error_count.get() >= 1);
            assert!(svc.counters().storage_module_error_count.get() >= 2);

            svc.close();
            assert!(svc.is_closed());
            assert!(svc.list(None).is_err());
            assert_eq!(
                svc.counters().service_state.get(),
                SnapshotServiceState::Closed as i64
            );

            // SEQ2-02: Missing 9th meta_crc line or mismatched snapshot_id inside .meta must be rejected.
            let legacy_no_crc = "1\nclaim\n10\n128\n999\n1\n4\n12345";
            assert!(FileSystemSnapshotStorage::decode_meta_with_crc(legacy_no_crc).is_err());

            let (valid_meta, crc) = {
                let m = SnapshotMetadata {
                    snapshot_id: 42,
                    claim: "c".to_string(),
                    sequence_index: 1,
                    log_position: 64,
                    timestamp_ns: 1,
                    valid: true,
                    size_bytes: 0,
                };
                (m.clone(), FileSystemSnapshotStorage::encode_meta(&m, 0))
            };
            let _ = valid_meta;
            fs::write(base.join("snapshot-99.meta"), crc.as_bytes()).unwrap();
            let storage = FileSystemSnapshotStorage::open(&base).unwrap();
            assert!(matches!(
                storage.describe(99),
                Err(SequencerError::Storage(_))
            ));
        }
        let _ = fs::remove_dir_all(&base);
    }
}
