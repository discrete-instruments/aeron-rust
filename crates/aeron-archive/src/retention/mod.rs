pub mod config;
pub mod policies;
pub mod recording_log_reader;
pub mod regulator;

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aeron_common::bitutil::NULL_VALUE_I64;
use aeron_common::clock::{EpochClock, SystemEpochClock};
use aeron_common::cnc::cnc_file_path;
use aeron_common::concurrent::counters::{
    metadata_offset, CountersReader, COUNTER_KEY_OFFSET, COUNTER_MAX_KEY_LENGTH, RECORD_ALLOCATED,
    RECORD_UNUSED,
};
use aeron_common::counters::{
    ARCHIVE_RECORDING_POSITION_TYPE_ID, CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID,
};
use aeron_common::MappedFile;

use crate::catalog::{list_segment_files, segment_file_base_position};
use crate::codecs::{RecordingDescriptor, NULL_POSITION, NULL_TIMESTAMP};
use crate::counters::{RecordingPos, NULL_COUNTER_ID};
use crate::error::ArchiveError;
use crate::mark_file::ArchiveMarkFileReader;

pub use config::{
    parse_policies_from_args, parse_policies_from_args_with_strategies,
    parse_policies_from_properties, parse_policies_from_properties_with_strategies,
    BackingUpStrategyRegistry, ConfiguredRegulator,
};
pub use policies::{
    CascadePolicy, DeleteRecordingsAfterPeriodPolicy, DeleteSegmentsAfterPeriodPolicy,
    MatchingRecordingLogPolicy, MatchingStreamsPolicy, RetainEnoughDataForRecoveryPolicy,
    RetainLengthPolicy, RetainMaxOfPolicy, RetainMinOfPolicy, RetentionMode, RetentionTimeUnit,
};
pub use recording_log_reader::{
    read_recording_log, resolve_active_recording_log_dir,
    resolve_active_recording_log_dir_with_transition_dir, ClusterLogEntry,
    TransitionModuleStateValue,
};
pub use regulator::{
    ArchiveRetentionClient, BackupOutcome, DataRetentionRegulator, DataRetentionRegulatorContext,
    DryRunAction, DryRunActionKind, DryRunListener, LiveArchiveRetentionClient,
    LoggingDryRunListener, NoOpBackingUpStrategy, RecordingDryRunListener, RecordingFailure,
    SegmentFileBackingUpStrategy, DEFAULT_CONTROL_RESPONSE_STREAM_ID,
};

#[derive(Debug)]
pub enum RetentionError {
    Configuration(String),
    Archive(ArchiveError),
    Io(std::io::Error),
}

impl fmt::Display for RetentionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(msg) => write!(f, "retention configuration error: {msg}"),
            Self::Archive(err) => write!(f, "retention archive error: {err}"),
            Self::Io(err) => write!(f, "retention I/O error: {err}"),
        }
    }
}

impl std::error::Error for RetentionError {}

impl From<ArchiveError> for RetentionError {
    fn from(value: ArchiveError) -> Self {
        Self::Archive(value)
    }
}

impl From<std::io::Error> for RetentionError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<aeron_common::AeronError> for RetentionError {
    fn from(value: aeron_common::AeronError) -> Self {
        Self::Archive(ArchiveError::Aeron(value))
    }
}

pub type Result<T> = std::result::Result<T, RetentionError>;

/// Publicly constructible descriptor of a single archive segment file boundary.
#[derive(Debug, Clone)]
pub struct SegmentFileBoundary {
    pub recording_id: i64,
    pub segment_base_position: i64,
    pub segment_file_length: usize,
    pub modified_time_ms: i64,
    pub is_complete: bool,
    pub path: Option<PathBuf>,
}

impl PartialEq for SegmentFileBoundary {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.recording_id == other.recording_id
            && self.segment_base_position == other.segment_base_position
    }
}

impl Eq for SegmentFileBoundary {}

impl SegmentFileBoundary {
    pub fn new(
        recording_id: i64,
        segment_base_position: i64,
        segment_file_length: usize,
        modified_time_ms: i64,
        is_complete: bool,
    ) -> Self {
        Self {
            recording_id,
            segment_base_position,
            segment_file_length,
            modified_time_ms,
            is_complete,
            path: None,
        }
    }

    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    #[inline]
    pub fn end_position(&self) -> i64 {
        self.segment_base_position
            .saturating_add(i64::try_from(self.segment_file_length).unwrap_or(i64::MAX))
    }
}

impl Ord for SegmentFileBoundary {
    fn cmp(&self, other: &Self) -> Ordering {
        self.segment_base_position
            .cmp(&other.segment_base_position)
            .then_with(|| self.recording_id.cmp(&other.recording_id))
    }
}

impl PartialOrd for SegmentFileBoundary {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Publicly constructible metadata handed to [`DataRetentionPolicy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingMetadata {
    pub recording_id: i64,
    pub start_timestamp: i64,
    pub stop_timestamp: i64,
    pub start_position: i64,
    pub max_recorded_position: i64,
    pub initial_term_id: i32,
    pub segment_file_length: usize,
    pub term_buffer_length: usize,
    pub mtu_length: usize,
    pub session_id: i32,
    pub stream_id: i32,
    pub stripped_channel: String,
    pub original_channel: String,
    pub source_identity: String,
    pub segments: Vec<SegmentFileBoundary>,
    pub detached_segments: Vec<SegmentFileBoundary>,
}

impl RecordingMetadata {
    /// Builds metadata from a catalog descriptor and discovered segment boundaries on disk.
    ///
    /// Enforces spec §8 invariants: active recordings report `max_recorded_position == NULL_POSITION (-1)`
    /// and `stop_timestamp == NULL_TIMESTAMP (-1)`; stopped recordings preserve exact start/stop timestamps.
    pub fn from_descriptor(desc: &RecordingDescriptor, archive_dir: &Path) -> Result<Self> {
        let seg_len = usize::try_from(desc.segment_file_length)
            .ok()
            .filter(|&n| n > 0 && n.is_power_of_two())
            .ok_or_else(|| {
                ArchiveError::Codec(format!(
                    "invalid segment_file_length={} for recordingId={}",
                    desc.segment_file_length, desc.recording_id
                ))
            })?;
        let term_len = usize::try_from(desc.term_buffer_length)
            .ok()
            .filter(|&n| n > 0 && n.is_power_of_two())
            .ok_or_else(|| {
                ArchiveError::Codec(format!(
                    "invalid term_buffer_length={} for recordingId={}",
                    desc.term_buffer_length, desc.recording_id
                ))
            })?;
        let max_recorded_position = if desc.stop_position == NULL_POSITION {
            NULL_POSITION
        } else {
            desc.stop_position
        };
        let stop_timestamp = if desc.stop_position == NULL_POSITION {
            NULL_TIMESTAMP
        } else {
            desc.stop_timestamp
        };

        let raw_files = list_segment_files(archive_dir, desc.recording_id)?;
        let last_base = raw_files.last().map(|(p, _)| *p).unwrap_or(0);
        let start_seg_base = segment_file_base_position(
            desc.start_position,
            desc.start_position,
            term_len,
            seg_len,
        );
        let mut segments = Vec::with_capacity(raw_files.len());
        let mut detached_segments = Vec::new();
        for (base_pos, path) in raw_files {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let file_len = meta.len() as usize;
            let mod_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let seg_end = base_pos
                .checked_add(i64::try_from(seg_len).map_err(|_| {
                    ArchiveError::Codec(format!(
                        "segment length overflow for recordingId={}",
                        desc.recording_id
                    ))
                })?)
                .ok_or_else(|| {
                    ArchiveError::Codec(format!(
                        "segment end position overflow at base={base_pos} for recordingId={}",
                        desc.recording_id
                    ))
                })?;
            let is_complete = if desc.stop_position != NULL_POSITION {
                desc.stop_position >= seg_end && file_len >= seg_len
            } else {
                base_pos < last_base && file_len >= seg_len
            };
            let boundary = SegmentFileBoundary::new(
                desc.recording_id,
                base_pos,
                seg_len,
                mod_ms,
                is_complete,
            )
            .with_path(path);
            if base_pos >= start_seg_base && seg_end > desc.start_position {
                segments.push(boundary);
            } else if base_pos < start_seg_base {
                detached_segments.push(boundary);
            }
        }

        Ok(Self {
            recording_id: desc.recording_id,
            start_timestamp: desc.start_timestamp,
            stop_timestamp,
            start_position: desc.start_position,
            max_recorded_position,
            initial_term_id: desc.initial_term_id,
            segment_file_length: seg_len,
            term_buffer_length: term_len,
            mtu_length: desc.mtu_length as usize,
            session_id: desc.session_id,
            stream_id: desc.stream_id,
            stripped_channel: desc.stripped_channel.clone(),
            original_channel: desc.original_channel.clone(),
            source_identity: desc.source_identity.clone(),
            segments,
            detached_segments,
        })
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.max_recorded_position == NULL_POSITION
    }
}

#[derive(Debug, Default)]
pub(crate) struct CncPassSnapshot {
    transition_states: HashMap<i32, Option<TransitionModuleStateValue>>,
    recording_positions: Vec<(i64, Option<i64>, i64)>,
}

#[derive(Debug, Default)]
pub(crate) struct EvalPassCache {
    recording_logs: HashMap<PathBuf, Option<Arc<Vec<ClusterLogEntry>>>>,
    archive_id: Option<Option<i64>>,
    cnc_snapshot: Option<Option<Arc<CncPassSnapshot>>>,
    policy_results: HashMap<(usize, i64), Option<RecordingExtentInstruction>>,
}

/// Evaluation context passed to every policy node (including via `MatchingRecordingLogPolicy`).
#[derive(Clone)]
pub struct EvalContext {
    pub archive_dir: PathBuf,
    pub aeron_dir: Option<PathBuf>,
    pub epoch_clock: Arc<dyn EpochClock>,
    pub local_archive_endpoint: Option<String>,
    pub(crate) pass_cache: Option<Arc<Mutex<EvalPassCache>>>,
}

impl EvalContext {
    pub fn new(archive_dir: impl Into<PathBuf>) -> Self {
        Self {
            archive_dir: archive_dir.into(),
            aeron_dir: None,
            epoch_clock: Arc::new(SystemEpochClock),
            local_archive_endpoint: None,
            pass_cache: None,
        }
    }

    pub fn aeron_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_dir = Some(dir.into());
        self
    }

    pub fn epoch_clock(mut self, clock: Arc<dyn EpochClock>) -> Self {
        self.epoch_clock = clock;
        self
    }

    pub fn local_archive_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into();
        self.local_archive_endpoint = if ep.trim().is_empty() { None } else { Some(ep) };
        self
    }

    pub(crate) fn with_pass_cache(mut self) -> Self {
        self.pass_cache = Some(Arc::new(Mutex::new(EvalPassCache::default())));
        self
    }

    pub(crate) fn eval_policy_memoized(
        &self,
        policy: &Arc<dyn DataRetentionPolicy>,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        if self.pass_cache.is_none() {
            let transient = self.clone().with_pass_cache();
            return transient.eval_policy_memoized(policy, meta);
        }
        let cache = self.pass_cache.as_ref().expect("pass cache present");
        let key = (Arc::as_ptr(policy) as *const () as usize, meta.recording_id);
        {
            let guard = cache.lock().expect("eval pass cache poisoned");
            if let Some(cached) = guard.policy_results.get(&key) {
                return Ok(cached.clone());
            }
        }
        let evaluated = policy.evaluate(self, meta)?;
        let mut guard = cache.lock().expect("eval pass cache poisoned");
        guard.policy_results.insert(key, evaluated.clone());
        Ok(evaluated)
    }

    pub(crate) fn read_recording_log_cached(&self, dir: &Path) -> Option<Arc<Vec<ClusterLogEntry>>> {
        if let Some(cache) = &self.pass_cache {
            let mut guard = cache.lock().expect("eval pass cache poisoned");
            if let Some(existing) = guard.recording_logs.get(dir) {
                return existing.clone();
            }
            let loaded = read_recording_log(dir).ok().map(Arc::new);
            guard.recording_logs.insert(dir.to_path_buf(), loaded.clone());
            loaded
        } else {
            read_recording_log(dir).ok().map(Arc::new)
        }
    }

    pub(crate) fn archive_id_cached(&self) -> Option<i64> {
        if let Some(cache) = &self.pass_cache {
            let mut guard = cache.lock().expect("eval pass cache poisoned");
            if let Some(cached) = guard.archive_id {
                return cached;
            }
            let id = ArchiveMarkFileReader::open(&self.archive_dir)
                .ok()
                .map(|r| r.header().archive_id);
            guard.archive_id = Some(id);
            id
        } else {
            ArchiveMarkFileReader::open(&self.archive_dir)
                .ok()
                .map(|r| r.header().archive_id)
        }
    }

    fn load_cnc_snapshot(&self) -> Option<Option<Arc<CncPassSnapshot>>> {
        let dir = self.aeron_dir.as_deref()?;
        if let Some(cache) = &self.pass_cache {
            {
                let guard = cache.lock().expect("eval pass cache poisoned");
                if let Some(cached) = &guard.cnc_snapshot {
                    return Some(cached.clone());
                }
            }
            let loaded = read_cnc_snapshot(dir).map(Arc::new);
            let mut guard = cache.lock().expect("eval pass cache poisoned");
            guard.cnc_snapshot = Some(loaded.clone());
            Some(loaded)
        } else {
            None
        }
    }

    pub(crate) fn live_recording_position_cached(
        &self,
        archive_id: i64,
        recording_id: i64,
    ) -> Option<i64> {
        if let Some(cached) = self.load_cnc_snapshot() {
            let snap = cached?;
            return snap
                .recording_positions
                .iter()
                .find(|(rec_id, arch_opt, _)| {
                    *rec_id == recording_id
                        && (archive_id == NULL_VALUE_I64
                            || *arch_opt == Some(archive_id))
                })
                .map(|(_, _, v)| *v);
        }
        let dir = self.aeron_dir.as_deref()?;
        let reader = open_cnc_counters_reader(dir)?;
        let cid = RecordingPos::find_counter_id_by_recording(&reader, recording_id, archive_id);
        if cid != NULL_COUNTER_ID {
            reader.get_counter_value(cid).ok()
        } else {
            None
        }
    }

    pub(crate) fn resolve_active_log_dir(
        &self,
        cluster_dir: Option<&Path>,
        standby_dir: Option<&Path>,
        transition_dir: Option<&Path>,
        cluster_id: i32,
    ) -> Option<PathBuf> {
        recording_log_reader::resolve_log_dir_with_state(
            cluster_dir,
            standby_dir,
            cluster_id,
            || match self.load_cnc_snapshot() {
                Some(Some(snap)) => snap
                    .transition_states
                    .get(&cluster_id)
                    .copied()
                    .unwrap_or_else(|| {
                        recording_log_reader::detect_transition_state_from_markers(
                            cluster_dir?,
                            standby_dir?,
                            transition_dir,
                        )
                    }),
                Some(None) => recording_log_reader::detect_transition_state_from_markers(
                    cluster_dir?,
                    standby_dir?,
                    transition_dir,
                ),
                None => recording_log_reader::detect_transition_state(
                    cluster_dir?,
                    standby_dir?,
                    transition_dir,
                    self.aeron_dir.as_deref(),
                    cluster_id,
                ),
            },
        )
    }
}

pub(super) fn open_cnc_counters_reader(aeron_dir: &Path) -> Option<CountersReader> {
    let path = cnc_file_path(aeron_dir);
    let mapped = MappedFile::map_existing(&path, true).ok()?;
    let (meta_slice, vals_slice) = aeron_common::cnc::snapshot_counters_slices(&mapped).ok()?;
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let meta = cnc.sub_buffer(meta_slice.offset(), meta_slice.len());
    let vals = cnc.sub_buffer(vals_slice.offset(), vals_slice.len());
    CountersReader::with_owner(meta, vals, mapped.inner_arc()).ok()
}

fn read_cnc_snapshot(aeron_dir: &Path) -> Option<CncPassSnapshot> {
    let reader = open_cnc_counters_reader(aeron_dir)?;
    let mut snap = CncPassSnapshot::default();
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_UNUSED {
            break;
        }
        if state != RECORD_ALLOCATED {
            continue;
        }
        let Ok(type_id) = reader.get_counter_type_id(id) else {
            continue;
        };
        let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
        let meta_buf = reader.metadata_buffer();
        if type_id == CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID {
            let cid = meta_buf.get_int(key_off);
            let parsed = reader
                .get_counter_value(id)
                .ok()
                .and_then(TransitionModuleStateValue::from_counter_value);
            snap.transition_states.entry(cid).or_insert(parsed);
        } else if type_id == ARCHIVE_RECORDING_POSITION_TYPE_ID {
            let rec_id = meta_buf.get_long(key_off);
            let src_len = meta_buf.get_int(key_off + 12);
            let arch_opt = if src_len >= 0 {
                (16usize.checked_add(src_len as usize))
                    .filter(|&arch_off| arch_off + 8 <= COUNTER_MAX_KEY_LENGTH)
                    .map(|arch_off| meta_buf.get_long(key_off + arch_off))
            } else {
                None
            };
            if let Ok(val) = reader.get_counter_value(id) {
                snap.recording_positions.push((rec_id, arch_opt, val));
            }
        }
    }
    Some(snap)
}

/// Output instruction produced by a policy for a single recording.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordingExtentInstruction {
    pub new_start_segment: Option<SegmentFileBoundary>,
    pub delete_segments: BTreeSet<SegmentFileBoundary>,
    pub purge: bool,
}

impl RecordingExtentInstruction {
    pub fn keep_all() -> Self {
        Self::default()
    }

    pub fn purge_recording() -> Self {
        Self {
            new_start_segment: None,
            delete_segments: BTreeSet::new(),
            purge: true,
        }
    }

    pub fn detach_and_delete(
        new_start_segment: Option<SegmentFileBoundary>,
        delete_segments: BTreeSet<SegmentFileBoundary>,
    ) -> Self {
        Self {
            new_start_segment,
            delete_segments,
            purge: false,
        }
    }

    /// Combines two instructions under `RetainMinOf` semantics (tighter retention wins).
    ///
    /// Preserves `a.new_start_segment` (`Some`) when `b.new_start_segment` is `None` (spec §2).
    pub fn min(a: &Self, b: &Self) -> Self {
        if a.purge || b.purge {
            return Self::purge_recording();
        }
        let new_start_segment = match (&a.new_start_segment, &b.new_start_segment) {
            (Some(sa), Some(sb)) => {
                if sa.segment_base_position >= sb.segment_base_position {
                    Some(sa.clone())
                } else {
                    Some(sb.clone())
                }
            }
            (Some(sa), None) => Some(sa.clone()),
            (None, Some(sb)) => Some(sb.clone()),
            (None, None) => None,
        };
        let mut delete_segments = a.delete_segments.clone();
        delete_segments.extend(b.delete_segments.iter().cloned());
        Self {
            new_start_segment,
            delete_segments,
            purge: a.purge || b.purge,
        }
    }

    /// Combines two instructions under `RetainMaxOf` semantics (keeps union of retained data).
    pub fn max(a: &Self, b: &Self) -> Self {
        match (a.purge, b.purge) {
            (true, true) => return Self::purge_recording(),
            (true, false) => return b.clone(),
            (false, true) => return a.clone(),
            (false, false) => {}
        }
        let new_start_segment = match (&a.new_start_segment, &b.new_start_segment) {
            (Some(sa), Some(sb)) => {
                if sa.segment_base_position <= sb.segment_base_position {
                    Some(sa.clone())
                } else {
                    Some(sb.clone())
                }
            }
            (None, _) | (_, None) => None,
        };
        let delete_segments = match &new_start_segment {
            None => BTreeSet::new(),
            Some(bound) => a
                .delete_segments
                .intersection(&b.delete_segments)
                .filter(|seg| seg.segment_base_position < bound.segment_base_position)
                .cloned()
                .collect(),
        };
        Self {
            new_start_segment,
            delete_segments,
            purge: false,
        }
    }
}

pub trait DataRetentionPolicy: Send + Sync {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>>;
}

#[cfg(test)]
mod arch_tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn arch_02_and_arch_03_segment_canonicalization_symlink_and_overflow() {
        let dir = std::env::temp_dir().join(format!("aeron_arch_tests_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        File::create(dir.join("0-0.rec")).unwrap();
        File::create(dir.join("0-00.rec")).unwrap();
        File::create(dir.join("0-+0.rec")).unwrap();
        File::create(dir.join("0-9223372036854775807.rec")).unwrap();
        #[cfg(unix)]
        {
            let target = dir.join("outside.txt");
            File::create(&target).unwrap();
            let _ = std::os::unix::fs::symlink(&target, dir.join("0-65536.rec"));
        }

        let listed = list_segment_files(&dir, 0).unwrap();
        assert!(listed.iter().any(|(p, _)| *p == 0));
        assert!(!listed.iter().any(|(_, path)| path.file_name().unwrap() == "0-00.rec"));
        assert!(!listed.iter().any(|(_, path)| path.file_name().unwrap() == "0-+0.rec"));

        let desc = RecordingDescriptor {
            control_session_id: 0,
            correlation_id: 0,
            recording_id: 0,
            start_timestamp: 0,
            stop_timestamp: 10,
            start_position: 0,
            stop_position: 65536,
            initial_term_id: 0,
            segment_file_length: 65536,
            term_buffer_length: 65536,
            mtu_length: 1408,
            session_id: 1,
            stream_id: 1,
            stripped_channel: String::new(),
            original_channel: String::new(),
            source_identity: String::new(),
        };
        let err = RecordingMetadata::from_descriptor(&desc, &dir).unwrap_err();
        assert!(err.to_string().contains("overflow"), "err={err}");

        // Without overflow file, symlink segment 0-65536.rec is ignored.
        std::fs::remove_file(dir.join("0-9223372036854775807.rec")).unwrap();
        let meta = RecordingMetadata::from_descriptor(&desc, &dir).unwrap();
        assert_eq!(meta.segments.len(), 1);
        assert_eq!(meta.segments[0].segment_base_position, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
