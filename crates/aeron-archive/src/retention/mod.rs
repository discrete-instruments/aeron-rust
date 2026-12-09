pub mod config;
pub mod policies;
pub mod recording_log_reader;
pub mod regulator;

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::clock::{EpochClock, SystemEpochClock};

use crate::catalog::{list_segment_files, segment_file_base_position};
use crate::codecs::{RecordingDescriptor, NULL_POSITION, NULL_TIMESTAMP};
use crate::error::ArchiveError;

pub use config::{parse_policies_from_args, parse_policies_from_properties, ConfiguredRegulator};
pub use policies::{
    CascadePolicy, DeleteRecordingsAfterPeriodPolicy, DeleteSegmentsAfterPeriodPolicy,
    MatchingRecordingLogPolicy, MatchingStreamsPolicy, RetainEnoughDataForRecoveryPolicy,
    RetainLengthPolicy, RetainMaxOfPolicy, RetainMinOfPolicy, RetentionMode, RetentionTimeUnit,
};
pub use recording_log_reader::{read_recording_log, ClusterLogEntry, TransitionModuleStateValue};
pub use regulator::{
    BackupOutcome, DataRetentionRegulator, DataRetentionRegulatorContext, DryRunAction,
    DryRunActionKind, DryRunListener, NoOpBackingUpStrategy, SegmentFileBackingUpStrategy,
    DEFAULT_CONTROL_RESPONSE_STREAM_ID,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentFileBoundary {
    pub recording_id: i64,
    pub segment_base_position: i64,
    pub segment_file_length: usize,
    pub modified_time_ms: i64,
    pub is_complete: bool,
    pub path: Option<PathBuf>,
}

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
        self.segment_base_position + self.segment_file_length as i64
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
}

impl RecordingMetadata {
    /// Builds metadata from a catalog descriptor and discovered segment boundaries on disk.
    ///
    /// Enforces spec §8 invariants: active recordings report `max_recorded_position == NULL_POSITION (-1)`
    /// and `stop_timestamp == NULL_TIMESTAMP (-1)`; stopped recordings preserve exact start/stop timestamps.
    pub fn from_descriptor(desc: &RecordingDescriptor, archive_dir: &Path) -> Result<Self> {
        let seg_len = (desc.segment_file_length as usize).max(1);
        let term_len = (desc.term_buffer_length as usize).max(1);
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
        let mut segments = Vec::with_capacity(raw_files.len());
        for (base_pos, path) in raw_files {
            let meta = std::fs::metadata(&path)?;
            let file_len = meta.len() as usize;
            let mod_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let seg_end = base_pos + seg_len as i64;
            let is_complete = if desc.stop_position != NULL_POSITION {
                desc.stop_position >= seg_end
            } else {
                base_pos < last_base && file_len >= seg_len
            };
            if base_pos >= segment_file_base_position(desc.start_position, desc.start_position, term_len, seg_len)
                && base_pos + (seg_len as i64) > desc.start_position
            {
                segments.push(
                    SegmentFileBoundary::new(
                        desc.recording_id,
                        base_pos,
                        seg_len,
                        mod_ms,
                        is_complete,
                    )
                    .with_path(path),
                );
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
        })
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.max_recorded_position == NULL_POSITION
    }
}

/// Evaluation context passed to every policy node (including via `MatchingRecordingLogPolicy`).
#[derive(Clone)]
pub struct EvalContext {
    pub archive_dir: PathBuf,
    pub aeron_dir: Option<PathBuf>,
    pub epoch_clock: Arc<dyn EpochClock>,
}

impl EvalContext {
    pub fn new(archive_dir: impl Into<PathBuf>) -> Self {
        Self {
            archive_dir: archive_dir.into(),
            aeron_dir: None,
            epoch_clock: Arc::new(SystemEpochClock),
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
