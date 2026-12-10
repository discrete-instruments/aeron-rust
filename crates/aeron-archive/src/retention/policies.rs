use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use regex::Regex;

use crate::codecs::{NULL_POSITION, NULL_TIMESTAMP};

use super::recording_log_reader::{
    ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_STANDBY_SNAPSHOT, ENTRY_TYPE_TERM,
};
use super::{
    DataRetentionPolicy, EvalContext, RecordingExtentInstruction, RecordingMetadata, Result,
    RetentionError, SegmentFileBoundary,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionMode {
    NoRetention,
    RetentionUntilDeletion,
}

impl RetentionMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "NO_RETENTION" => Ok(Self::NoRetention),
            "RETENTION_UNTIL_DELETION" => Ok(Self::RetentionUntilDeletion),
            other => Err(RetentionError::Configuration(format!(
                "invalid retention.mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionTimeUnit {
    Nanoseconds,
    Microseconds,
    Milliseconds,
    Seconds,
    Minutes,
    Hours,
    Days,
}

impl RetentionTimeUnit {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "NANOSECONDS" | "NS" => Ok(Self::Nanoseconds),
            "MICROSECONDS" | "US" => Ok(Self::Microseconds),
            "MILLISECONDS" | "MS" => Ok(Self::Milliseconds),
            "SECONDS" | "S" => Ok(Self::Seconds),
            "MINUTES" | "M" => Ok(Self::Minutes),
            "HOURS" | "H" => Ok(Self::Hours),
            "DAYS" | "D" => Ok(Self::Days),
            other => Err(RetentionError::Configuration(format!(
                "invalid period.unit: {other}"
            ))),
        }
    }

    pub fn to_millis(self, period: i64) -> i64 {
        let factor = match self {
            Self::Nanoseconds => {
                return if period > 0 {
                    ((period - 1) / 1_000_000) + 1
                } else {
                    period / 1_000_000
                };
            }
            Self::Microseconds => {
                return if period > 0 {
                    ((period - 1) / 1_000) + 1
                } else {
                    period / 1_000
                };
            }
            Self::Milliseconds => 1,
            Self::Seconds => 1_000,
            Self::Minutes => 60_000,
            Self::Hours => 3_600_000,
            Self::Days => 86_400_000,
        };
        period.saturating_mul(factor)
    }
}

fn segment_to_keep_at_position(
    meta: &RecordingMetadata,
    position: i64,
) -> (Option<SegmentFileBoundary>, BTreeSet<SegmentFileBoundary>) {
    let mut keep_idx = None;
    for (idx, seg) in meta.segments.iter().enumerate() {
        if position < seg.end_position() {
            keep_idx = Some(idx);
            break;
        }
    }
    let idx = match keep_idx {
        Some(i) => i,
        None => {
            if meta.segments.is_empty() {
                return (None, BTreeSet::new());
            }
            meta.segments.len() - 1
        }
    };
    let mut delete = BTreeSet::new();
    let mut first_retained = 0usize;
    for (i, seg) in meta.segments[..idx].iter().enumerate() {
        if !seg.is_complete {
            break;
        }
        delete.insert(seg.clone());
        first_retained = i + 1;
    }
    (Some(meta.segments[first_retained].clone()), delete)
}

struct SnapshotGroup<'a> {
    valid_entries: Vec<&'a super::ClusterLogEntry>,
    has_invalid_service_entry: bool,
}

fn is_local_snapshot_entry(e: &super::ClusterLogEntry, local_endpoint: Option<&str>) -> bool {
    if e.entry_type == ENTRY_TYPE_SNAPSHOT {
        return true;
    }
    local_endpoint.is_some_and(|local| {
        let l = local.trim();
        !l.is_empty() && e.archive_endpoint.trim() == l
    })
}

fn classify_snapshot_groups<'a>(
    entries: &'a [super::ClusterLogEntry],
    include_standby_snapshots: bool,
    snapshot_count: usize,
    local_archive_endpoint: Option<&str>,
    kept_ids: &mut BTreeSet<i64>,
    superseded_ids: &mut BTreeSet<i64>,
) -> Option<(i64, i64)> {
    let mut groups: BTreeMap<(i64, i64, i32), SnapshotGroup<'a>> = BTreeMap::new();
    for e in entries {
        if e.entry_type != ENTRY_TYPE_SNAPSHOT
            && !(include_standby_snapshots && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT)
        {
            continue;
        }
        let group = groups
            .entry((e.leadership_term_id, e.log_position, e.entry_type))
            .or_insert_with(|| SnapshotGroup {
                valid_entries: Vec::new(),
                has_invalid_service_entry: false,
            });
        if e.is_valid {
            group.valid_entries.push(e);
        } else if e.service_id >= 0 {
            group.has_invalid_service_entry = true;
        }
    }

    let complete_keys: Vec<(i64, i64, i32)> = groups
        .iter()
        .filter(|(&(_term, log_pos, _ty), group)| {
            log_pos >= 0
                && !group.has_invalid_service_entry
                && group.valid_entries.iter().any(|e| e.service_id == -1)
        })
        .map(|(&k, _)| k)
        .collect();

    let keep_start_idx = complete_keys.len().saturating_sub(snapshot_count);
    let mut kept_keys: BTreeSet<(i64, i64, i32)> =
        complete_keys[keep_start_idx..].iter().copied().collect();
    if include_standby_snapshots {
        if let Some(&latest_local_key) = complete_keys
            .iter()
            .rev()
            .find(|(_, _, ty)| *ty == ENTRY_TYPE_SNAPSHOT)
        {
            kept_keys.insert(latest_local_key);
        }
    }
    let min_kept = kept_keys.iter().map(|&(t, p, _)| (t, p)).next();

    for (key, group) in groups {
        if group.valid_entries.is_empty() {
            continue;
        }
        let pos_key = (key.0, key.1);
        let is_complete = key.1 >= 0
            && !group.has_invalid_service_entry
            && group.valid_entries.iter().any(|e| e.service_id == -1);
        let keep = if is_complete {
            kept_keys.contains(&key)
        } else {
            min_kept.is_none_or(|mk| pos_key >= mk)
        };
        for e in group.valid_entries {
            if !is_local_snapshot_entry(e, local_archive_endpoint) {
                continue;
            }
            if keep {
                kept_ids.insert(e.recording_id);
            } else {
                superseded_ids.insert(e.recording_id);
            }
        }
    }
    min_kept
}

/// Retains the last `snapshot_count` valid snapshots plus cluster log recordings from
/// the earliest kept snapshot position forward.
#[derive(Debug, Clone)]
pub struct RetainEnoughDataForRecoveryPolicy {
    pub snapshot_count: usize,
    pub include_standby_snapshots: bool,
    pub cluster_dir: Option<PathBuf>,
    pub standby_dir: Option<PathBuf>,
    pub transition_dir: Option<PathBuf>,
    pub cluster_id: i32,
}

impl RetainEnoughDataForRecoveryPolicy {
    pub fn new(snapshot_count: usize) -> Self {
        Self {
            snapshot_count: snapshot_count.max(1),
            include_standby_snapshots: false,
            cluster_dir: None,
            standby_dir: None,
            transition_dir: None,
            cluster_id: aeron_common::NULL_VALUE,
        }
    }

    pub fn include_standby_snapshots(mut self, include: bool) -> Self {
        self.include_standby_snapshots = include;
        self
    }

    pub fn cluster_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cluster_dir = Some(dir.into());
        self
    }

    pub fn standby_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.standby_dir = Some(dir.into());
        self
    }

    pub fn transition_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.transition_dir = Some(dir.into());
        self
    }

    pub fn cluster_id(mut self, id: i32) -> Self {
        self.cluster_id = id;
        self
    }

    fn resolve_log_dir(&self, ctx: &EvalContext) -> Option<PathBuf> {
        ctx.resolve_active_log_dir(
            self.cluster_dir.as_deref(),
            self.standby_dir.as_deref(),
            self.transition_dir.as_deref(),
            self.cluster_id,
        )
    }
}

impl DataRetentionPolicy for RetainEnoughDataForRecoveryPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        let Some(log_dir) = self.resolve_log_dir(ctx) else {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        };
        let Some(entries) = ctx.read_recording_log_cached(&log_dir) else {
            // Spec §7.1: until recording.log is readable, claim all data of all recordings.
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        };
        if entries.is_empty() {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        }

        let mut kept_snapshot_rec_ids = BTreeSet::new();
        let mut superseded_snapshot_rec_ids = BTreeSet::new();
        let earliest_snap = classify_snapshot_groups(
            &entries,
            self.include_standby_snapshots,
            self.snapshot_count,
            ctx.local_archive_endpoint.as_deref(),
            &mut kept_snapshot_rec_ids,
            &mut superseded_snapshot_rec_ids,
        );

        if kept_snapshot_rec_ids.contains(&meta.recording_id) {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        }
        if superseded_snapshot_rec_ids.contains(&meta.recording_id) {
            if meta.is_active() {
                return Ok(Some(RecordingExtentInstruction::keep_all()));
            }
            return Ok(Some(RecordingExtentInstruction::purge_recording()));
        }

        // Check valid log term entries.
        let mut latest_term_key: Option<(i64, i64, usize)> = None;
        let mut latest_term_rec_id: Option<i64> = None;
        for (idx, e) in entries.iter().enumerate() {
            if e.is_valid && e.entry_type == ENTRY_TYPE_TERM {
                let key = (e.leadership_term_id, e.term_base_log_position, idx);
                if latest_term_key.is_none_or(|cur| key > cur) {
                    latest_term_key = Some(key);
                    latest_term_rec_id = Some(e.recording_id);
                }
            }
        }
        let matching_term = entries
            .iter()
            .filter(|e| {
                e.is_valid && e.entry_type == ENTRY_TYPE_TERM && e.recording_id == meta.recording_id
            })
            .collect::<Vec<_>>();
        if matching_term.is_empty() {
            return Ok(None);
        }

        if let Some((earliest_snap_term, earliest_snap_pos)) = earliest_snap {
            let rec_term_base = matching_term
                .iter()
                .map(|e| e.term_base_log_position)
                .min()
                .unwrap_or(0);
            let max_term_id = matching_term
                .iter()
                .map(|e| e.leadership_term_id)
                .max()
                .unwrap_or(0);
            let all_terms_closed_before_snap = matching_term
                .iter()
                .all(|e| e.log_position != NULL_POSITION && e.log_position <= earliest_snap_pos);

            if !meta.is_active()
                && Some(meta.recording_id) != latest_term_rec_id
                && max_term_id < earliest_snap_term
                && all_terms_closed_before_snap
            {
                return Ok(Some(RecordingExtentInstruction::purge_recording()));
            }
            if earliest_snap_pos <= rec_term_base {
                return Ok(Some(RecordingExtentInstruction::keep_all()));
            }

            let Some(rel_snap_pos) = earliest_snap_pos.checked_sub(rec_term_base) else {
                return Ok(Some(RecordingExtentInstruction::keep_all()));
            };
            let (keep_seg, delete_segs) = segment_to_keep_at_position(meta, rel_snap_pos);
            let new_start = keep_seg.filter(|s| s.segment_base_position > meta.start_position);
            return Ok(Some(RecordingExtentInstruction::detach_and_delete(
                new_start,
                delete_segs,
            )));
        }

        Ok(Some(RecordingExtentInstruction::keep_all()))
    }
}

/// Retains at least the trailing `length` bytes of each recording.
#[derive(Debug, Clone, Copy)]
pub struct RetainLengthPolicy {
    pub length: i64,
}

impl RetainLengthPolicy {
    pub fn new(length: i64) -> Self {
        Self {
            length: length.max(0),
        }
    }

    pub fn try_new(length: i64) -> Result<Self> {
        if length < 0 {
            return Err(RetentionError::Configuration(format!(
                "RetainLengthPolicy length must be >= 0, got {length}"
            )));
        }
        Ok(Self { length })
    }
}

impl DataRetentionPolicy for RetainLengthPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        if meta.segments.is_empty() || meta.is_active() && meta.segments.len() <= 1 {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        }
        let tail_pos = if meta.max_recorded_position != NULL_POSITION {
            meta.max_recorded_position
        } else {
            ctx.archive_id_cached()
                .and_then(|archive_id| ctx.live_recording_position_cached(archive_id, meta.recording_id))
                .filter(|&pos| pos >= meta.start_position)
                .unwrap_or_else(|| {
                    meta.segments
                        .last()
                        .map(|s| s.segment_base_position)
                        .unwrap_or(meta.start_position)
                })
        };
        let target_pos = tail_pos.saturating_sub(self.length).max(meta.start_position);
        let (keep_seg, delete_segs) = segment_to_keep_at_position(meta, target_pos);
        let new_start = keep_seg.filter(|s| s.segment_base_position > meta.start_position);
        Ok(Some(RecordingExtentInstruction::detach_and_delete(
            new_start,
            delete_segs,
        )))
    }
}

/// Applies an inner policy only to recordings matching `original_channel_fragment` and/or `stream_id`.
pub struct MatchingStreamsPolicy {
    pub original_channel_fragment: Option<Regex>,
    pub stream_id: Option<i32>,
    pub inner_policy: Arc<dyn DataRetentionPolicy>,
}

impl MatchingStreamsPolicy {
    pub fn new(
        original_channel_fragment: Option<&str>,
        stream_id: Option<i32>,
        inner_policy: Arc<dyn DataRetentionPolicy>,
    ) -> Result<Self> {
        let regex = match original_channel_fragment {
            Some(pat) if !pat.is_empty() => Some(Regex::new(pat).map_err(|e| {
                RetentionError::Configuration(format!("invalid regex '{pat}': {e}"))
            })?),
            _ => None,
        };
        if regex.is_none() && stream_id.is_none() {
            return Err(RetentionError::Configuration(
                "MatchingStreamsPolicy requires original_channel_fragment and/or stream_id".into(),
            ));
        }
        Ok(Self {
            original_channel_fragment: regex,
            stream_id,
            inner_policy,
        })
    }
}

impl DataRetentionPolicy for MatchingStreamsPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        if let Some(sid) = self.stream_id {
            if meta.stream_id != sid {
                return Ok(None);
            }
        }
        if let Some(re) = &self.original_channel_fragment {
            if !re.is_match(&meta.original_channel) {
                return Ok(None);
            }
        }
        self.inner_policy.evaluate(ctx, meta)
    }
}

/// Applies an inner policy to the consensus module's log recording(s), propagating `EvalContext`.
pub struct MatchingRecordingLogPolicy {
    pub cluster_dir: Option<PathBuf>,
    pub standby_dir: Option<PathBuf>,
    pub transition_dir: Option<PathBuf>,
    pub cluster_id: i32,
    pub inner_policy: Arc<dyn DataRetentionPolicy>,
}

impl MatchingRecordingLogPolicy {
    pub fn new(inner_policy: Arc<dyn DataRetentionPolicy>) -> Self {
        Self {
            cluster_dir: None,
            standby_dir: None,
            transition_dir: None,
            cluster_id: aeron_common::NULL_VALUE,
            inner_policy,
        }
    }

    pub fn cluster_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cluster_dir = Some(dir.into());
        self
    }

    pub fn standby_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.standby_dir = Some(dir.into());
        self
    }

    pub fn transition_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.transition_dir = Some(dir.into());
        self
    }

    pub fn cluster_id(mut self, id: i32) -> Self {
        self.cluster_id = id;
        self
    }
}

impl DataRetentionPolicy for MatchingRecordingLogPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        let Some(log_dir) = ctx.resolve_active_log_dir(
            self.cluster_dir.as_deref(),
            self.standby_dir.as_deref(),
            self.transition_dir.as_deref(),
            self.cluster_id,
        ) else {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        };
        let Some(entries) = ctx.read_recording_log_cached(&log_dir) else {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        };
        if entries.is_empty() {
            return Ok(Some(RecordingExtentInstruction::keep_all()));
        }
        let is_cluster_log = entries
            .iter()
            .any(|e| e.is_valid && e.entry_type == ENTRY_TYPE_TERM && e.recording_id == meta.recording_id);
        if !is_cluster_log {
            return Ok(None);
        }
        self.inner_policy.evaluate(ctx, meta)
    }
}

pub struct RetainMaxOfPolicy {
    pub inner_policies: Vec<Arc<dyn DataRetentionPolicy>>,
}

impl RetainMaxOfPolicy {
    pub fn new(inner_policies: Vec<Arc<dyn DataRetentionPolicy>>) -> Self {
        Self { inner_policies }
    }
}

impl DataRetentionPolicy for RetainMaxOfPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        let mut combined: Option<RecordingExtentInstruction> = None;
        for policy in &self.inner_policies {
            if let Some(instr) = ctx.eval_policy_memoized(policy, meta)? {
                combined = Some(match combined {
                    Some(prev) => RecordingExtentInstruction::max(&prev, &instr),
                    None => instr,
                });
            }
        }
        Ok(combined)
    }
}

pub struct RetainMinOfPolicy {
    pub inner_policies: Vec<Arc<dyn DataRetentionPolicy>>,
}

impl RetainMinOfPolicy {
    pub fn new(inner_policies: Vec<Arc<dyn DataRetentionPolicy>>) -> Self {
        Self { inner_policies }
    }
}

impl DataRetentionPolicy for RetainMinOfPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        let mut combined: Option<RecordingExtentInstruction> = None;
        for policy in &self.inner_policies {
            if let Some(instr) = ctx.eval_policy_memoized(policy, meta)? {
                combined = Some(match combined {
                    Some(prev) => RecordingExtentInstruction::min(&prev, &instr),
                    None => instr,
                });
            }
        }
        Ok(combined)
    }
}

/// Deletes stopped recordings whose `stop_timestamp` is at least `period` older than now.
#[derive(Debug, Clone, Copy)]
pub struct DeleteRecordingsAfterPeriodPolicy {
    pub period: i64,
    pub unit: RetentionTimeUnit,
}

impl DeleteRecordingsAfterPeriodPolicy {
    pub fn new(period: i64, unit: RetentionTimeUnit) -> Self {
        Self { period, unit }
    }
}

impl DataRetentionPolicy for DeleteRecordingsAfterPeriodPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        if meta.is_active() || meta.stop_timestamp == NULL_TIMESTAMP {
            return Ok(None);
        }
        let now_ms = ctx.epoch_clock.time();
        let cutoff_ms = self.unit.to_millis(self.period);
        if now_ms.saturating_sub(meta.stop_timestamp) >= cutoff_ms {
            Ok(Some(RecordingExtentInstruction::purge_recording()))
        } else {
            Ok(None)
        }
    }
}

/// Deletes expired complete segments from the start of a recording while leaving partial segments intact.
#[derive(Debug, Clone, Copy)]
pub struct DeleteSegmentsAfterPeriodPolicy {
    pub period: i64,
    pub unit: RetentionTimeUnit,
    pub retention_mode: RetentionMode,
}

impl DeleteSegmentsAfterPeriodPolicy {
    pub fn new(period: i64, unit: RetentionTimeUnit, retention_mode: RetentionMode) -> Self {
        Self {
            period,
            unit,
            retention_mode,
        }
    }
}

impl DataRetentionPolicy for DeleteSegmentsAfterPeriodPolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        if meta.segments.is_empty() {
            return if self.retention_mode == RetentionMode::RetentionUntilDeletion {
                Ok(Some(RecordingExtentInstruction::keep_all()))
            } else {
                Ok(None)
            };
        }
        let now_ms = ctx.epoch_clock.time();
        let cutoff_ms = self.unit.to_millis(self.period);

        let mut delete_segments = BTreeSet::new();
        let mut first_retained_idx = meta.segments.len();
        for (idx, seg) in meta.segments.iter().enumerate() {
            let age_ms = now_ms.saturating_sub(seg.modified_time_ms);
            // Spec §7.8: partial (incomplete) segment files are never detached once expired.
            if age_ms >= cutoff_ms && seg.is_complete {
                delete_segments.insert(seg.clone());
            } else {
                first_retained_idx = idx;
                break;
            }
        }

        if first_retained_idx < meta.segments.len() {
            if delete_segments.is_empty() && self.retention_mode == RetentionMode::NoRetention {
                return Ok(None);
            }
            let keep = &meta.segments[first_retained_idx];
            let new_start = if keep.segment_base_position > meta.start_position {
                Some(keep.clone())
            } else {
                None
            };
            return Ok(Some(RecordingExtentInstruction::detach_and_delete(
                new_start,
                delete_segments,
            )));
        }

        // All segments expired or only partial tail remains.
        if self.retention_mode == RetentionMode::NoRetention {
            if delete_segments.is_empty() {
                Ok(None)
            } else {
                let last = meta.segments.last().unwrap();
                let sentinel = SegmentFileBoundary::new(
                    meta.recording_id,
                    last.end_position(),
                    meta.segment_file_length,
                    last.modified_time_ms,
                    true,
                );
                Ok(Some(RecordingExtentInstruction::detach_and_delete(
                    Some(sentinel),
                    delete_segments,
                )))
            }
        } else {
            let keep = meta.segments.last().unwrap().clone();
            delete_segments.remove(&keep);
            let new_start = if keep.segment_base_position > meta.start_position {
                Some(keep)
            } else {
                None
            };
            Ok(Some(RecordingExtentInstruction::detach_and_delete(
                new_start,
                delete_segments,
            )))
        }
    }
}

pub struct CascadePolicy {
    pub inner_policies: Vec<Arc<dyn DataRetentionPolicy>>,
}

impl CascadePolicy {
    pub fn new(inner_policies: Vec<Arc<dyn DataRetentionPolicy>>) -> Self {
        Self { inner_policies }
    }
}

impl DataRetentionPolicy for CascadePolicy {
    fn evaluate(
        &self,
        ctx: &EvalContext,
        meta: &RecordingMetadata,
    ) -> Result<Option<RecordingExtentInstruction>> {
        for policy in &self.inner_policies {
            if let Some(instr) = ctx.eval_policy_memoized(policy, meta)? {
                return Ok(Some(instr));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aeron_retention_policies_test_{name}_{}_{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn push_log_entry_with_endpoint(
        buf: &mut Vec<u8>,
        rec_id: i64,
        term_id: i64,
        (term_base, log_pos): (i64, i64),
        service_id: i32,
        entry_type: i32,
        endpoint: &str,
    ) {
        let ep_bytes = endpoint.as_bytes();
        let rec_len = if ep_bytes.is_empty() {
            64
        } else {
            ((52 + ep_bytes.len()) + 63) & !63
        };
        let mut row = vec![0u8; rec_len];
        row[0..8].copy_from_slice(&rec_id.to_le_bytes());
        row[8..16].copy_from_slice(&term_id.to_le_bytes());
        row[16..24].copy_from_slice(&term_base.to_le_bytes());
        row[24..32].copy_from_slice(&log_pos.to_le_bytes());
        row[32..40].copy_from_slice(&1000i64.to_le_bytes());
        row[40..44].copy_from_slice(&service_id.to_le_bytes());
        row[44..48].copy_from_slice(&entry_type.to_le_bytes());
        if !ep_bytes.is_empty() {
            row[48..52].copy_from_slice(&(ep_bytes.len() as i32).to_le_bytes());
            row[52..52 + ep_bytes.len()].copy_from_slice(ep_bytes);
        }
        buf.extend_from_slice(&row);
    }

    fn push_log_entry(
        buf: &mut Vec<u8>,
        rec_id: i64,
        term_id: i64,
        term_base: i64,
        log_pos: i64,
        service_id: i32,
        entry_type: i32,
    ) {
        push_log_entry_with_endpoint(buf, rec_id, term_id, (term_base, log_pos), service_id, entry_type, "");
    }

    fn push_standby_log_entry(
        buf: &mut Vec<u8>,
        rec_id: i64,
        term_id: i64,
        term_base: i64,
        log_pos: i64,
        service_id: i32,
        endpoint: &str,
    ) {
        push_log_entry_with_endpoint(
            buf,
            rec_id,
            term_id,
            (term_base, log_pos),
            service_id,
            ENTRY_TYPE_STANDBY_SNAPSHOT,
            endpoint,
        );
    }

    fn meta(recording_id: i64, max_recorded_position: i64) -> RecordingMetadata {
        RecordingMetadata {
            recording_id,
            start_timestamp: 1,
            stop_timestamp: if max_recorded_position == NULL_POSITION {
                NULL_TIMESTAMP
            } else {
                2
            },
            start_position: 0,
            max_recorded_position,
            initial_term_id: 1,
            segment_file_length: 65536,
            term_buffer_length: 65536,
            mtu_length: 1408,
            session_id: 1,
            stream_id: 1,
            stripped_channel: String::new(),
            original_channel: String::new(),
            source_identity: String::new(),
            segments: Vec::new(),
            detached_segments: Vec::new(),
        }
    }

    #[test]
    fn incomplete_snapshot_active_snapshot_and_open_term_are_preserved() {
        let dir = TempDir::new("safety");
        let mut raw = Vec::new();
        // Complete snapshot (term 1, pos 200) -> rec 10 (service 0) & rec 11 (CM -1)
        push_log_entry(&mut raw, 10, 1, 0, 200, 0, ENTRY_TYPE_SNAPSHOT);
        push_log_entry(&mut raw, 11, 1, 0, 200, -1, ENTRY_TYPE_SNAPSHOT);
        // Incomplete snapshot (term 2, pos 400) -> service 0 only, NO CM -1!
        push_log_entry(&mut raw, 12, 2, 0, 400, 0, ENTRY_TYPE_SNAPSHOT);
        // Earlier standby snapshot that should not displace local complete snapshots
        push_standby_log_entry(&mut raw, 5, 0, 0, 100, -1, "remote-host:8010");
        // Cluster log with both a closed term and a newer open term (NULL_POSITION)
        push_log_entry(&mut raw, 20, 0, 0, 100, -1, ENTRY_TYPE_TERM);
        push_log_entry(&mut raw, 20, 0, 0, NULL_POSITION, -1, ENTRY_TYPE_TERM);

        let mut f = std::fs::File::create(dir.0.join("recording.log")).unwrap();
        f.write_all(&raw).unwrap();
        f.sync_all().unwrap();

        let policy = RetainEnoughDataForRecoveryPolicy::new(1)
            .include_standby_snapshots(true)
            .cluster_dir(&dir.0);
        let ctx = EvalContext::new(&dir.0).local_archive_endpoint("local-host:8010");

        // Complete snapshot rec 10/11 must NOT be displaced by incomplete rec 12.
        assert_eq!(
            policy.evaluate(&ctx, &meta(11, 1024)).unwrap().unwrap(),
            RecordingExtentInstruction::keep_all()
        );
        // Superseded standby snapshot rec 5 if STILL ACTIVE must NOT be purged.
        let mut active_old_snap_log = raw.clone();
        push_log_entry(&mut active_old_snap_log, 3, 0, 0, 50, -1, ENTRY_TYPE_SNAPSHOT);
        std::fs::write(dir.0.join("recording.log"), &active_old_snap_log).unwrap();
        assert_eq!(
            policy
                .evaluate(&ctx, &meta(3, NULL_POSITION))
                .unwrap()
                .unwrap(),
            RecordingExtentInstruction::keep_all()
        );
        // Recording 20 with an open term entry must not be purged despite lower leadership_term_id.
        assert_ne!(
            policy.evaluate(&ctx, &meta(20, 512)).unwrap().unwrap(),
            RecordingExtentInstruction::purge_recording()
        );
    }
}
