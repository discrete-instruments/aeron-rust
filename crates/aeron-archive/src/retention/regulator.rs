use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_common::clock::{EpochClock, SystemEpochClock};

use crate::catalog::{segment_file_name, Catalog};
use crate::client::{AeronArchive, AeronArchiveContext};
use crate::codecs::NULL_POSITION;
use crate::mark_file::ArchiveMarkFileReader;

use super::{
    DataRetentionPolicy, EvalContext, RecordingExtentInstruction, RecordingMetadata, Result,
    RetentionError, SegmentFileBoundary,
};

pub const DEFAULT_CONTROL_RESPONSE_STREAM_ID: i32 = 20240712;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupOutcome {
    Done,
    Pending,
    Failed,
}

pub trait SegmentFileBackingUpStrategy: Send + Sync {
    fn backup_segment(&self, recording_id: i64, segment_path: &Path) -> Result<BackupOutcome>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpBackingUpStrategy;

impl SegmentFileBackingUpStrategy for NoOpBackingUpStrategy {
    #[inline]
    fn backup_segment(&self, _recording_id: i64, _segment_path: &Path) -> Result<BackupOutcome> {
        Ok(BackupOutcome::Done)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunActionKind {
    DetachSegments,
    DeleteSegment,
    PurgeRecording,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunAction {
    pub recording_id: i64,
    pub kind: DryRunActionKind,
    pub new_start_position: Option<i64>,
    pub segment: Option<SegmentFileBoundary>,
}

pub trait DryRunListener: Send {
    fn on_action(&mut self, action: &DryRunAction);
}

#[derive(Debug, Default)]
pub struct RecordingDryRunListener {
    pub actions: Vec<DryRunAction>,
}

impl DryRunListener for RecordingDryRunListener {
    fn on_action(&mut self, action: &DryRunAction) {
        self.actions.push(action.clone());
    }
}

/// Abstract archive mutations used by [`DataRetentionRegulator`] (implemented by [`AeronArchive`] and mocks).
pub trait ArchiveRetentionClient {
    fn list_all_metadata(&mut self, archive_dir: &Path) -> Result<Vec<RecordingMetadata>>;
    fn detach_segments(&mut self, recording_id: i64, new_start_position: i64) -> Result<()>;
    fn delete_detached_segments(&mut self, recording_id: i64) -> Result<i64>;
    fn purge_recording(&mut self, recording_id: i64) -> Result<()>;
    fn ensure_connected(&mut self) -> Result<()>;
}

pub struct LiveArchiveRetentionClient {
    archive_ctx: AeronArchiveContext,
    client: Option<AeronArchive>,
}

impl LiveArchiveRetentionClient {
    pub fn connect(archive_ctx: AeronArchiveContext) -> Result<Self> {
        let client = AeronArchive::connect(archive_ctx.clone())?;
        Ok(Self {
            archive_ctx,
            client: Some(client),
        })
    }

    fn client_mut(&mut self) -> Result<&mut AeronArchive> {
        self.ensure_connected()?;
        Ok(self.client.as_mut().expect("archive client connected"))
    }
}

impl ArchiveRetentionClient for LiveArchiveRetentionClient {
    fn list_all_metadata(&mut self, archive_dir: &Path) -> Result<Vec<RecordingMetadata>> {
        let cat = Catalog::open_read_only(archive_dir)?;
        let count = cat.count().max(1);
        let descs = cat.list_recordings(0, count)?;
        let mut out = Vec::with_capacity(descs.len());
        for d in &descs {
            out.push(RecordingMetadata::from_descriptor(d, archive_dir)?);
        }
        Ok(out)
    }

    fn detach_segments(&mut self, recording_id: i64, new_start_position: i64) -> Result<()> {
        self.client_mut()?.detach_segments(recording_id, new_start_position)?;
        Ok(())
    }

    fn delete_detached_segments(&mut self, recording_id: i64) -> Result<i64> {
        Ok(self.client_mut()?.delete_detached_segments(recording_id)?)
    }

    fn purge_recording(&mut self, recording_id: i64) -> Result<()> {
        self.client_mut()?.purge_recording(recording_id)?;
        Ok(())
    }

    /// Reconnects automatically if control session was dropped/timed out (e.g. >8m object-store backup).
    fn ensure_connected(&mut self) -> Result<()> {
        let alive = match self.client.as_mut() {
            Some(c) => c.get_archive_id().is_ok(),
            None => false,
        };
        if !alive {
            if let Some(mut c) = self.client.take() {
                c.close();
            }
            self.client = Some(AeronArchive::connect(self.archive_ctx.clone())?);
        }
        Ok(())
    }
}

/// Standalone configuration context for [`DataRetentionRegulator`] (does not extend `CommonContext`).
#[derive(Clone)]
pub struct DataRetentionRegulatorContext {
    pub archive_dir: PathBuf,
    pub archive_context: Option<AeronArchiveContext>,
    pub aeron_directory_name: Option<PathBuf>,
    pub root_policy: Arc<dyn DataRetentionPolicy>,
    pub backing_up_strategy: Arc<dyn SegmentFileBackingUpStrategy>,
    pub dry_run: bool,
    pub execute_timeout_ns: i64,
    pub execute_retry_period_ns: i64,
    pub control_response_stream_id: i32,
    pub epoch_clock: Arc<dyn EpochClock>,
}

impl DataRetentionRegulatorContext {
    pub fn new(archive_dir: impl Into<PathBuf>, root_policy: Arc<dyn DataRetentionPolicy>) -> Self {
        Self {
            archive_dir: archive_dir.into(),
            archive_context: None,
            aeron_directory_name: None,
            root_policy,
            backing_up_strategy: Arc::new(NoOpBackingUpStrategy),
            dry_run: false,
            execute_timeout_ns: 0,
            execute_retry_period_ns: 10_000_000_000,
            control_response_stream_id: DEFAULT_CONTROL_RESPONSE_STREAM_ID,
            epoch_clock: Arc::new(SystemEpochClock),
        }
    }

    pub fn archive_context(mut self, ctx: AeronArchiveContext) -> Self {
        self.archive_context = Some(ctx);
        self
    }

    pub fn backing_up_strategy(mut self, strategy: Arc<dyn SegmentFileBackingUpStrategy>) -> Self {
        self.backing_up_strategy = strategy;
        self
    }

    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    pub fn execute_timeout_ns(mut self, ns: i64) -> Self {
        self.execute_timeout_ns = ns;
        self
    }

    pub fn execute_retry_period_ns(mut self, ns: i64) -> Self {
        self.execute_retry_period_ns = ns;
        self
    }

    pub fn control_response_stream_id(mut self, stream_id: i32) -> Self {
        self.control_response_stream_id = stream_id;
        self
    }

    pub fn epoch_clock(mut self, clock: Arc<dyn EpochClock>) -> Self {
        self.epoch_clock = clock;
        self
    }

    /// Resolves `archive_context` and `aeron_directory_name` from `archive-mark.dat` when unset.
    pub fn conclude(&mut self) -> Result<()> {
        if self.archive_context.is_some() && self.aeron_directory_name.is_some() {
            return Ok(());
        }
        let reader = ArchiveMarkFileReader::open(&self.archive_dir)?;
        let hdr = reader.header();
        if self.aeron_directory_name.is_none() {
            self.aeron_directory_name = Some(PathBuf::from(&hdr.aeron_directory));
        }
        if self.archive_context.is_none() {
            let (ctrl_ch, ctrl_sid) = if !hdr.control_channel.is_empty() && hdr.control_stream_id > 0 {
                (hdr.control_channel.clone(), hdr.control_stream_id)
            } else {
                (hdr.local_control_channel.clone(), hdr.local_control_stream_id)
            };
            let resp_ch = if ctrl_ch == aeron_common::channel_uri::IPC_CHANNEL {
                aeron_common::channel_uri::IPC_CHANNEL.to_string()
            } else {
                "aeron:udp?endpoint=localhost:0".to_string()
            };
            self.archive_context = Some(
                AeronArchiveContext::new()
                    .aeron_directory_name(&hdr.aeron_directory)
                    .control_request_channel(ctrl_ch)
                    .control_request_stream_id(ctrl_sid)
                    .control_response_channel(resp_ch)
                    .control_response_stream_id(self.control_response_stream_id),
            );
        }
        Ok(())
    }
}

pub struct DataRetentionRegulator {
    ctx: DataRetentionRegulatorContext,
    client: Box<dyn ArchiveRetentionClient>,
}

impl DataRetentionRegulator {
    pub fn new(mut ctx: DataRetentionRegulatorContext) -> Result<Self> {
        ctx.conclude()?;
        let archive_ctx = ctx
            .archive_context
            .clone()
            .ok_or_else(|| RetentionError::Configuration("archive_context not resolved".into()))?;
        let client = LiveArchiveRetentionClient::connect(archive_ctx)?;
        Ok(Self {
            ctx,
            client: Box::new(client),
        })
    }

    pub fn with_client(
        ctx: DataRetentionRegulatorContext,
        client: Box<dyn ArchiveRetentionClient>,
    ) -> Self {
        Self { ctx, client }
    }

    /// Executes retention policies once; returns `false` if any recording failed or backup pended.
    pub fn execute(&mut self) -> Result<bool> {
        if self.ctx.dry_run {
            let mut listener = RecordingDryRunListener::default();
            return self.execute_dry_run(&mut listener);
        }
        self.execute_inner(None)
    }

    pub fn execute_dry_run(&mut self, listener: &mut dyn DryRunListener) -> Result<bool> {
        self.execute_inner(Some(listener))
    }

    /// Executes with configured timeout/retry loop (`aeron.data.retention.execute.timeout`).
    pub fn execute_with_retry(&mut self) -> Result<bool> {
        let timeout_ns = self.ctx.execute_timeout_ns;
        if timeout_ns <= 0 {
            return self.execute();
        }
        let deadline = Instant::now() + Duration::from_nanos(timeout_ns as u64);
        let retry_sleep = Duration::from_nanos(self.ctx.execute_retry_period_ns.max(1) as u64);
        loop {
            if self.execute()? {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(retry_sleep.min(remaining));
        }
    }

    fn execute_inner(&mut self, mut dry_run_listener: Option<&mut dyn DryRunListener>) -> Result<bool> {
        let eval_ctx = EvalContext {
            archive_dir: self.ctx.archive_dir.clone(),
            aeron_dir: self.ctx.aeron_directory_name.clone(),
            epoch_clock: self.ctx.epoch_clock.clone(),
        };

        let mut recordings = self.client.list_all_metadata(&self.ctx.archive_dir)?;
        recordings.sort_by_key(|m| m.recording_id);

        let mut all_ok = true;
        for meta in &recordings {
            let instr = match self.ctx.root_policy.evaluate(&eval_ctx, meta) {
                Ok(Some(i)) => i,
                Ok(None) => continue,
                Err(_) => {
                    all_ok = false;
                    continue;
                }
            };

            if let Some(ref mut listener) = dry_run_listener {
                self.emit_dry_run(meta, &instr, *listener);
                continue;
            }

            if !self.apply_instruction(meta, &instr) {
                all_ok = false;
            }
        }
        Ok(all_ok)
    }

    fn emit_dry_run(
        &self,
        meta: &RecordingMetadata,
        instr: &RecordingExtentInstruction,
        listener: &mut dyn DryRunListener,
    ) {
        if instr.purge {
            listener.on_action(&DryRunAction {
                recording_id: meta.recording_id,
                kind: DryRunActionKind::PurgeRecording,
                new_start_position: None,
                segment: None,
            });
            return;
        }
        if let Some(seg) = &instr.new_start_segment {
            // Spec §4: dry-run output should never compute a start position earlier than current.
            if seg.segment_base_position > meta.start_position {
                listener.on_action(&DryRunAction {
                    recording_id: meta.recording_id,
                    kind: DryRunActionKind::DetachSegments,
                    new_start_position: Some(seg.segment_base_position),
                    segment: Some(seg.clone()),
                });
            }
        }
        for seg in &instr.delete_segments {
            listener.on_action(&DryRunAction {
                recording_id: meta.recording_id,
                kind: DryRunActionKind::DeleteSegment,
                new_start_position: None,
                segment: Some(seg.clone()),
            });
        }
    }

    fn apply_instruction(
        &mut self,
        meta: &RecordingMetadata,
        instr: &RecordingExtentInstruction,
    ) -> bool {
        if instr.purge {
            if meta.is_active() {
                return false;
            }
            for seg in &meta.segments {
                let path = seg.path.clone().unwrap_or_else(|| {
                    self.ctx
                        .archive_dir
                        .join(segment_file_name(meta.recording_id, seg.segment_base_position))
                });
                match self
                    .ctx
                    .backing_up_strategy
                    .backup_segment(meta.recording_id, &path)
                {
                    Ok(BackupOutcome::Done) => {}
                    Ok(BackupOutcome::Pending | BackupOutcome::Failed) | Err(_) => return false,
                }
            }
            if self.client.ensure_connected().is_err() {
                return false;
            }
            return self.client.purge_recording(meta.recording_id).is_ok();
        }

        let mut target_start_pos = instr
            .new_start_segment
            .as_ref()
            .map(|s| s.segment_base_position)
            .unwrap_or(meta.start_position)
            .max(meta.start_position);

        if let Some(max_del) = instr
            .delete_segments
            .iter()
            .map(|s| s.end_position())
            .max()
        {
            target_start_pos = target_start_pos.max(max_del);
        }

        if meta.max_recorded_position != NULL_POSITION
            && target_start_pos > meta.max_recorded_position
        {
            target_start_pos = meta.max_recorded_position;
        }

        // Back up every segment flagged for deletion OR implicitly detached below target_start_pos BEFORE detaching/deleting.
        let mut to_backup: std::collections::BTreeSet<SegmentFileBoundary> =
            instr.delete_segments.clone();
        if !instr.delete_segments.is_empty() {
            for seg in &meta.segments {
                if seg.segment_base_position < target_start_pos {
                    to_backup.insert(seg.clone());
                }
            }
        }
        for seg in &to_backup {
            let path = seg.path.clone().unwrap_or_else(|| {
                self.ctx
                    .archive_dir
                    .join(segment_file_name(meta.recording_id, seg.segment_base_position))
            });
            match self
                .ctx
                .backing_up_strategy
                .backup_segment(meta.recording_id, &path)
            {
                Ok(BackupOutcome::Done) => {}
                Ok(BackupOutcome::Pending | BackupOutcome::Failed) | Err(_) => return false,
            }
        }

        if self.client.ensure_connected().is_err() {
            return false;
        }

        if target_start_pos > meta.start_position
            && self
                .client
                .detach_segments(meta.recording_id, target_start_pos)
                .is_err()
        {
            return false;
        }

        if !instr.delete_segments.is_empty()
            && self.client.delete_detached_segments(meta.recording_id).is_err()
        {
            return false;
        }

        true
    }
}
