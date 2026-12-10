use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_common::channel_uri::{ChannelUri, IPC_CHANNEL, MAX_URI_LENGTH};
use aeron_common::clock::{EpochClock, SystemEpochClock};

use crate::catalog::{segment_file_base_position, segment_file_name, Catalog};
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

#[derive(Debug, Default, Clone, Copy)]
pub struct LoggingDryRunListener;

impl DryRunListener for LoggingDryRunListener {
    fn on_action(&mut self, action: &DryRunAction) {
        match action.kind {
            DryRunActionKind::PurgeRecording => {
                println!("DRY-RUN purgeRecording recordingId={}", action.recording_id);
            }
            DryRunActionKind::DetachSegments => {
                println!(
                    "DRY-RUN detachSegments recordingId={} newStartPosition={}",
                    action.recording_id,
                    action.new_start_position.unwrap_or(NULL_POSITION)
                );
            }
            DryRunActionKind::DeleteSegment => {
                let base = action
                    .segment
                    .as_ref()
                    .map(|s| s.segment_base_position)
                    .unwrap_or(NULL_POSITION);
                println!(
                    "DRY-RUN deleteSegment recordingId={} segmentBasePosition={base}",
                    action.recording_id
                );
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingFailure {
    pub recording_id: i64,
    pub operation: &'static str,
    pub message: String,
}

/// Abstract archive mutations used by [`DataRetentionRegulator`] (implemented by [`AeronArchive`] and mocks).
pub trait ArchiveRetentionClient {
    fn list_all_metadata(&mut self, archive_dir: &Path) -> Result<Vec<RecordingMetadata>>;
    fn list_all_metadata_with_errors(
        &mut self,
        archive_dir: &Path,
    ) -> Result<(Vec<RecordingMetadata>, Vec<RecordingFailure>)> {
        Ok((self.list_all_metadata(archive_dir)?, Vec::new()))
    }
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

    pub fn lazy(archive_ctx: AeronArchiveContext) -> Self {
        Self {
            archive_ctx,
            client: None,
        }
    }

    fn client_mut(&mut self) -> Result<&mut AeronArchive> {
        if self.client.is_none() {
            self.ensure_connected()?;
        }
        Ok(self.client.as_mut().expect("archive client connected"))
    }
}

impl ArchiveRetentionClient for LiveArchiveRetentionClient {
    fn list_all_metadata(&mut self, archive_dir: &Path) -> Result<Vec<RecordingMetadata>> {
        let (out, errors) = self.list_all_metadata_with_errors(archive_dir)?;
        if let Some(first) = errors.into_iter().next() {
            return Err(RetentionError::Io(std::io::Error::other(format!(
                "metadata failure for recordingId={}: {}",
                first.recording_id, first.message
            ))));
        }
        Ok(out)
    }

    fn list_all_metadata_with_errors(
        &mut self,
        archive_dir: &Path,
    ) -> Result<(Vec<RecordingMetadata>, Vec<RecordingFailure>)> {
        let cat = Catalog::open_read_only(archive_dir)?;
        let count = cat.count().max(1);
        let descs = cat.list_recordings(0, count)?;
        let mut out = Vec::with_capacity(descs.len());
        let mut failures = Vec::new();
        for d in &descs {
            match RecordingMetadata::from_descriptor(d, archive_dir) {
                Ok(m) => out.push(m),
                Err(e) => failures.push(RecordingFailure {
                    recording_id: d.recording_id,
                    operation: "read_metadata",
                    message: e.to_string(),
                }),
            }
        }
        Ok((out, failures))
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
            if self.archive_ctx.aeron.as_ref().is_some_and(|a| a.is_closed())
                && !self.archive_ctx.aeron_directory_name.is_empty()
            {
                self.archive_ctx.aeron = None;
            }
            self.client = Some(AeronArchive::connect(self.archive_ctx.clone())?);
        }
        Ok(())
    }
}

pub type ErrorCallback = Arc<dyn Fn(&RecordingFailure) + Send + Sync>;

/// Standalone configuration context for [`DataRetentionRegulator`] (does not extend `CommonContext`).
#[derive(Clone)]
pub struct DataRetentionRegulatorContext {
    pub archive_dir: PathBuf,
    pub archive_context: Option<AeronArchiveContext>,
    pub(crate) aeron_directory_name: Option<PathBuf>,
    pub root_policy: Arc<dyn DataRetentionPolicy>,
    pub backing_up_strategy: Arc<dyn SegmentFileBackingUpStrategy>,
    pub dry_run: bool,
    pub dry_run_listener: Option<Arc<Mutex<dyn DryRunListener>>>,
    pub error_callback: Option<ErrorCallback>,
    pub execute_timeout_ns: i64,
    pub execute_retry_period_ns: i64,
    /// Parsed/validated for cluster-backup property compatibility (`aeron.cluster.backup.interval`);
    /// not enforced internally by `DataRetentionRegulator`.
    pub backup_interval_ns: i64,
    /// Parsed/validated for cluster-backup property compatibility; not enforced internally by `DataRetentionRegulator`.
    pub backup_response_timeout_ns: i64,
    /// Parsed/validated for cluster-backup property compatibility; not enforced internally by `DataRetentionRegulator`.
    pub backup_progress_timeout_ns: i64,
    /// Parsed/validated for cluster-backup property compatibility; not enforced internally by `DataRetentionRegulator`.
    pub backup_cool_down_interval_ns: i64,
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
            dry_run_listener: None,
            error_callback: None,
            execute_timeout_ns: 0,
            execute_retry_period_ns: 10_000_000_000,
            backup_interval_ns: 0,
            backup_response_timeout_ns: 0,
            backup_progress_timeout_ns: 0,
            backup_cool_down_interval_ns: 0,
            control_response_stream_id: DEFAULT_CONTROL_RESPONSE_STREAM_ID,
            epoch_clock: Arc::new(SystemEpochClock),
        }
    }

    pub fn aeron_directory_name(&self) -> Option<&Path> {
        self.aeron_directory_name.as_deref()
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

    pub fn dry_run_listener(mut self, listener: Arc<Mutex<dyn DryRunListener>>) -> Self {
        self.dry_run_listener = Some(listener);
        self
    }

    pub fn error_callback(mut self, callback: ErrorCallback) -> Self {
        self.error_callback = Some(callback);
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

    pub fn backup_interval_ns(mut self, ns: i64) -> Self {
        self.backup_interval_ns = ns;
        self
    }

    pub fn backup_response_timeout_ns(mut self, ns: i64) -> Self {
        self.backup_response_timeout_ns = ns;
        self
    }

    pub fn backup_progress_timeout_ns(mut self, ns: i64) -> Self {
        self.backup_progress_timeout_ns = ns;
        self
    }

    pub fn backup_cool_down_interval_ns(mut self, ns: i64) -> Self {
        self.backup_cool_down_interval_ns = ns;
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
            let (ctrl_ch, ctrl_sid) = if !hdr.local_control_channel.trim().is_empty()
                && hdr.local_control_stream_id > 0
            {
                (hdr.local_control_channel.clone(), hdr.local_control_stream_id)
            } else if !hdr.control_channel.trim().is_empty() && hdr.control_stream_id > 0 {
                (hdr.control_channel.clone(), hdr.control_stream_id)
            } else {
                return Err(RetentionError::Configuration(
                    "no enabled archive control channel in archive-mark.dat".into(),
                ));
            };
            let resp_ch = response_channel_for_control(&ctrl_ch);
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

fn response_channel_for_control(ctrl_ch: &str) -> String {
    if let Ok(uri) = ChannelUri::parse(ctrl_ch) {
        if uri.media() == "ipc" {
            return IPC_CHANNEL.to_string();
        }
        let host = uri
            .get("endpoint")
            .map(extract_response_host)
            .unwrap_or_else(|| "localhost".to_string());
        let template = format!("aeron:udp?endpoint={host}:0");
        if template.len() <= MAX_URI_LENGTH {
            if let Ok(mut resp) = ChannelUri::parse(&template) {
                if let Some(ats) = uri.get("ats") {
                    if resp.put("ats", ats).is_ok() {
                        let rendered = resp.to_string();
                        if rendered.len() <= MAX_URI_LENGTH {
                            return rendered;
                        }
                    }
                } else {
                    return resp.to_string();
                }
            }
        }
        let mut fallback = "aeron:udp?endpoint=localhost:0".to_string();
        if let Some(ats) = uri.get("ats") {
            if let Ok(mut resp) = ChannelUri::parse(&fallback) {
                if resp.put("ats", ats).is_ok() {
                    let rendered = resp.to_string();
                    if rendered.len() <= MAX_URI_LENGTH {
                        fallback = rendered;
                    }
                }
            }
        }
        return fallback;
    } else if ctrl_ch.trim() == IPC_CHANNEL {
        return IPC_CHANNEL.to_string();
    }
    "aeron:udp?endpoint=localhost:0".to_string()
}

fn extract_response_host(endpoint: &str) -> String {
    let ep = endpoint.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let inner = rest[..end].trim();
            if inner.is_empty() || inner == "::" || inner == "::0" {
                return "localhost".to_string();
            }
            return format!("[{inner}]");
        }
    }
    if let Ok(v6) = ep.parse::<std::net::Ipv6Addr>() {
        return if v6.is_unspecified() {
            "localhost".to_string()
        } else {
            format!("[{v6}]")
        };
    }
    if let Some((host, port)) = ep.rsplit_once(':') {
        let h = host.trim();
        if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            if h.is_empty() || h == "0.0.0.0" {
                return "localhost".to_string();
            }
            return h.to_string();
        }
    }
    if ep.is_empty() || ep == "0.0.0.0" || ep == "::" {
        "localhost".to_string()
    } else {
        ep.to_string()
    }
}

pub struct DataRetentionRegulator {
    ctx: DataRetentionRegulatorContext,
    client: Box<dyn ArchiveRetentionClient>,
    last_failures: Vec<RecordingFailure>,
}

impl DataRetentionRegulator {
    pub fn new(mut ctx: DataRetentionRegulatorContext) -> Result<Self> {
        ctx.conclude()?;
        let archive_ctx = ctx
            .archive_context
            .clone()
            .ok_or_else(|| RetentionError::Configuration("archive_context not resolved".into()))?;
        let client = LiveArchiveRetentionClient::lazy(archive_ctx);
        Ok(Self {
            ctx,
            client: Box::new(client),
            last_failures: Vec::new(),
        })
    }

    pub fn with_client(
        ctx: DataRetentionRegulatorContext,
        client: Box<dyn ArchiveRetentionClient>,
    ) -> Self {
        Self {
            ctx,
            client,
            last_failures: Vec::new(),
        }
    }

    pub fn last_failures(&self) -> &[RecordingFailure] {
        &self.last_failures
    }

    fn record_failure(&mut self, recording_id: i64, operation: &'static str, message: impl Into<String>) {
        let failure = RecordingFailure {
            recording_id,
            operation,
            message: message.into(),
        };
        if let Some(cb) = &self.ctx.error_callback {
            cb(&failure);
        }
        self.last_failures.push(failure);
    }

    /// Executes retention policies once; returns `false` if any recording failed or backup pended.
    pub fn execute(&mut self) -> Result<bool> {
        if self.ctx.dry_run || self.ctx.dry_run_listener.is_some() {
            if let Some(listener_arc) = self.ctx.dry_run_listener.clone() {
                let mut guard = listener_arc.lock().expect("dry_run_listener poisoned");
                return self.execute_dry_run(&mut *guard);
            }
            let mut listener = LoggingDryRunListener;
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
        self.last_failures.clear();
        let mut eval_ctx = EvalContext::new(&self.ctx.archive_dir)
            .epoch_clock(self.ctx.epoch_clock.clone())
            .with_pass_cache();
        eval_ctx.aeron_dir = self.ctx.aeron_directory_name.clone();
        if let Some(ep) = ArchiveMarkFileReader::open(&self.ctx.archive_dir)
            .ok()
            .filter(|r| !r.header().control_channel.trim().is_empty())
            .and_then(|r| ChannelUri::parse(&r.header().control_channel).ok())
            .and_then(|uri| uri.get("endpoint").map(str::to_string))
        {
            eval_ctx = eval_ctx.local_archive_endpoint(&ep);
        }

        let (mut recordings, listing_failures) =
            self.client.list_all_metadata_with_errors(&self.ctx.archive_dir)?;
        let mut all_ok = listing_failures.is_empty();
        for f in listing_failures {
            self.record_failure(f.recording_id, f.operation, f.message);
        }
        recordings.sort_by_key(|m| m.recording_id);

        for meta in &recordings {
            let instr = match self.ctx.root_policy.evaluate(&eval_ctx, meta) {
                Ok(Some(i)) => i,
                Ok(None) => continue,
                Err(e) => {
                    self.record_failure(meta.recording_id, "evaluate_policy", e.to_string());
                    all_ok = false;
                    continue;
                }
            };

            if let Some(ref mut listener) = dry_run_listener {
                if !self.emit_dry_run(meta, &instr, *listener) {
                    all_ok = false;
                }
                continue;
            }

            if !self.apply_instruction(meta, &instr) {
                all_ok = false;
            }
        }
        Ok(all_ok)
    }

    fn emit_dry_run(
        &mut self,
        meta: &RecordingMetadata,
        instr: &RecordingExtentInstruction,
        listener: &mut dyn DryRunListener,
    ) -> bool {
        if instr.purge {
            if meta.is_active() {
                self.record_failure(
                    meta.recording_id,
                    "purge_recording",
                    "cannot purge active recording",
                );
                return false;
            }
            listener.on_action(&DryRunAction {
                recording_id: meta.recording_id,
                kind: DryRunActionKind::PurgeRecording,
                new_start_position: None,
                segment: None,
            });
            return true;
        }
        let target_start_pos = plan_detach_target(meta, instr);
        let to_delete = collect_segments_to_delete(meta, instr, target_start_pos);
        if target_start_pos > meta.start_position {
            let matching_seg = meta
                .segments
                .iter()
                .find(|s| s.segment_base_position == target_start_pos)
                .cloned()
                .or_else(|| {
                    instr
                        .new_start_segment
                        .as_ref()
                        .filter(|s| s.segment_base_position == target_start_pos)
                        .cloned()
                });
            listener.on_action(&DryRunAction {
                recording_id: meta.recording_id,
                kind: DryRunActionKind::DetachSegments,
                new_start_position: Some(target_start_pos),
                segment: matching_seg,
            });
        }
        for seg in &to_delete {
            listener.on_action(&DryRunAction {
                recording_id: meta.recording_id,
                kind: DryRunActionKind::DeleteSegment,
                new_start_position: None,
                segment: Some(seg.clone()),
            });
        }
        true
    }

    fn backup_segments(&mut self, recording_id: i64, segments: &BTreeSet<SegmentFileBoundary>) -> bool {
        for seg in segments {
            let path = self
                .ctx
                .archive_dir
                .join(segment_file_name(recording_id, seg.segment_base_position));
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_file() => {}
                Ok(_) => {
                    self.record_failure(
                        recording_id,
                        "backup_segment",
                        format!("refusing non-regular segment path {}", path.display()),
                    );
                    return false;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.record_failure(recording_id, "backup_segment", e.to_string());
                    return false;
                }
            }
            match self.ctx.backing_up_strategy.backup_segment(recording_id, &path) {
                Ok(BackupOutcome::Done) => {}
                Ok(BackupOutcome::Pending) => {
                    self.record_failure(
                        recording_id,
                        "backup_segment",
                        format!("backup pending for {}", path.display()),
                    );
                    return false;
                }
                Ok(BackupOutcome::Failed) => {
                    self.record_failure(
                        recording_id,
                        "backup_segment",
                        format!("backup failed for {}", path.display()),
                    );
                    return false;
                }
                Err(e) => {
                    self.record_failure(recording_id, "backup_segment", e.to_string());
                    return false;
                }
            }
        }
        true
    }

    fn apply_instruction(
        &mut self,
        meta: &RecordingMetadata,
        instr: &RecordingExtentInstruction,
    ) -> bool {
        if instr.purge {
            if meta.is_active() {
                self.record_failure(
                    meta.recording_id,
                    "purge_recording",
                    "cannot purge active recording",
                );
                return false;
            }
            let all_segments: BTreeSet<SegmentFileBoundary> = meta
                .detached_segments
                .iter()
                .chain(meta.segments.iter())
                .cloned()
                .collect();
            if !self.backup_segments(meta.recording_id, &all_segments) {
                return false;
            }
            let fresh_list = match self.client.list_all_metadata(&self.ctx.archive_dir) {
                Ok(list) => list,
                Err(e) => {
                    self.record_failure(
                        meta.recording_id,
                        "purge_recording",
                        format!("post-backup metadata re-check failed: {e}"),
                    );
                    return false;
                }
            };
            let Some(fresh) = fresh_list
                .into_iter()
                .find(|m| m.recording_id == meta.recording_id)
            else {
                self.record_failure(
                    meta.recording_id,
                    "purge_recording",
                    "recording metadata vanished before purge",
                );
                return false;
            };
            if fresh.is_active() {
                self.record_failure(
                    meta.recording_id,
                    "purge_recording",
                    "recording became active before purge",
                );
                return false;
            }
            let backed_up: BTreeSet<(i64, usize, bool)> = all_segments
                .iter()
                .map(|s| (s.segment_base_position, s.segment_file_length, s.is_complete))
                .collect();
            if fresh
                .detached_segments
                .iter()
                .chain(fresh.segments.iter())
                .any(|s| {
                    !backed_up.contains(&(
                        s.segment_base_position,
                        s.segment_file_length,
                        s.is_complete,
                    ))
                })
            {
                self.record_failure(
                    meta.recording_id,
                    "purge_recording",
                    "concurrent un-backed-up segments appeared before purge",
                );
                return false;
            }
            if let Err(e) = self.client.ensure_connected() {
                self.record_failure(meta.recording_id, "connect", e.to_string());
                return false;
            }
            if let Err(e) = self.client.purge_recording(meta.recording_id) {
                self.record_failure(meta.recording_id, "purge_recording", e.to_string());
                return false;
            }
            return true;
        }

        let target_start_pos = plan_detach_target(meta, instr);
        let needs_detach = target_start_pos > meta.start_position;
        let to_delete = collect_segments_to_delete(meta, instr, target_start_pos);
        let needs_delete = !to_delete.is_empty() || !meta.detached_segments.is_empty();
        if !needs_detach && !needs_delete {
            return true;
        }

        // Back up every segment flagged for deletion, pre-detached on disk, or implicitly detached below target_start_pos BEFORE detaching/deleting.
        let mut to_backup = to_delete;
        for seg in &meta.detached_segments {
            to_backup.insert(seg.clone());
        }
        if needs_detach {
            for seg in &meta.segments {
                if seg.segment_base_position < target_start_pos {
                    to_backup.insert(seg.clone());
                }
            }
        }
        if !self.backup_segments(meta.recording_id, &to_backup) {
            return false;
        }
        if needs_delete {
            let fresh_list = match self.client.list_all_metadata(&self.ctx.archive_dir) {
                Ok(list) => list,
                Err(e) => {
                    self.record_failure(
                        meta.recording_id,
                        "delete_detached_segments",
                        format!("post-backup metadata re-check failed: {e}"),
                    );
                    return false;
                }
            };
            let Some(fresh) = fresh_list
                .into_iter()
                .find(|m| m.recording_id == meta.recording_id)
            else {
                self.record_failure(
                    meta.recording_id,
                    "delete_detached_segments",
                    "recording metadata vanished before delete",
                );
                return false;
            };
            let backed_up: BTreeSet<(i64, usize, bool)> = to_backup
                .iter()
                .map(|s| (s.segment_base_position, s.segment_file_length, s.is_complete))
                .collect();
            let unbacked = fresh
                .detached_segments
                .iter()
                .chain(
                    fresh
                        .segments
                        .iter()
                        .filter(|s| needs_detach && s.segment_base_position < target_start_pos),
                )
                .any(|s| {
                    !backed_up.contains(&(
                        s.segment_base_position,
                        s.segment_file_length,
                        s.is_complete,
                    ))
                });
            if unbacked {
                self.record_failure(
                    meta.recording_id,
                    "delete_detached_segments",
                    "concurrent un-backed-up segments appeared before delete",
                );
                return false;
            }
        }

        if let Err(e) = self.client.ensure_connected() {
            self.record_failure(meta.recording_id, "connect", e.to_string());
            return false;
        }

        if needs_detach {
            if let Err(e) = self
                .client
                .detach_segments(meta.recording_id, target_start_pos)
            {
                self.record_failure(meta.recording_id, "detach_segments", e.to_string());
                return false;
            }
        }

        if needs_delete {
            if let Err(e) = self.client.delete_detached_segments(meta.recording_id) {
                self.record_failure(meta.recording_id, "delete_detached_segments", e.to_string());
                return false;
            }
        }

        true
    }
}

fn plan_detach_target(meta: &RecordingMetadata, instr: &RecordingExtentInstruction) -> i64 {
    let mut target = instr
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
        target = target.max(max_del);
    }

    if meta.max_recorded_position != NULL_POSITION && target > meta.max_recorded_position {
        target = meta.max_recorded_position;
    }

    segment_file_base_position(
        meta.start_position,
        target,
        meta.term_buffer_length.max(1),
        meta.segment_file_length.max(1),
    )
    .max(meta.start_position)
}

fn collect_segments_to_delete(
    meta: &RecordingMetadata,
    instr: &RecordingExtentInstruction,
    target_start_pos: i64,
) -> BTreeSet<SegmentFileBoundary> {
    let mut out = BTreeSet::new();
    for seg in &meta.detached_segments {
        if seg.segment_base_position < target_start_pos {
            out.insert(seg.clone());
        }
    }
    for seg in &instr.delete_segments {
        if seg.segment_base_position < target_start_pos {
            out.insert(seg.clone());
        }
    }
    if !instr.delete_segments.is_empty() || !meta.detached_segments.is_empty() {
        for seg in &meta.segments {
            if seg.segment_base_position < target_start_pos {
                out.insert(seg.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::response_channel_for_control;

    #[test]
    fn arch_05_response_channel_preserves_explicit_ats() {
        let with_false = response_channel_for_control("aeron:udp?endpoint=127.0.0.1:8010|ats=false");
        assert!(with_false.contains("ats=false"), "got {with_false}");
        let with_true = response_channel_for_control("aeron:udp?endpoint=127.0.0.1:8010|ats=true");
        assert!(with_true.contains("ats=true"), "got {with_true}");
    }
}
