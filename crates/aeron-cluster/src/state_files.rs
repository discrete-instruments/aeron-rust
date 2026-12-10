use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_archive::{AeronArchive, NULL_POSITION};
use aeron_common::bitutil::{
    align, semantic_version_compose, semantic_version_major, semantic_version_to_string, NULL_VALUE,
    NULL_VALUE_I64,
};
use aeron_common::clock::EpochClock;
use aeron_common::concurrent::error_log::read_error_log;
use aeron_common::concurrent::{AtomicBuffer, DistinctErrorLog};
use aeron_common::logbuffer::descriptor::PAGE_MIN_SIZE;
use aeron_common::mapped_file::{
    preallocate_zeroed_range, read_exact_at, try_lock_file, write_all_at,
};
use aeron_common::MappedFile;

use crate::codecs::{
    ClusterComponentType, ClusterMarkFileHeader, NodeStateMessageHeader, CONSENSUS_MODULE_SERVICE_ID,
    MARK_SCHEMA_ID, MARK_SCHEMA_VERSION, NODE_STATE_MESSAGE_HEADER_LENGTH, NODE_STATE_SCHEMA_ID,
    NODE_STATE_SCHEMA_VERSION, TEMPLATE_CANDIDATE_TERM, TEMPLATE_NODE_STATE_FOOTER,
    TEMPLATE_NODE_STATE_HEADER,
};
use crate::error::{ClusterError, Result};

pub const CLUSTER_MARK_MAJOR_VERSION: u8 = 0;
pub const CLUSTER_MARK_MINOR_VERSION: u8 = 3;
pub const CLUSTER_MARK_PATCH_VERSION: u8 = 0;
pub const CLUSTER_MARK_SEMANTIC_VERSION: i32 = semantic_version_compose(
    CLUSTER_MARK_MAJOR_VERSION,
    CLUSTER_MARK_MINOR_VERSION,
    CLUSTER_MARK_PATCH_VERSION,
);
pub const CLUSTER_MARK_FILE_NAME: &str = "cluster-mark.dat";
pub const TRANSITION_MARK_FILE_NAME: &str = "transition-mark.dat";
pub const SERVICE_MARK_FILE_PREFIX: &str = "cluster-mark-service-";
pub const CLUSTER_MARK_HEADER_LENGTH: usize = 8 * 1024;
pub const CLUSTER_MARK_VERSION_FAILED: i32 = -1;
pub const DEFAULT_LIVENESS_TIMEOUT_MS: i64 = 10_000;

pub fn service_mark_file_name(service_id: i32) -> String {
    format!("{SERVICE_MARK_FILE_PREFIX}{service_id}.dat")
}

/// Guards a cluster node or service container directory against duplicate processes
/// and hosts the component's `DistinctErrorLog`.
pub struct ClusterMarkFile {
    mapped: MappedFile,
    error_log: DistinctErrorLog,
    error_buffer_offset: usize,
    error_buffer_length: usize,
    closed: bool,
    lock_file: Option<File>,
}

impl ClusterMarkFile {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        path: &Path,
        component_type: ClusterComponentType,
        error_buffer_length: usize,
        liveness_timeout_ms: i64,
        epoch_clock: Arc<dyn EpochClock>,
        archive_stream_id: i32,
        service_stream_id: i32,
        consensus_module_stream_id: i32,
        ingress_stream_id: i32,
        member_id: i32,
        service_id: i32,
        cluster_id: i32,
        aeron_directory: &str,
        control_channel: &str,
        ingress_channel: &str,
        service_name: &str,
    ) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let now_ms = epoch_clock.time();

        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        if !try_lock_file(&lock_file, true)? {
            return Err(ClusterError::Configuration(format!(
                "active cluster component detected at {}",
                path.display()
            )));
        }

        let existing_len = lock_file.metadata()?.len() as usize;
        if existing_len >= ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET + 8 {
            if let Ok(existing) = MappedFile::map_existing(path, true) {
                let buf = unsafe { existing.as_atomic_buffer() };
                if buf.len() >= ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET + 8 {
                    let version = buf.get_int_volatile(ClusterMarkFileHeader::VERSION_OFFSET);
                    if version != CLUSTER_MARK_VERSION_FAILED {
                        let ts = buf.get_long_volatile(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET);
                        if ts != NULL_VALUE_I64 && now_ms.saturating_sub(ts) <= liveness_timeout_ms
                        {
                            return Err(ClusterError::Configuration(format!(
                                "active cluster component detected at {}",
                                path.display()
                            )));
                        }
                    }
                }
            }
        }

        let aligned_err_len = align(error_buffer_length.max(PAGE_MIN_SIZE), PAGE_MIN_SIZE);
        let total_len = CLUSTER_MARK_HEADER_LENGTH + aligned_err_len;
        if existing_len > total_len {
            lock_file.set_len(total_len as u64)?;
        }
        preallocate_zeroed_range(&lock_file, 0, total_len as u64)?;
        let mapped = MappedFile::map_existing(path, false)?;
        let buf = unsafe { mapped.as_atomic_buffer() };

        let header = ClusterMarkFileHeader {
            version: 0,
            component_type,
            activity_timestamp: now_ms,
            start_timestamp: now_ms,
            pid: std::process::id() as i64,
            candidate_term_id: NULL_VALUE_I64,
            archive_stream_id,
            service_stream_id,
            consensus_module_stream_id,
            ingress_stream_id,
            member_id,
            service_id,
            header_length: CLUSTER_MARK_HEADER_LENGTH as i32,
            error_buffer_length: aligned_err_len as i32,
            cluster_id,
            aeron_directory: aeron_directory.to_string(),
            control_channel: control_channel.to_string(),
            ingress_channel: ingress_channel.to_string(),
            service_name: service_name.to_string(),
            authenticator: String::new(),
            services_cluster_dir: path
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        let mut encoded = Vec::with_capacity(512);
        header.encode(&mut encoded);
        if encoded.len() > CLUSTER_MARK_HEADER_LENGTH {
            return Err(ClusterError::Configuration(
                "cluster mark file header exceeds 8192 bytes".into(),
            ));
        }
        buf.put_bytes(0, &encoded);

        let err_buf = buf.sub_buffer(CLUSTER_MARK_HEADER_LENGTH, aligned_err_len);
        let error_log = DistinctErrorLog::new(err_buf, epoch_clock);

        Ok(Self {
            mapped,
            error_log,
            error_buffer_offset: CLUSTER_MARK_HEADER_LENGTH,
            error_buffer_length: aligned_err_len,
            closed: false,
            lock_file: Some(lock_file),
        })
    }

    pub fn signal_ready(&self, now_ms: i64) {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        buf.put_long_release(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, now_ms);
        buf.put_int_release(
            ClusterMarkFileHeader::VERSION_OFFSET,
            CLUSTER_MARK_SEMANTIC_VERSION,
        );
    }

    pub fn signal_failed(&self) {
        unsafe { self.mapped.as_atomic_buffer() }.put_int_release(
            ClusterMarkFileHeader::VERSION_OFFSET,
            CLUSTER_MARK_VERSION_FAILED,
        );
    }

    #[inline]
    pub fn update_activity_timestamp(&self, now_ms: i64) {
        unsafe { self.mapped.as_atomic_buffer() }
            .put_long_release(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, now_ms);
    }

    #[inline]
    pub fn update_candidate_term_id(&self, term_id: i64) {
        unsafe { self.mapped.as_atomic_buffer() }
            .put_long_release(ClusterMarkFileHeader::CANDIDATE_TERM_ID_OFFSET, term_id);
    }

    #[inline]
    pub fn error_log(&self) -> &DistinctErrorLog {
        &self.error_log
    }

    #[inline]
    pub fn error_buffer(&self) -> AtomicBuffer {
        unsafe { self.mapped.as_atomic_buffer() }
            .sub_buffer(self.error_buffer_offset, self.error_buffer_length)
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe { self.mapped.as_atomic_buffer() }
                .put_long_release(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, NULL_VALUE_I64);
            self.lock_file = None;
        }
    }
}

impl Drop for ClusterMarkFile {
    fn drop(&mut self) {
        self.close();
    }
}

/// Read-only inspection view over an existing `cluster-mark*.dat` file.
pub struct ClusterMarkFileReader {
    mapped: MappedFile,
    header: ClusterMarkFileHeader,
}

impl ClusterMarkFileReader {
    pub fn open(path: &Path) -> Result<Self> {
        let mapped = MappedFile::map_existing(path, true)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        let version = if buf.len() >= ClusterMarkFileHeader::VERSION_OFFSET + 4 {
            buf.get_int_volatile(ClusterMarkFileHeader::VERSION_OFFSET)
        } else {
            0
        };
        let copy_len = buf.len().min(CLUSTER_MARK_HEADER_LENGTH);
        let mut copy = vec![0u8; copy_len];
        buf.get_bytes_relaxed(0, &mut copy);
        let mut header = ClusterMarkFileHeader::decode(&copy)?;
        header.version = version;
        if buf.len() >= ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET + 8 {
            header.activity_timestamp =
                buf.get_long_volatile(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET);
        }
        if buf.len() >= ClusterMarkFileHeader::CANDIDATE_TERM_ID_OFFSET + 8 {
            header.candidate_term_id =
                buf.get_long_volatile(ClusterMarkFileHeader::CANDIDATE_TERM_ID_OFFSET);
        }
        if header.version != CLUSTER_MARK_VERSION_FAILED
            && header.version != 0
            && semantic_version_major(header.version) != CLUSTER_MARK_MAJOR_VERSION
        {
            return Err(ClusterError::Configuration(format!(
                "incompatible cluster mark version={}",
                semantic_version_to_string(header.version)
            )));
        }
        Ok(Self { mapped, header })
    }

    pub fn header(&self) -> &ClusterMarkFileHeader {
        &self.header
    }

    pub fn activity_timestamp(&self) -> i64 {
        unsafe { self.mapped.as_atomic_buffer() }
            .get_long_volatile(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET)
    }

    pub fn is_active(&self, now_ms: i64, liveness_timeout_ms: i64) -> bool {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        let ver = buf.get_int_volatile(ClusterMarkFileHeader::VERSION_OFFSET);
        if ver == 0 || ver == CLUSTER_MARK_VERSION_FAILED {
            return false;
        }
        let ts = buf.get_long_volatile(ClusterMarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET);
        ts != NULL_VALUE_I64 && now_ms.saturating_sub(ts) <= liveness_timeout_ms
    }

    pub fn read_errors(&self, since_timestamp: i64) -> Vec<(i32, i64, i64, String)> {
        let mut out = Vec::new();
        let hdr_len = (self.header.header_length as usize).max(CLUSTER_MARK_HEADER_LENGTH);
        let err_len = (self.header.error_buffer_length as usize).min(self.mapped.len().saturating_sub(hdr_len));
        if err_len > 0 {
            let err_buf = unsafe { self.mapped.as_atomic_buffer() }.sub_buffer(hdr_len, err_len);
            read_error_log(err_buf, since_timestamp, |count, first_ts, last_ts, msg| {
                out.push((count, first_ts, last_ts, msg.to_string()));
            });
        }
        let _ = (MARK_SCHEMA_ID, MARK_SCHEMA_VERSION);
        out
    }
}

// =========================================================================
// NodeStateFile (`node-state.dat`)
// =========================================================================

pub const NODE_STATE_FILE_NAME: &str = "node-state.dat";
const NODE_STATE_DEFAULT_LENGTH: usize = 1 << 20;
const NODE_STATE_HEADER_OFFSET: usize = 0;
const NODE_STATE_HEADER_BLOCK_LENGTH: usize = 8;
const CANDIDATE_TERM_FRAME_OFFSET: usize = 8;
const CANDIDATE_TERM_BLOCK_LENGTH: u16 = 24;
const CANDIDATE_TERM_BODY_OFFSET: usize =
    CANDIDATE_TERM_FRAME_OFFSET + NODE_STATE_MESSAGE_HEADER_LENGTH; // 24
const NODE_STATE_FOOTER_OFFSET: usize = CANDIDATE_TERM_BODY_OFFSET + 24; // 48

/// Memory-mapped persistent node state tracking durable `candidateTermId` across restarts.
pub struct NodeStateFile {
    mapped: MappedFile,
    file_sync_level: i32,
}

impl NodeStateFile {
    pub fn open(cluster_dir: &Path, create_new: bool, file_sync_level: i32) -> Result<Self> {
        std::fs::create_dir_all(cluster_dir)?;
        let path = cluster_dir.join(NODE_STATE_FILE_NAME);
        let existed = path.exists();
        if !existed && !create_new {
            return Err(ClusterError::Configuration(format!(
                "NodeStateFile does not exist at {}",
                path.display()
            )));
        }

        let mapped = if existed {
            MappedFile::map_existing(&path, false)?
        } else {
            MappedFile::create_new(&path, NODE_STATE_DEFAULT_LENGTH, false, false)?
        };

        let nsf = Self {
            mapped,
            file_sync_level,
        };

        if !existed {
            nsf.initialize_on_creation()?;
        } else {
            nsf.validate_existing()?;
        }

        Ok(nsf)
    }

    pub fn open_read_only(cluster_dir: &Path) -> Result<NodeStateFileReader> {
        NodeStateFileReader::open(cluster_dir)
    }

    fn initialize_on_creation(&self) -> Result<()> {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        buf.put_int(NODE_STATE_HEADER_OFFSET, CLUSTER_MARK_SEMANTIC_VERSION);
        buf.put_int(NODE_STATE_HEADER_OFFSET + 4, 0);

        let mut ct_hdr = [0u8; NODE_STATE_MESSAGE_HEADER_LENGTH];
        NodeStateMessageHeader {
            block_length: CANDIDATE_TERM_BLOCK_LENGTH,
            template_id: TEMPLATE_CANDIDATE_TERM,
            schema_id: NODE_STATE_SCHEMA_ID,
            version: NODE_STATE_SCHEMA_VERSION,
            frame_length: (NODE_STATE_MESSAGE_HEADER_LENGTH + CANDIDATE_TERM_BLOCK_LENGTH as usize)
                as i32,
            padding: 0,
        }
        .encode_into(&mut ct_hdr);
        buf.put_bytes(CANDIDATE_TERM_FRAME_OFFSET, &ct_hdr);

        buf.put_long_release(CANDIDATE_TERM_BODY_OFFSET, NULL_VALUE_I64);
        buf.put_long_release(CANDIDATE_TERM_BODY_OFFSET + 8, NULL_VALUE_I64);
        buf.put_long_release(CANDIDATE_TERM_BODY_OFFSET + 16, NULL_VALUE_I64);

        let mut ft_hdr = [0u8; NODE_STATE_MESSAGE_HEADER_LENGTH];
        NodeStateMessageHeader {
            block_length: 0,
            template_id: TEMPLATE_NODE_STATE_FOOTER,
            schema_id: NODE_STATE_SCHEMA_ID,
            version: NODE_STATE_SCHEMA_VERSION,
            frame_length: NODE_STATE_MESSAGE_HEADER_LENGTH as i32,
            padding: 0,
        }
        .encode_into(&mut ft_hdr);
        buf.put_bytes(NODE_STATE_FOOTER_OFFSET, &ft_hdr);

        self.sync_if_configured()
    }

    fn validate_existing(&self) -> Result<()> {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        if buf.len() < NODE_STATE_FOOTER_OFFSET + NODE_STATE_MESSAGE_HEADER_LENGTH {
            return Err(ClusterError::Codec("truncated node-state.dat".into()));
        }
        let ver = buf.get_int_volatile(NODE_STATE_HEADER_OFFSET);
        if semantic_version_major(ver) != CLUSTER_MARK_MAJOR_VERSION {
            return Err(ClusterError::Configuration(format!(
                "incompatible node-state version={}",
                semantic_version_to_string(ver)
            )));
        }
        let _ = (
            NODE_STATE_HEADER_BLOCK_LENGTH,
            TEMPLATE_NODE_STATE_HEADER,
        );
        let mut hdr_bytes = [0u8; NODE_STATE_MESSAGE_HEADER_LENGTH];
        buf.get_bytes_relaxed(CANDIDATE_TERM_FRAME_OFFSET, &mut hdr_bytes);
        let hdr = NodeStateMessageHeader::decode(&hdr_bytes)?;
        if hdr.template_id != TEMPLATE_CANDIDATE_TERM || hdr.schema_id != NODE_STATE_SCHEMA_ID {
            return Err(ClusterError::Codec(
                "corrupt candidateTerm header in node-state.dat".into(),
            ));
        }
        Ok(())
    }

    fn sync_if_configured(&self) -> Result<()> {
        if self.file_sync_level > 0 {
            self.mapped.sync_range(self.mapped.len())?;
        }
        Ok(())
    }

    #[inline]
    pub fn candidate_term_id(&self) -> i64 {
        unsafe { self.mapped.as_atomic_buffer() }
            .get_long_volatile(CANDIDATE_TERM_BODY_OFFSET)
    }

    #[inline]
    pub fn candidate_term_timestamp(&self) -> i64 {
        unsafe { self.mapped.as_atomic_buffer() }
            .get_long_volatile(CANDIDATE_TERM_BODY_OFFSET + 8)
    }

    #[inline]
    pub fn candidate_term_log_position(&self) -> i64 {
        unsafe { self.mapped.as_atomic_buffer() }
            .get_long_volatile(CANDIDATE_TERM_BODY_OFFSET + 16)
    }

    pub fn update_candidate_term_id(
        &self,
        candidate_term_id: i64,
        log_position: i64,
        timestamp_ms: i64,
    ) -> Result<()> {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        buf.put_long(CANDIDATE_TERM_BODY_OFFSET + 16, log_position);
        buf.put_long(CANDIDATE_TERM_BODY_OFFSET + 8, timestamp_ms);
        buf.put_long_release(CANDIDATE_TERM_BODY_OFFSET, candidate_term_id);
        self.sync_if_configured()
    }

    pub fn propose_max_candidate_term_id(
        &self,
        candidate_term_id: i64,
        log_position: i64,
        timestamp_ms: i64,
    ) -> Result<i64> {
        let existing = self.candidate_term_id();
        if candidate_term_id > existing {
            self.update_candidate_term_id(candidate_term_id, log_position, timestamp_ms)?;
            Ok(candidate_term_id)
        } else {
            Ok(existing)
        }
    }
}

/// Read-only view of persistent `node-state.dat`.
pub struct NodeStateFileReader {
    inner: NodeStateFile,
}

impl NodeStateFileReader {
    pub fn open(cluster_dir: &Path) -> Result<Self> {
        let path = cluster_dir.join(NODE_STATE_FILE_NAME);
        let mapped = MappedFile::map_existing(&path, true)?;
        let inner = NodeStateFile {
            mapped,
            file_sync_level: 0,
        };
        inner.validate_existing()?;
        Ok(Self { inner })
    }

    #[inline]
    pub fn candidate_term_id(&self) -> i64 {
        self.inner.candidate_term_id()
    }

    #[inline]
    pub fn candidate_term_timestamp(&self) -> i64 {
        self.inner.candidate_term_timestamp()
    }

    #[inline]
    pub fn candidate_term_log_position(&self) -> i64 {
        self.inner.candidate_term_log_position()
    }
}

// =========================================================================
// RecordingLog (`recording.log`)
// =========================================================================

pub const RECORDING_LOG_FILE_NAME: &str = "recording.log";
pub const ENTRY_TYPE_TERM: i32 = 0;
pub const ENTRY_TYPE_SNAPSHOT: i32 = 1;
pub const ENTRY_TYPE_STANDBY_SNAPSHOT: i32 = 2;
pub const ENTRY_TYPE_INVALID_FLAG: i32 = 1i32 << 31;

const RECORDING_ID_OFFSET: usize = 0;
const LEADERSHIP_TERM_ID_OFFSET: usize = 8;
const TERM_BASE_LOG_POSITION_OFFSET: usize = 16;
const LOG_POSITION_OFFSET: usize = 24;
const TIMESTAMP_OFFSET: usize = 32;
const SERVICE_ID_OFFSET: usize = 40;
const ENTRY_TYPE_OFFSET: usize = 44;
const ENDPOINT_LENGTH_OFFSET: usize = 48;
const ENDPOINT_BYTES_OFFSET: usize = 52;
const RECORD_ALIGNMENT: usize = 64;
const MAX_ENTRY_LENGTH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingLogEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub service_id: i32,
    pub entry_type: i32,
    pub entry_index: usize,
    pub is_valid: bool,
    pub archive_endpoint: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub service_id: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub start_position: i64,
    pub stop_position: i64,
    pub initial_term_id: i32,
    pub term_buffer_length: i32,
    pub mtu_length: i32,
    pub session_id: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub last_leadership_term_id: i64,
    pub last_term_base_log_position: i64,
    pub appended_log_position: i64,
    pub committed_log_position: i64,
    pub snapshots: Vec<SnapshotEntry>,
    pub log: Option<LogEntry>,
}

/// Persistent binary log tracking Raft term recordings and snapshots across restarts.
pub struct RecordingLog {
    path: PathBuf,
    file: File,
    file_sync_level: i32,
    next_write_offset: u64,
    entries: Vec<RecordingLogEntry>,
    term_index: HashMap<i64, usize>,
}

impl RecordingLog {
    pub fn open(cluster_dir: &Path, create_new: bool, file_sync_level: i32) -> Result<Self> {
        let path = cluster_dir.join(RECORDING_LOG_FILE_NAME);
        let existed = path.exists();
        if !existed && !create_new {
            return Err(ClusterError::Configuration(format!(
                "recording.log does not exist at {}",
                path.display()
            )));
        }
        std::fs::create_dir_all(cluster_dir)?;

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;

        let mut log = Self {
            path,
            file,
            file_sync_level,
            next_write_offset: 0,
            entries: Vec::new(),
            term_index: HashMap::new(),
        };

        log.reload()?;
        let file_len = log.file.metadata()?.len();
        if log.next_write_offset < file_len {
            log.file.set_len(log.next_write_offset)?;
            log.sync_file()?;
        }
        Ok(log)
    }

    /// Opens an existing `recording.log` in strict read-only mode without creating or modifying it.
    pub fn open_read_only(cluster_dir: &Path) -> Result<Self> {
        let path = cluster_dir.join(RECORDING_LOG_FILE_NAME);
        if !path.exists() {
            return Err(ClusterError::Configuration(format!(
                "recording.log does not exist at {}",
                path.display()
            )));
        }
        let file = OpenOptions::new().read(true).open(&path)?;
        let mut log = Self {
            path,
            file,
            file_sync_level: 0,
            next_write_offset: 0,
            entries: Vec::new(),
            term_index: HashMap::new(),
        };
        log.reload()?;
        Ok(log)
    }

    /// Moves `recording.log` aside (e.g. for `reset-standby`).
    pub fn reset_by_renaming(cluster_dir: &Path) -> Result<Option<PathBuf>> {
        let path = cluster_dir.join(RECORDING_LOG_FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let backup = cluster_dir.join(format!("{RECORDING_LOG_FILE_NAME}.reset-{ts}"));
        std::fs::rename(&path, &backup)?;
        Ok(Some(backup))
    }

    pub fn reload(&mut self) -> Result<()> {
        self.entries.clear();
        self.term_index.clear();
        let file_len = self.file.metadata()?.len();
        let mut off = 0u64;
        let mut buf = vec![0u8; MAX_ENTRY_LENGTH];

        while off + RECORD_ALIGNMENT as u64 <= file_len {
            read_exact_at(&self.file, &mut buf[..RECORD_ALIGNMENT], off)?;

            let raw_type = i32::from_le_bytes(buf[ENTRY_TYPE_OFFSET..ENTRY_TYPE_OFFSET + 4].try_into().unwrap());
            let is_valid = (raw_type & ENTRY_TYPE_INVALID_FLAG) == 0;
            let entry_type = raw_type & !ENTRY_TYPE_INVALID_FLAG;
            let (rec_len, ep_len) = if entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT {
                let endpoint_len = i32::from_le_bytes(
                    buf[ENDPOINT_LENGTH_OFFSET..ENDPOINT_LENGTH_OFFSET + 4]
                        .try_into()
                        .unwrap(),
                );
                if endpoint_len < 0
                    || ENDPOINT_BYTES_OFFSET + endpoint_len as usize > MAX_ENTRY_LENGTH
                {
                    return Err(ClusterError::Codec(format!(
                        "corrupt recording.log entry endpoint_len={endpoint_len} at offset={off}"
                    )));
                }
                let ep_len = endpoint_len as usize;
                (
                    align(ENDPOINT_BYTES_OFFSET + ep_len, RECORD_ALIGNMENT),
                    ep_len,
                )
            } else {
                (RECORD_ALIGNMENT, 0)
            };
            if off + rec_len as u64 > file_len {
                break;
            }
            let mut archive_endpoint = String::new();
            if ep_len > 0 {
                if rec_len > RECORD_ALIGNMENT {
                    read_exact_at(
                        &self.file,
                        &mut buf[RECORD_ALIGNMENT..rec_len],
                        off + RECORD_ALIGNMENT as u64,
                    )?;
                }
                archive_endpoint = String::from_utf8(
                    buf[ENDPOINT_BYTES_OFFSET..ENDPOINT_BYTES_OFFSET + ep_len].to_vec(),
                )
                .map_err(|e| ClusterError::Codec(format!("invalid endpoint utf8: {e}")))?;
            }

            if entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT && archive_endpoint.trim().is_empty() {
                return Err(ClusterError::Codec(format!(
                    "ENTRY_TYPE_STANDBY_SNAPSHOT at offset={off} missing archiveEndpoint"
                )));
            }
            let leadership_term_id = i64::from_le_bytes(
                buf[LEADERSHIP_TERM_ID_OFFSET..LEADERSHIP_TERM_ID_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            );
            let entry_index = self.entries.len();
            let entry = RecordingLogEntry {
                recording_id: i64::from_le_bytes(
                    buf[RECORDING_ID_OFFSET..RECORDING_ID_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                ),
                leadership_term_id,
                term_base_log_position: i64::from_le_bytes(
                    buf[TERM_BASE_LOG_POSITION_OFFSET..TERM_BASE_LOG_POSITION_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                ),
                log_position: i64::from_le_bytes(
                    buf[LOG_POSITION_OFFSET..LOG_POSITION_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                ),
                timestamp: i64::from_le_bytes(
                    buf[TIMESTAMP_OFFSET..TIMESTAMP_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                ),
                service_id: i32::from_le_bytes(
                    buf[SERVICE_ID_OFFSET..SERVICE_ID_OFFSET + 4]
                        .try_into()
                        .unwrap(),
                ),
                entry_type,
                entry_index,
                is_valid,
                archive_endpoint,
                file_offset: off,
            };

            if is_valid && entry_type == ENTRY_TYPE_TERM {
                self.term_index.insert(leadership_term_id, entry_index);
            }
            self.entries.push(entry);
            off += rec_len as u64;
        }
        self.next_write_offset = off;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[RecordingLogEntry] {
        &self.entries
    }

    fn sync_file(&self) -> Result<()> {
        if self.file_sync_level > 1 {
            self.file.sync_all()?;
        } else if self.file_sync_level > 0 {
            self.file.sync_data()?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_raw(
        &mut self,
        entry_type: i32,
        recording_id: i64,
        leadership_term_id: i64,
        term_base_log_position: i64,
        log_position: i64,
        timestamp: i64,
        service_id: i32,
        archive_endpoint: &str,
    ) -> Result<usize> {
        let ep_bytes = archive_endpoint.as_bytes();
        let rec_len = align(ENDPOINT_BYTES_OFFSET + ep_bytes.len(), RECORD_ALIGNMENT);
        if rec_len > MAX_ENTRY_LENGTH {
            return Err(ClusterError::Configuration(
                "recording.log endpoint exceeds max entry length".into(),
            ));
        }

        let mut buf = vec![0u8; rec_len];
        buf[RECORDING_ID_OFFSET..RECORDING_ID_OFFSET + 8]
            .copy_from_slice(&recording_id.to_le_bytes());
        buf[LEADERSHIP_TERM_ID_OFFSET..LEADERSHIP_TERM_ID_OFFSET + 8]
            .copy_from_slice(&leadership_term_id.to_le_bytes());
        buf[TERM_BASE_LOG_POSITION_OFFSET..TERM_BASE_LOG_POSITION_OFFSET + 8]
            .copy_from_slice(&term_base_log_position.to_le_bytes());
        buf[LOG_POSITION_OFFSET..LOG_POSITION_OFFSET + 8]
            .copy_from_slice(&log_position.to_le_bytes());
        buf[TIMESTAMP_OFFSET..TIMESTAMP_OFFSET + 8].copy_from_slice(&timestamp.to_le_bytes());
        buf[SERVICE_ID_OFFSET..SERVICE_ID_OFFSET + 4].copy_from_slice(&service_id.to_le_bytes());
        buf[ENTRY_TYPE_OFFSET..ENTRY_TYPE_OFFSET + 4].copy_from_slice(&entry_type.to_le_bytes());
        buf[ENDPOINT_LENGTH_OFFSET..ENDPOINT_LENGTH_OFFSET + 4]
            .copy_from_slice(&(ep_bytes.len() as i32).to_le_bytes());
        if !ep_bytes.is_empty() {
            buf[ENDPOINT_BYTES_OFFSET..ENDPOINT_BYTES_OFFSET + ep_bytes.len()]
                .copy_from_slice(ep_bytes);
        }

        let off = self.next_write_offset;
        write_all_at(&self.file, &buf, off)?;
        self.sync_file()?;

        let idx = self.entries.len();
        self.entries.push(RecordingLogEntry {
            recording_id,
            leadership_term_id,
            term_base_log_position,
            log_position,
            timestamp,
            service_id,
            entry_type,
            entry_index: idx,
            is_valid: true,
            archive_endpoint: archive_endpoint.to_string(),
            file_offset: off,
        });
        if entry_type == ENTRY_TYPE_TERM {
            self.term_index.insert(leadership_term_id, idx);
        }
        self.next_write_offset = off + rec_len as u64;
        Ok(idx)
    }

    pub fn append_term(
        &mut self,
        recording_id: i64,
        leadership_term_id: i64,
        term_base_log_position: i64,
        timestamp: i64,
    ) -> Result<usize> {
        self.append_raw(
            ENTRY_TYPE_TERM,
            recording_id,
            leadership_term_id,
            term_base_log_position,
            NULL_POSITION,
            timestamp,
            NULL_VALUE,
            "",
        )
    }

    pub fn append_snapshot(
        &mut self,
        recording_id: i64,
        leadership_term_id: i64,
        term_base_log_position: i64,
        log_position: i64,
        timestamp: i64,
        service_id: i32,
    ) -> Result<usize> {
        self.append_raw(
            ENTRY_TYPE_SNAPSHOT,
            recording_id,
            leadership_term_id,
            term_base_log_position,
            log_position,
            timestamp,
            service_id,
            "",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_standby_snapshot(
        &mut self,
        recording_id: i64,
        leadership_term_id: i64,
        term_base_log_position: i64,
        log_position: i64,
        timestamp: i64,
        service_id: i32,
        archive_endpoint: &str,
    ) -> Result<usize> {
        if archive_endpoint.trim().is_empty() {
            return Err(ClusterError::Configuration(
                "ENTRY_TYPE_STANDBY_SNAPSHOT requires a non-empty archiveEndpoint".into(),
            ));
        }
        self.append_raw(
            ENTRY_TYPE_STANDBY_SNAPSHOT,
            recording_id,
            leadership_term_id,
            term_base_log_position,
            log_position,
            timestamp,
            service_id,
            archive_endpoint,
        )
    }

    pub fn commit_log_position(&mut self, leadership_term_id: i64, log_position: i64) -> Result<()> {
        let Some(&idx) = self.term_index.get(&leadership_term_id) else {
            return Err(ClusterError::InvalidState(format!(
                "unknown leadershipTermId={leadership_term_id} in recording.log"
            )));
        };
        if self.entries[idx].log_position != log_position {
            write_all_at(
                &self.file,
                &log_position.to_le_bytes(),
                self.entries[idx].file_offset + LOG_POSITION_OFFSET as u64,
            )?;
            self.sync_file()?;
            self.entries[idx].log_position = log_position;
        }
        Ok(())
    }

    pub fn commit_leadership_term_timestamp(
        &mut self,
        leadership_term_id: i64,
        timestamp: i64,
    ) -> Result<()> {
        let Some(&idx) = self.term_index.get(&leadership_term_id) else {
            return Ok(());
        };
        if self.entries[idx].timestamp != timestamp {
            write_all_at(
                &self.file,
                &timestamp.to_le_bytes(),
                self.entries[idx].file_offset + TIMESTAMP_OFFSET as u64,
            )?;
            self.sync_file()?;
            self.entries[idx].timestamp = timestamp;
        }
        Ok(())
    }

    pub fn invalidate_entry(&mut self, entry_index: usize) -> Result<()> {
        let (file_offset, entry_type, term_id) = {
            let Some(e) = self.entries.get_mut(entry_index) else {
                return Ok(());
            };
            e.is_valid = false;
            (e.file_offset, e.entry_type, e.leadership_term_id)
        };
        let flagged = entry_type | ENTRY_TYPE_INVALID_FLAG;
        write_all_at(
            &self.file,
            &flagged.to_le_bytes(),
            file_offset + ENTRY_TYPE_OFFSET as u64,
        )?;
        self.sync_file()?;
        if entry_type == ENTRY_TYPE_TERM {
            self.term_index.remove(&term_id);
        }
        Ok(())
    }

    pub fn find_term_entry(&self, leadership_term_id: i64) -> Option<&RecordingLogEntry> {
        self.term_index
            .get(&leadership_term_id)
            .and_then(|&idx| self.entries.get(idx))
            .filter(|e| e.is_valid)
    }

    pub fn find_last_term(&self) -> Option<&RecordingLogEntry> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.is_valid && e.entry_type == ENTRY_TYPE_TERM)
    }

    pub fn get_latest_snapshot(&self, service_id: i32) -> Option<SnapshotEntry> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.is_valid && e.entry_type == ENTRY_TYPE_SNAPSHOT && e.service_id == service_id)
            .map(|e| SnapshotEntry {
                recording_id: e.recording_id,
                leadership_term_id: e.leadership_term_id,
                term_base_log_position: e.term_base_log_position,
                log_position: e.log_position,
                timestamp: e.timestamp,
                service_id: e.service_id,
            })
    }

    pub fn latest_snapshots(&self, service_count: usize) -> Vec<SnapshotEntry> {
        let Some(cm_snap) = self.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID) else {
            return Vec::new();
        };
        let mut out = vec![cm_snap];
        for svc_id in 0..service_count as i32 {
            if let Some(svc_snap) = self
                .entries
                .iter()
                .rev()
                .find(|e| {
                    e.is_valid
                        && e.entry_type == ENTRY_TYPE_SNAPSHOT
                        && e.service_id == svc_id
                        && e.leadership_term_id == cm_snap.leadership_term_id
                        && e.log_position == cm_snap.log_position
                })
                .map(|e| SnapshotEntry {
                    recording_id: e.recording_id,
                    leadership_term_id: e.leadership_term_id,
                    term_base_log_position: e.term_base_log_position,
                    log_position: e.log_position,
                    timestamp: e.timestamp,
                    service_id: e.service_id,
                })
            {
                out.push(svc_snap);
            }
        }
        out
    }

    pub fn valid_snapshots(&self, include_standby: bool) -> Vec<&RecordingLogEntry> {
        self.entries
            .iter()
            .filter(|e| {
                e.is_valid
                    && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                        || (include_standby && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT))
            })
            .collect()
    }

    pub fn latest_standby_snapshots(&self, service_count: usize) -> Vec<RecordingLogEntry> {
        let Some(cm_snap) = self
            .entries
            .iter()
            .rev()
            .find(|e| {
                e.is_valid
                    && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT
                    && e.service_id == CONSENSUS_MODULE_SERVICE_ID
            })
            .cloned()
        else {
            return Vec::new();
        };
        let mut out = vec![cm_snap.clone()];
        for svc_id in 0..service_count as i32 {
            if let Some(svc_snap) = self
                .entries
                .iter()
                .rev()
                .find(|e| {
                    e.is_valid
                        && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT
                        && e.service_id == svc_id
                        && e.leadership_term_id == cm_snap.leadership_term_id
                        && e.log_position == cm_snap.log_position
                })
                .cloned()
            {
                out.push(svc_snap);
            }
        }
        out
    }

    /// Walks valid `ENTRY_TYPE_STANDBY_SNAPSHOT` generations newest-first (keyed by CM `-1` anchor).
    pub fn standby_snapshot_generations(&self, service_count: usize) -> Vec<Vec<RecordingLogEntry>> {
        let mut seen_generations = std::collections::HashSet::new();
        let mut generations = Vec::new();
        for cm_snap in self.entries.iter().rev().filter(|e| {
            e.is_valid
                && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT
                && e.service_id == CONSENSUS_MODULE_SERVICE_ID
        }) {
            if !seen_generations.insert((cm_snap.leadership_term_id, cm_snap.log_position)) {
                continue;
            }
            let mut generation = vec![cm_snap.clone()];
            for svc_id in 0..service_count as i32 {
                if let Some(svc_snap) = self
                    .entries
                    .iter()
                    .rev()
                    .find(|e| {
                        e.is_valid
                            && e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT
                            && e.service_id == svc_id
                            && e.leadership_term_id == cm_snap.leadership_term_id
                            && e.log_position == cm_snap.log_position
                    })
                    .cloned()
                {
                    generation.push(svc_snap);
                }
            }
            generations.push(generation);
        }
        generations
    }

    /// Returns `true` when `entries` contains CM `-1` and every service `0..service_count`.
    pub fn is_complete_snapshot_set(entries: &[RecordingLogEntry], service_count: usize) -> bool {
        entries
            .iter()
            .any(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
            && (0..service_count as i32).all(|sid| entries.iter().any(|e| e.service_id == sid))
    }

    pub fn create_recovery_plan(
        &self,
        archive: &mut AeronArchive,
        service_count: usize,
    ) -> Result<RecoveryPlan> {
        let snapshots = self.latest_snapshots(service_count);
        let cm_snap = snapshots
            .iter()
            .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
            .copied();

        let last_term = self.find_last_term().cloned();
        let mut log_entry = None;

        if let Some(ref term) = last_term {
            let collides_with_snapshot = snapshots.iter().any(|s| s.recording_id == term.recording_id)
                || self.entries.iter().any(|e| {
                    e.is_valid
                        && e.entry_type == ENTRY_TYPE_SNAPSHOT
                        && e.entry_index > term.entry_index
                        && e.recording_id == term.recording_id
                });
            if !collides_with_snapshot {
                if let Some(desc) = archive.list_recording(term.recording_id)? {
                    let stop_pos = if desc.stop_position != NULL_POSITION {
                        desc.stop_position
                    } else {
                        archive.get_max_recorded_position(term.recording_id)?
                    };
                    log_entry = Some(LogEntry {
                        recording_id: term.recording_id,
                        leadership_term_id: term.leadership_term_id,
                        term_base_log_position: term.term_base_log_position,
                        log_position: term.log_position,
                        start_position: desc.start_position,
                        stop_position: stop_pos.max(desc.start_position),
                        initial_term_id: desc.initial_term_id,
                        term_buffer_length: desc.term_buffer_length,
                        mtu_length: desc.mtu_length,
                        session_id: desc.session_id,
                    });
                }
            }
        }

        let snap_pos = cm_snap.map(|s| s.log_position).unwrap_or(0);
        let appended_log_position = if let Some(ref log) = log_entry {
            let recorded_len = (log.stop_position - log.start_position).max(0);
            self.compute_appended_log_position(
                log.recording_id,
                log.term_base_log_position,
                recorded_len,
                snap_pos,
            )
            .max(log.stop_position)
        } else {
            snap_pos
        };
        let committed_log_position = if let Some(ref term) = last_term {
            if term.log_position != NULL_POSITION {
                term.log_position.max(snap_pos).min(appended_log_position)
            } else {
                snap_pos
            }
        } else {
            snap_pos
        };

        let use_snap_term = cm_snap.is_some_and(|s| {
            last_term
                .as_ref()
                .is_none_or(|t| s.leadership_term_id > t.leadership_term_id)
        });
        let (last_leadership_term_id, last_term_base_log_position) = if use_snap_term {
            let s = cm_snap.unwrap();
            (s.leadership_term_id, s.term_base_log_position)
        } else if let Some(ref t) = last_term {
            (t.leadership_term_id, t.term_base_log_position)
        } else {
            (NULL_VALUE_I64, 0)
        };

        Ok(RecoveryPlan {
            last_leadership_term_id,
            last_term_base_log_position,
            appended_log_position,
            committed_log_position,
            snapshots,
            log: log_entry,
        })
    }

    /// Computes total cluster appended log position from an archive `stop_position` on
    /// `recording_id` without double-counting across extended leadership terms.
    pub fn compute_appended_log_position(
        &self,
        recording_id: i64,
        term_base_log_position: i64,
        stop_position: i64,
        snap_pos: i64,
    ) -> i64 {
        let rec_origin_base = self
            .entries
            .iter()
            .filter(|e| {
                e.is_valid && e.entry_type == ENTRY_TYPE_TERM && e.recording_id == recording_id
            })
            .map(|e| e.term_base_log_position)
            .min()
            .unwrap_or(term_base_log_position);
        (rec_origin_base + stop_position)
            .max(term_base_log_position)
            .max(snap_pos)
    }

    /// Creates a recovery plan summary solely from local `recording.log` metadata (offline tool view).
    pub fn create_offline_recovery_plan(&self, service_count: usize) -> RecoveryPlan {
        let snapshots = self.latest_snapshots(service_count);
        let cm_snap = snapshots
            .iter()
            .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
            .copied();
        let last_term = self.find_last_term().cloned();
        let snap_pos = cm_snap.map(|s| s.log_position).unwrap_or(0);
        let committed_log_position = if let Some(ref term) = last_term {
            if term.log_position != NULL_POSITION {
                term.log_position.max(snap_pos)
            } else {
                snap_pos
            }
        } else {
            snap_pos
        };
        let appended_log_position = committed_log_position.max(snap_pos);
        let use_snap_term = cm_snap.is_some_and(|s| {
            last_term
                .as_ref()
                .is_none_or(|t| s.leadership_term_id > t.leadership_term_id)
        });
        let (last_leadership_term_id, last_term_base_log_position) = if use_snap_term {
            let s = cm_snap.unwrap();
            (s.leadership_term_id, s.term_base_log_position)
        } else if let Some(ref t) = last_term {
            (t.leadership_term_id, t.term_base_log_position)
        } else {
            (NULL_VALUE_I64, 0)
        };
        RecoveryPlan {
            last_leadership_term_id,
            last_term_base_log_position,
            appended_log_position,
            committed_log_position,
            snapshots,
            log: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeron_common::clock::SystemEpochClock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aeron_cluster_state_files_test_{name}_{}_{n}",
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

    #[test]
    fn recording_log_ignores_non_standby_offset48_and_truncates_partial_tail() {
        let dir = TempDir::new("reclog");
        let log_path = dir.0.join(RECORDING_LOG_FILE_NAME);
        let mut raw = vec![0u8; 64];
        raw[ENTRY_TYPE_OFFSET..ENTRY_TYPE_OFFSET + 4].copy_from_slice(&ENTRY_TYPE_TERM.to_le_bytes());
        raw[ENDPOINT_LENGTH_OFFSET..ENDPOINT_LENGTH_OFFSET + 4]
            .copy_from_slice(&(-77i32).to_le_bytes());
        raw.extend_from_slice(&[0xCD; 56]);
        std::fs::write(&log_path, &raw).unwrap();

        let ro = RecordingLog::open_read_only(&dir.0).unwrap();
        assert_eq!(ro.entries().len(), 1);
        assert_eq!(std::fs::metadata(&log_path).unwrap().len(), 64 + 56);
        drop(ro);

        let rw = RecordingLog::open(&dir.0, false, 0).unwrap();
        assert_eq!(rw.entries().len(), 1);
        assert_eq!(std::fs::metadata(&log_path).unwrap().len(), 64);
    }

    #[test]
    fn node_state_sync_and_cluster_mark_flock_enforced() {
        let dir = TempDir::new("ns_mark");
        let ns = NodeStateFile::open(&dir.0, true, 1).unwrap();
        assert_eq!(ns.propose_max_candidate_term_id(7, 512, 99).unwrap(), 7);
        let ro = NodeStateFile::open_read_only(&dir.0).unwrap();
        assert_eq!(ro.candidate_term_id(), 7);

        let mark_path = dir.0.join(CLUSTER_MARK_FILE_NAME);
        let clock: Arc<dyn EpochClock> = Arc::new(SystemEpochClock);
        let mut m1 = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::ConsensusModule,
            16 * 1024,
            10_000,
            clock.clone(),
            1,
            2,
            3,
            4,
            0,
            -1,
            0,
            "/tmp/aeron",
            "",
            "",
            "cm",
        )
        .unwrap();
        let dup = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::ConsensusModule,
            16 * 1024,
            10_000,
            clock.clone(),
            1,
            2,
            3,
            4,
            0,
            -1,
            0,
            "/tmp/aeron",
            "",
            "",
            "cm",
        );
        assert!(dup.is_err());

        m1.close();
        let m2 = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::ConsensusModule,
            16 * 1024,
            10_000,
            clock,
            1,
            2,
            3,
            4,
            0,
            -1,
            0,
            "/tmp/aeron",
            "",
            "",
            "cm",
        )
        .unwrap();
        assert_eq!(
            ClusterMarkFileReader::open(&mark_path)
                .unwrap()
                .header()
                .member_id,
            0
        );
        drop(m2);
    }
}
