use std::path::{Path, PathBuf};

use aeron_common::bitutil::{align, NULL_VALUE};
use aeron_common::concurrent::counters::{
    metadata_offset, COUNTER_KEY_OFFSET, RECORD_ALLOCATED, RECORD_UNUSED,
};
use aeron_common::counters::CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID;
use aeron_common::mapped_file::{
    open_nofollow_regular, read_exact_at, read_regular_file_bounded,
};

const MAX_RECORDING_LOG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRANSITION_STATE_BYTES: u64 = 64 * 1024;

use crate::error::{ArchiveError, Result};

pub const CLUSTER_RECORDING_LOG_FILE_NAME: &str = "recording.log";
pub const TRANSITION_STATE_FILE_NAME: &str = "transition-state";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionModuleStateValue {
    Init = 0,
    Standby = 1,
    Consensus = 2,
    Closed = 3,
}

impl TransitionModuleStateValue {
    pub(super) fn from_counter_value(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Init),
            1 => Some(Self::Standby),
            2 => Some(Self::Consensus),
            3 => Some(Self::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterLogEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub service_id: i32,
    pub entry_type: i32,
    pub is_valid: bool,
    pub archive_endpoint: String,
}

/// Read-only view of cluster `recording.log` matching `aeron-cluster/src/state_files.rs`.
pub fn read_recording_log(cluster_dir: &Path) -> Result<Vec<ClusterLogEntry>> {
    let path = cluster_dir.join(CLUSTER_RECORDING_LOG_FILE_NAME);
    if !path.exists() {
        return Err(ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("recording.log not found at {}", path.display()),
        )));
    }
    let file = open_nofollow_regular(&path, true, false)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ArchiveError::Codec(format!(
            "recording.log is not a regular file: {}",
            path.display()
        )));
    }
    let file_len = meta.len();
    if file_len > MAX_RECORDING_LOG_BYTES {
        return Err(ArchiveError::Codec(format!(
            "recording.log exceeds max size ({file_len} > {MAX_RECORDING_LOG_BYTES})"
        )));
    }
    let mut off = 0u64;
    let mut buf = vec![0u8; MAX_ENTRY_LENGTH];
    let mut entries = Vec::new();

    while off + RECORD_ALIGNMENT as u64 <= file_len {
        read_exact_at(&file, &mut buf[..RECORD_ALIGNMENT], off)?;

        let raw_type = i32::from_le_bytes(
            buf[ENTRY_TYPE_OFFSET..ENTRY_TYPE_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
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
                return Err(ArchiveError::Codec(format!(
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
            return Err(ArchiveError::Codec(format!(
                "truncated recording.log entry at offset={off} (rec_len={rec_len}, file_len={file_len})"
            )));
        }
        let mut archive_endpoint = String::new();
        if entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT {
            let extra_start = off + RECORD_ALIGNMENT as u64;
            if rec_len > RECORD_ALIGNMENT {
                read_exact_at(&file, &mut buf[RECORD_ALIGNMENT..rec_len], extra_start)?;
            }
            archive_endpoint = String::from_utf8(
                buf[ENDPOINT_BYTES_OFFSET..ENDPOINT_BYTES_OFFSET + ep_len].to_vec(),
            )
            .map_err(|e| ArchiveError::Codec(format!("invalid endpoint utf8 in recording.log: {e}")))?;
            if archive_endpoint.trim().is_empty() {
                return Err(ArchiveError::Codec(format!(
                    "empty archive_endpoint for standby snapshot entry at offset={off}"
                )));
            }
        }

        entries.push(ClusterLogEntry {
            recording_id: i64::from_le_bytes(
                buf[RECORDING_ID_OFFSET..RECORDING_ID_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            ),
            leadership_term_id: i64::from_le_bytes(
                buf[LEADERSHIP_TERM_ID_OFFSET..LEADERSHIP_TERM_ID_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            ),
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
            is_valid,
            archive_endpoint,
        });
        off += rec_len as u64;
    }

    if off < file_len {
        return Err(ArchiveError::Codec(format!(
            "truncated recording.log trailing bytes at offset={off} (file_len={file_len})"
        )));
    }

    Ok(entries)
}

/// Resolves which `cluster_dir` holds the active `recording.log` for a `TransitionModule` setup.
pub fn resolve_active_recording_log_dir(
    cluster_dir: Option<&Path>,
    standby_dir: Option<&Path>,
    aeron_dir: Option<&Path>,
    cluster_id: i32,
) -> Option<PathBuf> {
    resolve_active_recording_log_dir_with_transition_dir(
        cluster_dir,
        standby_dir,
        None,
        aeron_dir,
        cluster_id,
    )
}

/// Resolves which `cluster_dir` holds the active `recording.log` for a `TransitionModule` setup,
/// optionally checking `transition_dir` for the `transition-state` marker before falling back to
/// `standby_dir` and `cluster_dir`.
pub(super) fn resolve_log_dir_with_state<F>(
    cluster_dir: Option<&Path>,
    standby_dir: Option<&Path>,
    cluster_id: i32,
    detect_state: F,
) -> Option<PathBuf>
where
    F: FnOnce() -> Option<TransitionModuleStateValue>,
{
    match (cluster_dir, standby_dir) {
        (Some(c), Some(s)) => {
            if cluster_id == NULL_VALUE {
                return None;
            }
            match detect_state() {
                Some(TransitionModuleStateValue::Consensus) => Some(c.to_path_buf()),
                Some(TransitionModuleStateValue::Standby) => Some(s.to_path_buf()),
                Some(TransitionModuleStateValue::Init)
                | Some(TransitionModuleStateValue::Closed)
                | None => None,
            }
        }
        (Some(c), None) => Some(c.to_path_buf()),
        (None, Some(s)) => Some(s.to_path_buf()),
        (None, None) => None,
    }
}

pub fn resolve_active_recording_log_dir_with_transition_dir(
    cluster_dir: Option<&Path>,
    standby_dir: Option<&Path>,
    transition_dir: Option<&Path>,
    aeron_dir: Option<&Path>,
    cluster_id: i32,
) -> Option<PathBuf> {
    resolve_log_dir_with_state(cluster_dir, standby_dir, cluster_id, || {
        detect_transition_state(
            cluster_dir?,
            standby_dir?,
            transition_dir,
            aeron_dir,
            cluster_id,
        )
    })
}

pub(crate) fn detect_transition_state(
    cluster_dir: &Path,
    standby_dir: &Path,
    transition_dir: Option<&Path>,
    aeron_dir: Option<&Path>,
    cluster_id: i32,
) -> Option<TransitionModuleStateValue> {
    if let Some(a_dir) = aeron_dir {
        if let Some(found) = read_transition_state_from_cnc(a_dir, cluster_id) {
            return found;
        }
    }
    detect_transition_state_from_markers(cluster_dir, standby_dir, transition_dir)
}

pub(crate) fn detect_transition_state_from_markers(
    cluster_dir: &Path,
    standby_dir: &Path,
    transition_dir: Option<&Path>,
) -> Option<TransitionModuleStateValue> {
    for dir in [transition_dir, Some(standby_dir), Some(cluster_dir)]
        .into_iter()
        .flatten()
    {
        let marker = dir.join(TRANSITION_STATE_FILE_NAME);
        if let Ok(raw_bytes) = read_regular_file_bounded(&marker, MAX_TRANSITION_STATE_BYTES) {
            if let Ok(raw) = std::str::from_utf8(&raw_bytes) {
                return match raw.trim().to_ascii_uppercase().as_str() {
                    "INIT" => Some(TransitionModuleStateValue::Init),
                    "STANDBY" => Some(TransitionModuleStateValue::Standby),
                    "CONSENSUS" => Some(TransitionModuleStateValue::Consensus),
                    "CLOSED" => Some(TransitionModuleStateValue::Closed),
                    _ => None,
                };
            }
        }
    }
    None
}

fn read_transition_state_from_cnc(
    aeron_dir: &Path,
    cluster_id: i32,
) -> Option<Option<TransitionModuleStateValue>> {
    if cluster_id == NULL_VALUE {
        return None;
    }
    let reader = super::open_cnc_counters_reader(aeron_dir)?;
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_UNUSED {
            break;
        }
        if state == RECORD_ALLOCATED
            && reader.get_counter_type_id(id).ok() == Some(CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID)
        {
            let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
            if reader.metadata_buffer().get_int(key_off) == cluster_id {
                return Some(
                    reader
                        .get_counter_value(id)
                        .ok()
                        .and_then(TransitionModuleStateValue::from_counter_value),
                );
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aeron_retention_log_reader_test_{name}_{}_{n}",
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
    fn truncated_recording_log_tail_errors_and_ambiguous_dirs_fail_closed() {
        let dir = TempDir::new("trunc");
        let log_path = dir.0.join(CLUSTER_RECORDING_LOG_FILE_NAME);
        let mut bytes = vec![0u8; 64];
        bytes[ENTRY_TYPE_OFFSET..ENTRY_TYPE_OFFSET + 4]
            .copy_from_slice(&ENTRY_TYPE_TERM.to_le_bytes());
        // Non-zero bytes at offset 48 on TERM entry must still decode (ignored for non-standby).
        bytes[ENDPOINT_LENGTH_OFFSET..ENDPOINT_LENGTH_OFFSET + 4]
            .copy_from_slice(&(-99i32).to_le_bytes());
        bytes.extend_from_slice(&[0xAB; 16]);
        std::fs::write(&log_path, &bytes).unwrap();
        assert!(read_recording_log(&dir.0).is_err());

        std::fs::write(&log_path, &bytes[..64]).unwrap();
        let ok = read_recording_log(&dir.0).unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].entry_type, ENTRY_TYPE_TERM);

        let standby = TempDir::new("ambiguous_standby");
        assert_eq!(
            resolve_active_recording_log_dir(Some(&dir.0), Some(&standby.0), None, -1),
            None
        );
    }
}
