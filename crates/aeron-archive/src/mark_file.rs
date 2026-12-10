use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::bitutil::{
    semantic_version_compose, semantic_version_major, semantic_version_to_string, NULL_VALUE_I64,
};
use aeron_common::clock::EpochClock;
use aeron_common::concurrent::error_log::read_error_log;
use aeron_common::concurrent::{AtomicBuffer, DistinctErrorLog};
use aeron_common::logbuffer::descriptor::PAGE_MIN_SIZE;
use aeron_common::mapped_file::{
    open_nofollow_regular, preallocate_zeroed_range, try_lock_file,
};
use aeron_common::MappedFile;

use crate::codecs::MarkFileHeader;
use crate::error::{ArchiveError, Result};

pub const ARCHIVE_MARK_MAJOR_VERSION: u8 = 3;
pub const ARCHIVE_MARK_MINOR_VERSION: u8 = 1;
pub const ARCHIVE_MARK_PATCH_VERSION: u8 = 0;
pub const ARCHIVE_SEMANTIC_VERSION: i32 = semantic_version_compose(
    ARCHIVE_MARK_MAJOR_VERSION,
    ARCHIVE_MARK_MINOR_VERSION,
    ARCHIVE_MARK_PATCH_VERSION,
);

pub const ARCHIVE_MARK_FILE_NAME: &str = "archive-mark.dat";
pub const ARCHIVE_MARK_HEADER_LENGTH: usize = 8 * 1024;
pub const DEFAULT_LIVENESS_TIMEOUT_MS: i64 = 10_000;

pub fn archive_mark_file_path(dir: &Path) -> PathBuf {
    dir.join(ARCHIVE_MARK_FILE_NAME)
}

fn check_mapped_not_active(
    mapped: &MappedFile,
    mark_file_dir: &Path,
    liveness_timeout_ms: i64,
    now_ms: i64,
) -> Result<()> {
    let buf = unsafe { mapped.as_atomic_buffer() };
    if buf.len() >= MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET + 8 {
        let ts = buf.get_long_acquire(MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET);
        if ts != NULL_VALUE_I64 && now_ms.saturating_sub(ts) <= liveness_timeout_ms {
            return Err(ArchiveError::Configuration(format!(
                "active archive detected in {}",
                mark_file_dir.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn check_not_active(
    mark_file_dir: &Path,
    liveness_timeout_ms: i64,
    now_ms: i64,
) -> Result<()> {
    let path = archive_mark_file_path(mark_file_dir);
    let file = match open_nofollow_regular(&path, true, false) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ArchiveError::Io(e)),
    };
    if !try_lock_file(&file, false)? {
        return Err(ArchiveError::Configuration(format!(
            "active archive detected in {}",
            mark_file_dir.display()
        )));
    }
    if file.metadata()?.len() == 0 {
        return Ok(());
    }
    let existing = MappedFile::map_file(&file, path, true)?;
    check_mapped_not_active(&existing, mark_file_dir, liveness_timeout_ms, now_ms)
}

/// Guards an archive directory against multiple concurrent Archive instances,
/// publishes discovery endpoints, and hosts the Archive's `DistinctErrorLog`.
pub struct ArchiveMarkFile {
    mapped: MappedFile,
    lock_file: Option<File>,
    error_log: DistinctErrorLog,
    error_buffer_offset: usize,
    error_buffer_length: usize,
    closed: bool,
}

impl ArchiveMarkFile {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        mark_file_dir: &Path,
        archive_id: i64,
        error_buffer_length: usize,
        liveness_timeout_ms: i64,
        epoch_clock: Arc<dyn EpochClock>,
        control_channel: &str,
        control_stream_id: i32,
        local_control_channel: &str,
        local_control_stream_id: i32,
        events_channel: &str,
        events_stream_id: i32,
        aeron_directory: &str,
    ) -> Result<Self> {
        std::fs::create_dir_all(mark_file_dir)?;
        let path = archive_mark_file_path(mark_file_dir);
        let now_ms = epoch_clock.time();

        let lock_file = {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let f = opts.open(&path)?;
            if !f.metadata()?.file_type().is_file() {
                return Err(ArchiveError::Configuration(format!(
                    "archive mark file is not a regular file: {}",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let fd = f.as_raw_fd();
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
                    let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
                }
            }
            f
        };
        if !try_lock_file(&lock_file, true)? {
            return Err(ArchiveError::Configuration(format!(
                "active archive detected in {}",
                mark_file_dir.display()
            )));
        }
        let existing_len = lock_file.metadata()?.len();
        if existing_len > 0 {
            let existing = MappedFile::map_file(&lock_file, path.clone(), true)?;
            check_mapped_not_active(&existing, mark_file_dir, liveness_timeout_ms, now_ms)?;
        }

        let err_base = error_buffer_length.max(PAGE_MIN_SIZE);
        let aligned_err_len = err_base
            .checked_add(PAGE_MIN_SIZE - 1)
            .map(|v| v & !(PAGE_MIN_SIZE - 1))
            .ok_or_else(|| ArchiveError::Configuration("error buffer length overflow".into()))?;
        let total_len = ARCHIVE_MARK_HEADER_LENGTH
            .checked_add(aligned_err_len)
            .ok_or_else(|| ArchiveError::Configuration("archive mark file length overflow".into()))?;
        let header_len_i32 = i32::try_from(ARCHIVE_MARK_HEADER_LENGTH).map_err(|_| {
            ArchiveError::Configuration("archive mark header length exceeds i32::MAX".into())
        })?;
        let err_len_i32 = i32::try_from(aligned_err_len).map_err(|_| {
            ArchiveError::Configuration("error buffer length exceeds i32::MAX".into())
        })?;
        if existing_len > total_len as u64 {
            lock_file.set_len(total_len as u64)?;
        }
        preallocate_zeroed_range(&lock_file, 0, total_len as u64)?;
        lock_file.sync_all()?;
        let mapped = MappedFile::map_file(&lock_file, path, false)?;
        if mapped.len() < total_len {
            return Err(ArchiveError::Configuration(format!(
                "archive mark file shorter than expected ({} < {total_len})",
                mapped.len()
            )));
        }
        let buf = unsafe { mapped.as_atomic_buffer() };

        let header = MarkFileHeader {
            version: 0,
            activity_timestamp: now_ms,
            start_timestamp: now_ms,
            pid: std::process::id() as i64,
            control_stream_id,
            local_control_stream_id,
            events_stream_id,
            header_length: header_len_i32,
            error_buffer_length: err_len_i32,
            archive_id,
            control_channel: control_channel.to_string(),
            local_control_channel: local_control_channel.to_string(),
            events_channel: events_channel.to_string(),
            aeron_directory: aeron_directory.to_string(),
        };
        let mut encoded = Vec::with_capacity(512);
        header.encode(&mut encoded);
        if encoded.len() > ARCHIVE_MARK_HEADER_LENGTH {
            return Err(ArchiveError::Configuration(
                "archive mark file header exceeds 8192 bytes".into(),
            ));
        }
        buf.put_bytes(0, &encoded);

        let err_buf = buf.sub_buffer(ARCHIVE_MARK_HEADER_LENGTH, aligned_err_len);
        let error_log = DistinctErrorLog::new(err_buf, epoch_clock);

        Ok(Self {
            mapped,
            lock_file: Some(lock_file),
            error_log,
            error_buffer_offset: ARCHIVE_MARK_HEADER_LENGTH,
            error_buffer_length: aligned_err_len,
            closed: false,
        })
    }

    pub fn signal_ready(&self, now_ms: i64) {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        buf.put_long_release(MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, now_ms);
        buf.put_int_release(MarkFileHeader::VERSION_OFFSET, ARCHIVE_SEMANTIC_VERSION);
    }

    #[inline]
    pub fn update_activity_timestamp(&self, now_ms: i64) {
        unsafe { self.mapped.as_atomic_buffer() }
            .put_long_release(MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, now_ms);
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
                .put_long_release(MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET, NULL_VALUE_I64);
            self.lock_file = None;
        }
    }
}

impl Drop for ArchiveMarkFile {
    fn drop(&mut self) {
        self.close();
    }
}

/// Read-only inspection view over an existing `archive-mark.dat` file.
pub struct ArchiveMarkFileReader {
    mapped: MappedFile,
    header: MarkFileHeader,
}

impl ArchiveMarkFileReader {
    pub fn open(mark_file_dir: &Path) -> Result<Self> {
        let path = archive_mark_file_path(mark_file_dir);
        let mapped = MappedFile::map_existing(&path, true)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        let version = if buf.len() >= MarkFileHeader::VERSION_OFFSET + 4 {
            buf.get_int_acquire(MarkFileHeader::VERSION_OFFSET)
        } else {
            0
        };
        let copy_len = buf.len().min(ARCHIVE_MARK_HEADER_LENGTH);
        let mut copy = vec![0u8; copy_len];
        buf.get_bytes_relaxed(0, &mut copy);
        let mut header = MarkFileHeader::decode(&copy)?;
        header.version = version;
        if semantic_version_major(header.version) != ARCHIVE_MARK_MAJOR_VERSION {
            return Err(ArchiveError::Configuration(format!(
                "incompatible archive mark file version={} (expected major {})",
                semantic_version_to_string(header.version),
                ARCHIVE_MARK_MAJOR_VERSION
            )));
        }
        Ok(Self { mapped, header })
    }

    pub fn header(&self) -> &MarkFileHeader {
        &self.header
    }

    pub fn activity_timestamp(&self) -> i64 {
        unsafe { self.mapped.as_atomic_buffer() }
            .get_long_volatile(MarkFileHeader::ACTIVITY_TIMESTAMP_OFFSET)
    }

    pub fn read_errors<F>(&self, since_timestamp: i64, reader: F) -> usize
    where
        F: FnMut(i32, i64, i64, &str),
    {
        let hlen = self.header.header_length.max(0) as usize;
        let elen = self.header.error_buffer_length.max(0) as usize;
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        if hlen + elen <= buf.len() && elen > 0 {
            read_error_log(buf.sub_buffer(hlen, elen), since_timestamp, reader)
        } else {
            0
        }
    }
}
