use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_client::{Counter, Image};
use aeron_common::bitutil::align;
use aeron_common::clock::NanoClock;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::mapped_file::write_all_at;
use aeron_common::protocol::{
    frame_type, DATA_HEADER_LENGTH, DATA_SESSION_ID_FIELD_OFFSET, FRAME_ALIGNMENT, HDR_TYPE_PAD,
};

use crate::catalog::{segment_file_base_position, segment_file_name};
use crate::checksum::Checksum;
use crate::error::{ArchiveError, ArchiveErrorCode, Result};

/// Writes recorded `Image` blocks sequentially into segmented `.rec` files.
pub struct RecordingWriter {
    recording_id: i64,
    archive_dir: PathBuf,
    segment_length: usize,
    segment_base_position: i64,
    segment_offset: usize,
    file: Option<File>,
    file_sync_level: i32,
    checksum: Option<Arc<dyn Checksum>>,
    scratch_buf: Vec<u8>,
    nano_clock: Arc<dyn NanoClock>,
    bytes_written: AtomicCounter,
    total_write_time: AtomicCounter,
    max_write_time: AtomicCounter,
}

impl RecordingWriter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        recording_id: i64,
        archive_dir: &Path,
        start_position: i64,
        join_position: i64,
        term_length: usize,
        segment_length: usize,
        file_sync_level: i32,
        checksum: Option<Arc<dyn Checksum>>,
        file_io_max_length: usize,
        nano_clock: Arc<dyn NanoClock>,
        bytes_written: AtomicCounter,
        total_write_time: AtomicCounter,
        max_write_time: AtomicCounter,
    ) -> Result<Self> {
        let segment_base_position =
            segment_file_base_position(start_position, join_position, term_length, segment_length);
        let segment_offset = (join_position - segment_base_position) as usize;
        let scratch_buf = if checksum.is_some() {
            vec![0u8; file_io_max_length]
        } else {
            Vec::new()
        };
        let mut writer = Self {
            recording_id,
            archive_dir: archive_dir.to_path_buf(),
            segment_length,
            segment_base_position,
            segment_offset,
            file: None,
            file_sync_level,
            checksum,
            scratch_buf,
            nano_clock,
            bytes_written,
            total_write_time,
            max_write_time,
        };
        writer.open_segment_file(true)?;
        Ok(writer)
    }

    #[inline]
    pub fn position(&self) -> i64 {
        self.segment_base_position + self.segment_offset as i64
    }

    #[inline]
    pub fn remaining_in_segment(&self) -> usize {
        self.segment_length.saturating_sub(self.segment_offset)
    }

    fn open_segment_file(&mut self, allow_existing: bool) -> Result<()> {
        let path = self.archive_dir.join(segment_file_name(
            self.recording_id,
            self.segment_base_position,
        ));
        if !allow_existing && path.exists() {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::Generic,
                correlation_id: -1,
                relevant_id: self.recording_id,
                message: format!("segment file already exists: {}", path.display()),
            });
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        if file.metadata()?.len() < self.segment_length as u64 {
            file.set_len(self.segment_length as u64)?;
        }
        if self.file_sync_level > 1 {
            File::open(&self.archive_dir)?.sync_all()?;
        }
        self.file = Some(file);
        Ok(())
    }

    fn roll_over(&mut self) -> Result<()> {
        if let Some(f) = self.file.take() {
            if self.file_sync_level > 0 {
                f.sync_all()?;
            }
        }
        let next_base = self.segment_base_position + self.segment_length as i64;
        let saved_base = self.segment_base_position;
        let saved_offset = self.segment_offset;
        self.segment_base_position = next_base;
        self.segment_offset = 0;
        if let Err(e) = self.open_segment_file(false) {
            self.segment_base_position = saved_base;
            self.segment_offset = saved_offset;
            return Err(e);
        }
        Ok(())
    }

    pub fn write_block(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let ab = unsafe { AtomicBuffer::from_slice(data) };
        let is_padding = frame_type(ab, 0) == HDR_TYPE_PAD;
        let write_len = if is_padding {
            DATA_HEADER_LENGTH.min(data.len())
        } else {
            data.len()
        };

        let start_ns = self.nano_clock.nano_time();
        let file = self.file.as_ref().ok_or(ArchiveError::Closed)?;

        if !is_padding {
            if let Some(cs) = &self.checksum {
                if self.scratch_buf.len() < write_len {
                    self.scratch_buf.resize(write_len, 0);
                }
                self.scratch_buf[..write_len].copy_from_slice(&data[..write_len]);
                let mut off = 0usize;
                while off + DATA_HEADER_LENGTH <= write_len {
                    let s_ab = unsafe { AtomicBuffer::from_slice(&self.scratch_buf[..write_len]) };
                    let flen = frame_length(s_ab, off).max(DATA_HEADER_LENGTH as i32) as usize;
                    let aligned = align(flen, FRAME_ALIGNMENT).min(write_len - off);
                    if frame_type(s_ab, off) == HDR_TYPE_PAD {
                        off += aligned;
                        continue;
                    }
                    let sum = cs.compute(&self.scratch_buf[off + DATA_HEADER_LENGTH..off + aligned]);
                    self.scratch_buf[off + DATA_SESSION_ID_FIELD_OFFSET
                        ..off + DATA_SESSION_ID_FIELD_OFFSET + 4]
                        .copy_from_slice(&sum.to_le_bytes());
                    off += aligned;
                }
                write_all_at(
                    file,
                    &self.scratch_buf[..write_len],
                    self.segment_offset as u64,
                )?;
            } else {
                write_all_at(file, &data[..write_len], self.segment_offset as u64)?;
            }
        } else {
            write_all_at(file, &data[..write_len], self.segment_offset as u64)?;
        }

        if self.file_sync_level > 0 {
            file.sync_data()?;
        }

        let elapsed = self.nano_clock.nano_time().saturating_sub(start_ns);
        self.bytes_written.get_and_add_ordered(write_len as i64);
        self.total_write_time.get_and_add_ordered(elapsed);
        self.max_write_time.propose_max_ordered(elapsed);

        self.segment_offset += data.len();
        if self.segment_offset >= self.segment_length {
            self.roll_over()?;
        }

        Ok(())
    }

    pub fn close(&mut self) -> Result<()> {
        if let Some(f) = self.file.take() {
            if self.file_sync_level > 0 {
                f.sync_all()?;
            }
        }
        Ok(())
    }
}

/// Active recording session polling one Aeron `Image` into `RecordingWriter`.
pub struct RecordingSession {
    pub recording_id: i64,
    pub subscription_id: i64,
    pub start_position: i64,
    pub recorded_position: i64,
    pub auto_stop: bool,
    pub image: Arc<Image>,
    pub rec_pos: Counter,
    writer: RecordingWriter,
    block_max_length: usize,
    pub stop_requested: bool,
    pub last_reported_position: i64,
    pub last_progress_report_ms: i64,
    pub stopped: bool,
}

impl RecordingSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        recording_id: i64,
        subscription_id: i64,
        start_position: i64,
        auto_stop: bool,
        image: Arc<Image>,
        rec_pos: Counter,
        writer: RecordingWriter,
        file_io_max_length: usize,
    ) -> Self {
        let initial_pos = image.position();
        let block_max_length = file_io_max_length.min(image.term_buffer_length());
        rec_pos.atomic().set_ordered(initial_pos);
        Self {
            recording_id,
            subscription_id,
            start_position,
            recorded_position: initial_pos,
            auto_stop,
            image,
            rec_pos,
            writer,
            block_max_length,
            stop_requested: false,
            last_reported_position: initial_pos,
            last_progress_report_ms: 0,
            stopped: false,
        }
    }

    /// Performs one recording poll cycle. Returns `(work_count, finished)`.
    pub fn do_work(&mut self) -> Result<(usize, bool)> {
        if self.stopped {
            return Ok((0, true));
        }

        let mut work = 0usize;
        let max_len = self
            .block_max_length
            .min(self.writer.remaining_in_segment())
            .max(FRAME_ALIGNMENT);

        let mut write_err: Option<ArchiveError> = None;
        let bytes = self.image.block_poll(
            |block, _term_id, _term_offset| {
                if let Err(e) = self.writer.write_block(block) {
                    write_err = Some(e);
                }
            },
            max_len,
        );
        if let Some(e) = write_err {
            if self.writer.position() > self.recorded_position {
                self.recorded_position = self.writer.position();
                self.rec_pos.atomic().set_ordered(self.recorded_position);
            }
            self.stopped = true;
            let _ = self.writer.close();
            return Err(e);
        }

        if bytes > 0 {
            self.recorded_position = self.writer.position();
            self.rec_pos.atomic().set_ordered(self.recorded_position);
            work += 1;
        }

        let eos_pos = self.image.end_of_stream_position();
        let eos_reached =
            self.image.is_end_of_stream() && self.recorded_position >= eos_pos && eos_pos != i64::MAX;

        if self.stop_requested
            || self.image.is_closed()
            || self.image.is_publication_revoked()
            || eos_reached
        {
            self.stopped = true;
            self.writer.close()?;
            return Ok((work, true));
        }

        Ok((work, false))
    }

    pub fn close(&mut self) -> Result<()> {
        self.stopped = true;
        self.writer.close()
    }
}
