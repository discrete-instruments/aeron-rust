use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aeron_common::bitutil::{align, CACHE_LINE_LENGTH, SIZE_OF_INT, SIZE_OF_LONG};
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::error::Result;
use aeron_common::MappedFile;

pub const LOSS_REPORT_FILE_NAME: &str = "loss-report.dat";
pub const ENTRY_ALIGNMENT: usize = CACHE_LINE_LENGTH; // 64
pub const OBSERVATION_COUNT_OFFSET: usize = 0;
pub const TOTAL_BYTES_LOST_OFFSET: usize = OBSERVATION_COUNT_OFFSET + SIZE_OF_LONG; // 8
pub const FIRST_OBSERVATION_OFFSET: usize = TOTAL_BYTES_LOST_OFFSET + SIZE_OF_LONG; // 16
pub const LAST_OBSERVATION_OFFSET: usize = FIRST_OBSERVATION_OFFSET + SIZE_OF_LONG; // 24
pub const SESSION_ID_OFFSET: usize = LAST_OBSERVATION_OFFSET + SIZE_OF_LONG; // 32
pub const STREAM_ID_OFFSET: usize = SESSION_ID_OFFSET + SIZE_OF_INT; // 36
pub const CHANNEL_OFFSET: usize = STREAM_ID_OFFSET + SIZE_OF_INT; // 40

pub fn loss_report_file_path(aeron_dir: &Path) -> PathBuf {
    aeron_dir.join(LOSS_REPORT_FILE_NAME)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossReportEntryInfo {
    pub observation_count: i64,
    pub total_bytes_lost: i64,
    pub first_observation_timestamp_ms: i64,
    pub last_observation_timestamp_ms: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub channel: String,
    pub source: String,
}

#[derive(Debug, Clone, Copy)]
pub struct LossEntry {
    buffer: AtomicBuffer,
    offset: usize,
}

impl LossEntry {
    pub fn record_observation(&self, bytes_lost: i64, timestamp_ms: i64) {
        self.buffer
            .put_long_release(self.offset + LAST_OBSERVATION_OFFSET, timestamp_ms);
        self.buffer
            .get_and_add_long(self.offset + TOTAL_BYTES_LOST_OFFSET, bytes_lost);
        self.buffer
            .get_and_add_long(self.offset + OBSERVATION_COUNT_OFFSET, 1);
    }
}

struct LossReportState {
    next_record_offset: usize,
    entries: HashMap<(i32, i32, String, String), LossEntry>,
}

pub struct LossReport {
    _mapped: MappedFile,
    buffer: AtomicBuffer,
    state: Mutex<LossReportState>,
}

impl LossReport {
    pub fn create(aeron_dir: &Path, buffer_length: usize, mapped_bytes_counter: AtomicCounter) -> Result<Arc<Self>> {
        let path = loss_report_file_path(aeron_dir);
        let mapped = MappedFile::create_new(&path, buffer_length, false, false)?;
        mapped_bytes_counter.get_and_add(mapped.len() as i64);
        let buffer = mapped.as_atomic_buffer();
        Ok(Arc::new(Self {
            _mapped: mapped,
            buffer,
            state: Mutex::new(LossReportState {
                next_record_offset: 0,
                entries: HashMap::new(),
            }),
        }))
    }

    pub fn create_entry(
        &self,
        initial_bytes_lost: i64,
        timestamp_ms: i64,
        session_id: i32,
        stream_id: i32,
        channel: &str,
        source: &str,
    ) -> Option<LossEntry> {
        let mut state = self.state.lock().expect("LossReport mutex poisoned");
        let key = (session_id, stream_id, channel.to_string(), source.to_string());
        if let Some(&entry) = state.entries.get(&key) {
            entry.record_observation(initial_bytes_lost, timestamp_ms);
            return Some(entry);
        }

        let offset = state.next_record_offset;
        let required = CHANNEL_OFFSET
            + SIZE_OF_INT
            + channel.len()
            + SIZE_OF_INT
            + source.len();
        if offset + required > self.buffer.len() {
            return None;
        }

        self.buffer
            .put_long_relaxed(offset + TOTAL_BYTES_LOST_OFFSET, initial_bytes_lost);
        self.buffer
            .put_long_relaxed(offset + FIRST_OBSERVATION_OFFSET, timestamp_ms);
        self.buffer
            .put_long_relaxed(offset + LAST_OBSERVATION_OFFSET, timestamp_ms);
        self.buffer.put_int(offset + SESSION_ID_OFFSET, session_id);
        self.buffer.put_int(offset + STREAM_ID_OFFSET, stream_id);

        let ch_written = self.buffer.put_string_ascii(offset + CHANNEL_OFFSET, channel);
        let src_offset = offset + CHANNEL_OFFSET + ch_written;
        let src_written = self.buffer.put_string_ascii(src_offset, source);

        self.buffer
            .put_long_release(offset + OBSERVATION_COUNT_OFFSET, 1);

        let entry_size = (src_offset + src_written) - offset;
        state.next_record_offset = align(offset + entry_size, ENTRY_ALIGNMENT);

        let entry = LossEntry {
            buffer: self.buffer,
            offset,
        };
        state.entries.insert(key, entry);
        Some(entry)
    }

    pub fn read(aeron_dir: &Path) -> Result<Vec<LossReportEntryInfo>> {
        let path = loss_report_file_path(aeron_dir);
        let mapped = MappedFile::map_existing(&path, true)?;
        let buf = mapped.as_atomic_buffer();
        let mut out = Vec::new();
        let mut offset = 0usize;

        while offset + CHANNEL_OFFSET + SIZE_OF_INT <= buf.len() {
            let obs_count = buf.get_long_volatile(offset + OBSERVATION_COUNT_OFFSET);
            if obs_count <= 0 {
                break;
            }
            let total_bytes = buf.get_long_volatile(offset + TOTAL_BYTES_LOST_OFFSET);
            let first_ts = buf.get_long_relaxed(offset + FIRST_OBSERVATION_OFFSET);
            let last_ts = buf.get_long_volatile(offset + LAST_OBSERVATION_OFFSET);
            let session_id = buf.get_int(offset + SESSION_ID_OFFSET);
            let stream_id = buf.get_int(offset + STREAM_ID_OFFSET);

            let Ok(channel) = buf.try_get_string_ascii(offset + CHANNEL_OFFSET) else {
                break;
            };
            let src_offset = offset + CHANNEL_OFFSET + SIZE_OF_INT + channel.len();
            let Ok(source) = buf.try_get_string_ascii(src_offset) else {
                break;
            };
            let entry_len = (src_offset + SIZE_OF_INT + source.len()) - offset;

            out.push(LossReportEntryInfo {
                observation_count: obs_count,
                total_bytes_lost: total_bytes,
                first_observation_timestamp_ms: first_ts,
                last_observation_timestamp_ms: last_ts,
                session_id,
                stream_id,
                channel,
                source,
            });

            offset = align(offset + entry_len, ENTRY_ALIGNMENT);
        }

        Ok(out)
    }
}
