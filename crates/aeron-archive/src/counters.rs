use aeron_client::{Aeron, Counter};
use aeron_common::bitutil::{AERON_VERSION_TXT, NULL_VALUE_I64, SIZE_OF_INT, SIZE_OF_LONG};
use aeron_common::concurrent::counters::{
    metadata_offset, AtomicCounter, CountersReader, COUNTER_KEY_OFFSET, COUNTER_MAX_KEY_LENGTH,
    COUNTER_MAX_LABEL_LENGTH, RECORD_ALLOCATED,
};
use aeron_common::counters::{
    ARCHIVE_CONTROL_SESSIONS_TYPE_ID, ARCHIVE_CONTROL_SESSION_TYPE_ID,
    ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID, ARCHIVE_ERROR_COUNT_TYPE_ID,
    ARCHIVE_MAX_CYCLE_TIME_TYPE_ID, ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID,
    ARCHIVE_RECORDER_TOTAL_WRITE_BYTES_TYPE_ID, ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID,
    ARCHIVE_RECORDING_POSITION_TYPE_ID, ARCHIVE_RECORDING_SESSION_COUNT_TYPE_ID,
    ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID, ARCHIVE_REPLAYER_TOTAL_READ_BYTES_TYPE_ID,
    ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID, ARCHIVE_REPLAY_SESSION_COUNT_TYPE_ID,
};

use crate::error::Result;

pub const NULL_COUNTER_ID: i32 = -1;

/// Helper for allocating and locating `rec-pos` recording position counters (type 100).
pub struct RecordingPos;

impl RecordingPos {
    pub const TYPE_ID: i32 = ARCHIVE_RECORDING_POSITION_TYPE_ID;
    pub const NAME: &str = "rec-pos";

    const RECORDING_ID_OFFSET: usize = 0;
    const SESSION_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    const SOURCE_IDENTITY_LENGTH_OFFSET: usize = Self::SESSION_ID_OFFSET + SIZE_OF_INT; // 12
    const SOURCE_IDENTITY_OFFSET: usize = Self::SOURCE_IDENTITY_LENGTH_OFFSET + SIZE_OF_INT; // 16

    #[allow(clippy::too_many_arguments)]
    pub fn allocate(
        aeron: &Aeron,
        archive_id: i64,
        recording_id: i64,
        session_id: i32,
        stream_id: i32,
        stripped_channel: &str,
        source_identity: &str,
    ) -> Result<Counter> {
        let max_src = COUNTER_MAX_KEY_LENGTH - Self::SOURCE_IDENTITY_OFFSET - SIZE_OF_LONG;
        let src_bytes = source_identity.as_bytes();
        let src_len = src_bytes.len().min(max_src);

        let mut key = Vec::with_capacity(Self::SOURCE_IDENTITY_OFFSET + src_len + SIZE_OF_LONG);
        key.extend_from_slice(&recording_id.to_le_bytes());
        key.extend_from_slice(&session_id.to_le_bytes());
        key.extend_from_slice(&(src_len as i32).to_le_bytes());
        key.extend_from_slice(&src_bytes[..src_len]);
        key.extend_from_slice(&archive_id.to_le_bytes());

        let suffix = format!(" - archiveId={archive_id}");
        let prefix = format!(
            "{}: {recording_id} {session_id} {stream_id} ",
            Self::NAME
        );
        let max_chan = COUNTER_MAX_LABEL_LENGTH
            .saturating_sub(prefix.len() + suffix.len());
        let chan_trunc = if stripped_channel.len() > max_chan {
            &stripped_channel[..max_chan]
        } else {
            stripped_channel
        };
        let label = format!("{prefix}{chan_trunc}{suffix}");

        Ok(aeron.add_counter(Self::TYPE_ID, &key, &label)?)
    }

    pub fn find_counter_id_by_recording(
        reader: &CountersReader,
        recording_id: i64,
        archive_id: i64,
    ) -> i32 {
        let meta = reader.metadata_buffer();
        for id in 0..=reader.max_counter_id() {
            if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
                && reader.get_counter_type_id(id).ok() == Some(Self::TYPE_ID)
            {
                let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
                if meta.get_long(key_off + Self::RECORDING_ID_OFFSET) == recording_id {
                    let src_len =
                        meta.get_int(key_off + Self::SOURCE_IDENTITY_LENGTH_OFFSET).max(0) as usize;
                    let arch_off = key_off + Self::SOURCE_IDENTITY_OFFSET + src_len;
                    if archive_id == NULL_VALUE_I64 || meta.get_long(arch_off) == archive_id {
                        return id;
                    }
                }
            }
        }
        NULL_COUNTER_ID
    }

    pub fn find_counter_id_by_session(
        reader: &CountersReader,
        session_id: i32,
        archive_id: i64,
    ) -> i32 {
        let meta = reader.metadata_buffer();
        for id in 0..=reader.max_counter_id() {
            if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
                && reader.get_counter_type_id(id).ok() == Some(Self::TYPE_ID)
            {
                let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
                if meta.get_int(key_off + Self::SESSION_ID_OFFSET) == session_id {
                    let src_len =
                        meta.get_int(key_off + Self::SOURCE_IDENTITY_LENGTH_OFFSET).max(0) as usize;
                    let arch_off = key_off + Self::SOURCE_IDENTITY_OFFSET + src_len;
                    if archive_id == NULL_VALUE_I64 || meta.get_long(arch_off) == archive_id {
                        return id;
                    }
                }
            }
        }
        NULL_COUNTER_ID
    }

    pub fn get_recording_id(reader: &CountersReader, counter_id: i32) -> i64 {
        if reader.get_counter_state(counter_id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(counter_id).ok() == Some(Self::TYPE_ID)
        {
            let key_off = metadata_offset(counter_id) + COUNTER_KEY_OFFSET;
            return reader
                .metadata_buffer()
                .get_long(key_off + Self::RECORDING_ID_OFFSET);
        }
        NULL_VALUE_I64
    }

    pub fn is_active(reader: &CountersReader, counter_id: i32, recording_id: i64) -> bool {
        if counter_id < 0 || counter_id > reader.max_counter_id() {
            return false;
        }
        Self::get_recording_id(reader, counter_id) == recording_id
    }
}

/// Allocates and holds all operational counters owned by an `Archive` instance.
pub struct ArchiveCounters {
    pub error_count: Counter,
    pub control_sessions: Counter,
    pub max_cycle_time: Counter,
    pub cycle_time_exceeded: Counter,
    pub recorder_max_write_time: Counter,
    pub recorder_total_write_bytes: Counter,
    pub recorder_total_write_time: Counter,
    pub replayer_max_read_time: Counter,
    pub replayer_total_read_bytes: Counter,
    pub replayer_total_read_time: Counter,
    pub recording_session_count: Counter,
    pub replay_session_count: Counter,
}

impl ArchiveCounters {
    pub fn allocate(aeron: &Aeron, archive_id: i64) -> Result<Self> {
        let key = archive_id.to_le_bytes();
        let suffix = format!(" - archiveId={archive_id}");
        let alloc = |type_id: i32, name: &str| -> Result<Counter> {
            let label = format!("{name}{suffix}");
            Ok(aeron.add_counter(type_id, &key, &label)?)
        };

        let ver = aeron_common::bitutil::format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        let err_label = format!("Archive Errors{suffix} {ver}");
        let error_count = aeron.add_counter(ARCHIVE_ERROR_COUNT_TYPE_ID, &key, &err_label)?;

        Ok(Self {
            error_count,
            control_sessions: alloc(ARCHIVE_CONTROL_SESSIONS_TYPE_ID, "Archive Control Sessions")?,
            max_cycle_time: alloc(ARCHIVE_MAX_CYCLE_TIME_TYPE_ID, "Archive max cycle time in ns")?,
            cycle_time_exceeded: alloc(
                ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "Archive work cycle exceeded threshold count",
            )?,
            recorder_max_write_time: alloc(
                ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID,
                "Archive recorder max write time in ns",
            )?,
            recorder_total_write_bytes: alloc(
                ARCHIVE_RECORDER_TOTAL_WRITE_BYTES_TYPE_ID,
                "Archive recorder total write bytes",
            )?,
            recorder_total_write_time: alloc(
                ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID,
                "Archive recorder total write time in ns",
            )?,
            replayer_max_read_time: alloc(
                ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID,
                "Archive replayer max read time in ns",
            )?,
            replayer_total_read_bytes: alloc(
                ARCHIVE_REPLAYER_TOTAL_READ_BYTES_TYPE_ID,
                "Archive replayer total read bytes",
            )?,
            replayer_total_read_time: alloc(
                ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID,
                "Archive replayer total read time in ns",
            )?,
            recording_session_count: alloc(
                ARCHIVE_RECORDING_SESSION_COUNT_TYPE_ID,
                "Archive recording sessions",
            )?,
            replay_session_count: alloc(
                ARCHIVE_REPLAY_SESSION_COUNT_TYPE_ID,
                "Archive replay sessions",
            )?,
        })
    }

    pub fn allocate_control_session_counter(
        aeron: &Aeron,
        archive_id: i64,
        control_session_id: i64,
    ) -> Result<Counter> {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&archive_id.to_le_bytes());
        key[8..16].copy_from_slice(&control_session_id.to_le_bytes());
        let label = format!("Archive control session: {control_session_id} - archiveId={archive_id}");
        Ok(aeron.add_counter(ARCHIVE_CONTROL_SESSION_TYPE_ID, &key, &label)?)
    }

    #[inline]
    pub fn atomic(c: &Counter) -> AtomicCounter {
        c.atomic()
    }
}
