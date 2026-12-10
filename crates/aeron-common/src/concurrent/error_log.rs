use std::sync::Arc;

use agrona::buffer::UnsafeBuffer;
use agrona::concurrent::errors::{
    DistinctErrorLog as AgronaDistinctErrorLog, ErrorKey, ErrorLogReader,
};

use crate::clock::EpochClock;
use crate::concurrent::AtomicBuffer;

pub const LENGTH_OFFSET: usize = AgronaDistinctErrorLog::<UnsafeBuffer>::LENGTH_OFFSET; // 0
pub const OBSERVATION_COUNT_OFFSET: usize =
    AgronaDistinctErrorLog::<UnsafeBuffer>::OBSERVATION_COUNT_OFFSET; // 4
pub const LAST_OBSERVATION_TIMESTAMP_OFFSET: usize =
    AgronaDistinctErrorLog::<UnsafeBuffer>::LAST_OBSERVATION_TIMESTAMP_OFFSET; // 8
pub const FIRST_OBSERVATION_TIMESTAMP_OFFSET: usize =
    AgronaDistinctErrorLog::<UnsafeBuffer>::FIRST_OBSERVATION_TIMESTAMP_OFFSET; // 16
pub const HEADER_LENGTH: usize = AgronaDistinctErrorLog::<UnsafeBuffer>::ENCODED_ERROR_OFFSET; // 24
pub const RECORD_ALIGNMENT: usize = AgronaDistinctErrorLog::<UnsafeBuffer>::RECORD_ALIGNMENT; // 8

/// Thread-safe distinct error log backed by [`agrona::concurrent::errors::DistinctErrorLog`].
pub struct DistinctErrorLog {
    inner: AgronaDistinctErrorLog<UnsafeBuffer, Arc<dyn EpochClock>>,
}

impl DistinctErrorLog {
    pub fn new(buffer: AtomicBuffer, clock: Arc<dyn EpochClock>) -> Self {
        let inner = AgronaDistinctErrorLog::with_clock(buffer.as_unsafe_buffer(), clock)
            .expect("DistinctErrorLog buffer must be valid and 8-byte aligned");
        Self { inner }
    }

    pub fn record(&self, error_code: i32, description: &str) -> bool {
        let key = ErrorKey::from_message(format!("{error_code}:{description}"));
        self.inner.record_with_key(key, description)
    }

    pub fn num_observations(&self) -> usize {
        let mut total = 0usize;
        ErrorLogReader::read(self.inner.buffer(), i64::MIN, |count, _, _, _| {
            total += count.max(0) as usize;
        });
        total
    }

    pub fn distinct_entry_count(&self) -> usize {
        let mut entries = 0usize;
        ErrorLogReader::read(self.inner.buffer(), i64::MIN, |_, _, _, _| entries += 1);
        entries
    }
}

pub fn has_errors(buffer: AtomicBuffer) -> bool {
    let ub = buffer.as_unsafe_buffer();
    ErrorLogReader::has_errors(&ub)
}

pub fn read_error_log<F>(buffer: AtomicBuffer, since_timestamp: i64, reader: F) -> usize
where
    F: FnMut(i32, i64, i64, &str),
{
    let ub = buffer.as_unsafe_buffer();
    ErrorLogReader::read(&ub, since_timestamp, reader)
}
