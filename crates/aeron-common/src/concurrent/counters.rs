use std::sync::Arc;

use agrona::buffer::{DirectBuffer, UnsafeBuffer, UnsafeBufferRef};
use agrona::concurrent::status::{
    AtomicCounter as AgronaAtomicCounter, CounterCharset,
    CountersManager as AgronaCountersManager, CountersReader as AgronaCountersReader,
};
use agrona::io_util::MappedFile as AgronaMappedFile;
pub use agrona::concurrent::status::{ConcurrentCountersManager, UnsafeBufferPosition};

use crate::bitutil::NULL_VALUE;
use crate::clock::EpochClock;
use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

type BaseReader = AgronaCountersReader<UnsafeBuffer, UnsafeBuffer>;

/// Value descriptor layout (`aeron_counter_value_descriptor_t` = 128 bytes)
pub const COUNTER_VALUE_OFFSET: usize = 0;
pub const COUNTER_REGISTRATION_ID_OFFSET: usize = BaseReader::REGISTRATION_ID_OFFSET; // 8
pub const COUNTER_OWNER_ID_OFFSET: usize = BaseReader::OWNER_ID_OFFSET; // 16
pub const COUNTER_REFERENCE_ID_OFFSET: usize = BaseReader::REFERENCE_ID_OFFSET; // 24
pub const COUNTER_VALUE_LENGTH: usize = BaseReader::COUNTER_LENGTH; // 128

/// Metadata descriptor layout (`aeron_counter_metadata_descriptor_t` = 512 bytes)
pub const COUNTER_STATE_OFFSET: usize = 0;
pub const COUNTER_TYPE_ID_OFFSET: usize = BaseReader::TYPE_ID_OFFSET; // 4
pub const COUNTER_FREE_FOR_REUSE_DEADLINE_OFFSET: usize = BaseReader::FREE_FOR_REUSE_DEADLINE_OFFSET; // 8
pub const COUNTER_KEY_OFFSET: usize = BaseReader::KEY_OFFSET; // 16
pub const COUNTER_MAX_KEY_LENGTH: usize = BaseReader::MAX_KEY_LENGTH; // 112
pub const COUNTER_LABEL_LENGTH_OFFSET: usize = BaseReader::LABEL_OFFSET; // 128
pub const COUNTER_LABEL_OFFSET: usize = BaseReader::LABEL_OFFSET + 4; // 132
pub const COUNTER_MAX_LABEL_LENGTH: usize = BaseReader::MAX_LABEL_LENGTH; // 380
pub const COUNTER_METADATA_LENGTH: usize = BaseReader::METADATA_LENGTH; // 512

pub const RECORD_UNUSED: i32 = BaseReader::RECORD_UNUSED;
pub const RECORD_ALLOCATED: i32 = BaseReader::RECORD_ALLOCATED;
pub const RECORD_RECLAIMED: i32 = BaseReader::RECORD_RECLAIMED;

pub const NOT_FREE_TO_REUSE: i64 = BaseReader::NOT_FREE_TO_REUSE;
pub const REGISTRATION_ID_DEFAULT: i64 = BaseReader::DEFAULT_REGISTRATION_ID;
pub const OWNER_ID_DEFAULT: i64 = BaseReader::DEFAULT_OWNER_ID;
pub const REFERENCE_ID_DEFAULT: i64 = BaseReader::DEFAULT_REFERENCE_ID;

#[inline]
pub const fn counter_offset(counter_id: i32) -> usize {
    BaseReader::counter_offset(counter_id)
}

#[inline]
pub const fn metadata_offset(counter_id: i32) -> usize {
    BaseReader::meta_data_offset(counter_id)
}

#[inline]
pub const fn counters_metadata_buffer_length(values_length: usize) -> usize {
    values_length * (COUNTER_METADATA_LENGTH / COUNTER_VALUE_LENGTH)
}

#[inline]
pub const fn is_buffer_lengths_valid(metadata_length: usize, values_length: usize) -> bool {
    metadata_length >= counters_metadata_buffer_length(values_length)
}

/// Read-only view over Aeron's shared-memory counters metadata and values buffers,
/// backed by [`agrona::concurrent::status::CountersReader`].
#[derive(Debug, Clone)]
pub struct CountersReader {
    metadata: AtomicBuffer,
    values: AtomicBuffer,
    max_counter_id: i32,
    _owner: Option<Arc<AgronaMappedFile>>,
}

impl CountersReader {
    pub fn new(metadata: AtomicBuffer, values: AtomicBuffer) -> Result<Self> {
        let reader = BaseReader::new(metadata.as_unsafe_buffer(), values.as_unsafe_buffer())?;
        Ok(Self {
            metadata,
            values,
            max_counter_id: reader.max_counter_id(),
            _owner: None,
        })
    }

    pub fn with_owner(
        metadata: AtomicBuffer,
        values: AtomicBuffer,
        owner: Arc<AgronaMappedFile>,
    ) -> Result<Self> {
        let reader = BaseReader::new(metadata.as_unsafe_buffer(), values.as_unsafe_buffer())?;
        Ok(Self {
            metadata,
            values,
            max_counter_id: reader.max_counter_id(),
            _owner: Some(owner),
        })
    }

    #[inline]
    fn as_agrona(&self) -> Result<BaseReader> {
        Ok(BaseReader::new(
            self.metadata.as_unsafe_buffer(),
            self.values.as_unsafe_buffer(),
        )?)
    }

    #[inline]
    pub fn metadata_buffer(&self) -> AtomicBuffer {
        self.metadata
    }

    #[inline]
    pub fn values_buffer(&self) -> AtomicBuffer {
        self.values
    }

    #[inline]
    pub fn max_counter_id(&self) -> i32 {
        self.max_counter_id
    }

    #[inline]
    pub fn validate_id(&self, counter_id: i32) -> Result<()> {
        if counter_id < 0 || counter_id > self.max_counter_id {
            return Err(AeronError::IllegalArgument(format!(
                "counter id {counter_id} out of range [0, {}]",
                self.max_counter_id
            )));
        }
        Ok(())
    }

    #[inline]
    pub fn get_counter_value(&self, counter_id: i32) -> Result<i64> {
        self.validate_id(counter_id)?;
        Ok(self
            .values
            .get_long_acquire(counter_offset(counter_id) + COUNTER_VALUE_OFFSET))
    }

    #[inline]
    pub fn get_counter_registration_id(&self, counter_id: i32) -> Result<i64> {
        self.validate_id(counter_id)?;
        Ok(self
            .values
            .get_long_acquire(counter_offset(counter_id) + COUNTER_REGISTRATION_ID_OFFSET))
    }

    #[inline]
    pub fn get_counter_owner_id(&self, counter_id: i32) -> Result<i64> {
        self.validate_id(counter_id)?;
        Ok(self
            .values
            .get_long_relaxed(counter_offset(counter_id) + COUNTER_OWNER_ID_OFFSET))
    }

    #[inline]
    pub fn get_counter_reference_id(&self, counter_id: i32) -> Result<i64> {
        self.validate_id(counter_id)?;
        Ok(self
            .values
            .get_long_relaxed(counter_offset(counter_id) + COUNTER_REFERENCE_ID_OFFSET))
    }

    #[inline]
    pub fn get_counter_state(&self, counter_id: i32) -> Result<i32> {
        self.validate_id(counter_id)?;
        Ok(self
            .metadata
            .get_int_acquire(metadata_offset(counter_id) + COUNTER_STATE_OFFSET))
    }

    #[inline]
    pub fn get_counter_type_id(&self, counter_id: i32) -> Result<i32> {
        self.validate_id(counter_id)?;
        Ok(self
            .metadata
            .get_int_relaxed(metadata_offset(counter_id) + COUNTER_TYPE_ID_OFFSET))
    }

    #[inline]
    pub fn get_free_for_reuse_deadline_ms(&self, counter_id: i32) -> Result<i64> {
        self.validate_id(counter_id)?;
        Ok(self
            .metadata
            .get_long_acquire(metadata_offset(counter_id) + COUNTER_FREE_FOR_REUSE_DEADLINE_OFFSET))
    }

    pub fn get_counter_label(&self, counter_id: i32) -> Result<String> {
        Ok(self.as_agrona()?.get_counter_label(counter_id)?)
    }

    pub fn get_counter_key(&self, counter_id: i32) -> Result<[u8; COUNTER_MAX_KEY_LENGTH]> {
        let mut key = [0u8; COUNTER_MAX_KEY_LENGTH];
        self.as_agrona()?.get_counter_key(counter_id, &mut key)?;
        Ok(key)
    }

    /// Iterate over all allocated counters: `(counter_id, type_id, key_buffer, label)`.
    pub fn for_each<F>(&self, mut f: F)
    where
        F: FnMut(i32, i32, &[u8], &str),
    {
        if let Ok(reader) = self.as_agrona() {
            reader.for_each_metadata(|id, type_id, key_view, label| {
                f(id, type_id, key_view.as_slice(), label);
            });
        }
    }

    pub fn find_by_type_id_and_registration_id(&self, type_id: i32, registration_id: i64) -> i32 {
        self.as_agrona()
            .map(|r| r.find_by_type_id_and_registration_id(type_id, registration_id))
            .unwrap_or(NULL_VALUE)
    }

    /// Iterate over all allocated counters matching `type_id`: `(counter_id, key_buffer, label)`.
    pub fn for_each_with_type_id<F>(&self, type_id: i32, mut f: F)
    where
        F: FnMut(i32, UnsafeBufferRef<'_>, &str),
    {
        if let Ok(reader) = self.as_agrona() {
            reader.for_each_with_type_id(type_id, |id, key_view, label| {
                f(id, key_view, label);
            });
        }
    }

    /// Returns the first allocated counter ID matching `type_id` and `predicate(key_buffer)`,
    /// or `NULL_VALUE` (`-1`) if none match.
    pub fn find_by_type_id_and_key<F>(&self, type_id: i32, predicate: F) -> i32
    where
        F: FnMut(UnsafeBufferRef<'_>) -> bool,
    {
        self.as_agrona()
            .map(|r| r.find_by_type_id_and_key(type_id, predicate))
            .unwrap_or(NULL_VALUE)
    }
}

/// Lightweight handle to a single 64-bit counter in shared memory,
/// backed by [`agrona::concurrent::status::AtomicCounter`].
#[derive(Debug, Clone, Copy)]
pub struct AtomicCounter {
    values: AtomicBuffer,
    id: i32,
    value_offset: usize,
}

impl AtomicCounter {
    pub fn new(values: AtomicBuffer, id: i32) -> Result<Self> {
        let ac = AgronaAtomicCounter::new(values.as_unsafe_buffer(), id)?;
        Ok(Self {
            values,
            id,
            value_offset: ac.value_offset(),
        })
    }

    #[inline]
    pub fn id(&self) -> i32 {
        self.id
    }

    #[inline]
    pub fn get(&self) -> i64 {
        self.values.get_long_acquire(self.value_offset)
    }

    #[inline]
    pub fn get_plain(&self) -> i64 {
        self.values.get_long_relaxed(self.value_offset)
    }

    #[inline]
    pub fn get_weak(&self) -> i64 {
        self.values.get_long_relaxed(self.value_offset)
    }

    #[inline]
    pub fn set(&self, value: i64) {
        self.values.put_long_release(self.value_offset, value);
    }

    #[inline]
    pub fn set_ordered(&self, value: i64) {
        self.values.put_long_release(self.value_offset, value);
    }

    #[inline]
    pub fn set_plain(&self, value: i64) {
        self.values.put_long_relaxed(self.value_offset, value);
    }

    #[inline]
    pub fn increment(&self) -> i64 {
        self.values.get_and_add_long(self.value_offset, 1)
    }

    #[inline]
    pub fn increment_ordered(&self) -> i64 {
        let cur = self.values.get_long_relaxed(self.value_offset);
        self.values
            .put_long_release(self.value_offset, cur.wrapping_add(1));
        cur
    }

    #[inline]
    pub fn decrement(&self) -> i64 {
        self.values.get_and_add_long(self.value_offset, -1)
    }

    #[inline]
    pub fn get_and_add(&self, value: i64) -> i64 {
        self.values.get_and_add_long(self.value_offset, value)
    }

    #[inline]
    pub fn get_and_add_ordered(&self, value: i64) -> i64 {
        let cur = self.values.get_long_relaxed(self.value_offset);
        self.values
            .put_long_release(self.value_offset, cur.wrapping_add(value));
        cur
    }

    #[inline]
    pub fn get_and_set(&self, value: i64) -> i64 {
        self.values.get_and_set_long(self.value_offset, value)
    }

    #[inline]
    pub fn cas(&self, expected: i64, updated: i64) -> bool {
        self.values.cas_long(self.value_offset, expected, updated)
    }

    #[inline]
    pub fn propose_max(&self, proposed_value: i64) -> bool {
        let mut cur = self.values.get_long_volatile(self.value_offset);
        while cur < proposed_value {
            if self.values.cas_long(self.value_offset, cur, proposed_value) {
                return true;
            }
            cur = self.values.get_long_volatile(self.value_offset);
        }
        false
    }

    #[inline]
    pub fn propose_max_ordered(&self, proposed_value: i64) -> bool {
        let cur = self.values.get_long_relaxed(self.value_offset);
        if cur < proposed_value {
            self.values
                .put_long_release(self.value_offset, proposed_value);
            true
        } else {
            false
        }
    }
}

/// Allocator and lifecycle manager for shared-memory counters,
/// backed by [`agrona::concurrent::status::CountersManager`].
pub struct CountersManager {
    inner: AgronaCountersManager<UnsafeBuffer, UnsafeBuffer, Arc<dyn EpochClock>>,
    reader_view: CountersReader,
}

impl CountersManager {
    pub fn new(
        metadata: AtomicBuffer,
        values: AtomicBuffer,
        cached_clock: Arc<dyn EpochClock>,
        free_to_reuse_timeout_ms: i64,
    ) -> Result<Self> {
        let reader_view = CountersReader::new(metadata, values)?;
        let inner = AgronaCountersManager::with_clock(
            metadata.as_unsafe_buffer(),
            values.as_unsafe_buffer(),
            CounterCharset::Utf8,
            cached_clock,
            free_to_reuse_timeout_ms,
        )?;
        Ok(Self { inner, reader_view })
    }

    #[inline]
    pub fn reader(&self) -> CountersReader {
        self.reader_view.clone()
    }

    #[inline]
    pub fn max_counter_id(&self) -> i32 {
        self.inner.reader().max_counter_id()
    }

    pub fn allocate(&mut self, type_id: i32, key: &[u8], label: &str) -> Result<i32> {
        Ok(self.inner.allocate_raw(type_id, key, label.as_bytes())?)
    }

    pub fn new_counter(&mut self, type_id: i32, key: &[u8], label: &str) -> Result<AtomicCounter> {
        let id = self.allocate(type_id, key, label)?;
        AtomicCounter::new(self.reader_view.values, id)
    }

    pub fn set_counter_registration_id(
        &mut self,
        counter_id: i32,
        registration_id: i64,
    ) -> Result<()> {
        Ok(self
            .inner
            .set_counter_registration_id(counter_id, registration_id)?)
    }

    pub fn set_counter_owner_id(&mut self, counter_id: i32, owner_id: i64) -> Result<()> {
        Ok(self.inner.set_counter_owner_id(counter_id, owner_id)?)
    }

    pub fn set_counter_reference_id(&mut self, counter_id: i32, reference_id: i64) -> Result<()> {
        Ok(self
            .inner
            .set_counter_reference_id(counter_id, reference_id)?)
    }

    pub fn update_label(&mut self, counter_id: i32, label: &str) -> Result<()> {
        Ok(self.inner.set_counter_label(counter_id, label)?)
    }

    pub fn append_to_label(&mut self, counter_id: i32, value: &str) -> Result<()> {
        Ok(self.inner.append_to_label(counter_id, value)?)
    }

    pub fn free(&mut self, counter_id: i32) -> Result<()> {
        Ok(self.inner.free(counter_id)?)
    }

    #[inline]
    pub fn atomic_counter(&self, counter_id: i32) -> Result<AtomicCounter> {
        self.reader_view.validate_id(counter_id)?;
        AtomicCounter::new(self.reader_view.values, counter_id)
    }

    pub fn new_position(&mut self, label: &str) -> Result<UnsafeBufferPosition<UnsafeBuffer>> {
        Ok(self.inner.new_position(label)?)
    }

    pub fn new_position_with_type(
        &mut self,
        type_id: i32,
        label: &str,
    ) -> Result<UnsafeBufferPosition<UnsafeBuffer>> {
        Ok(self.inner.new_position_with_type(type_id, label)?)
    }

    pub fn new_position_with_key<F>(
        &mut self,
        label: &str,
        type_id: i32,
        key_writer: F,
    ) -> Result<UnsafeBufferPosition<UnsafeBuffer>>
    where
        F: FnMut(&mut [u8; COUNTER_MAX_KEY_LENGTH]),
    {
        Ok(self.inner.new_position_with_key(label, type_id, key_writer)?)
    }
}
