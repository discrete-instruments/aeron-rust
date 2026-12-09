use agrona::buffer::{UnsafeBuffer, UnsafeBufferRef};
use agrona::concurrent::ringbuffer::{
    ManyToOneRingBuffer as AgronaManyToOneRingBuffer, RecordDescriptor, RingBuffer as AgronaRingBuffer,
    RingBufferClaim as AgronaRingBufferClaim, RingBufferDescriptor,
};
use agrona::concurrent::Action;

use crate::concurrent::AtomicBuffer;
use crate::error::Result;

/// Trailer descriptor offsets relative to `capacity` (matching `aeron_rb.h` / `RingBufferDescriptor`).
pub const TRAILER_LENGTH: usize = RingBufferDescriptor::TRAILER_LENGTH; // 768 bytes
pub const TAIL_POSITION_OFFSET: usize = RingBufferDescriptor::TAIL_POSITION_OFFSET; // 128
pub const HEAD_CACHE_POSITION_OFFSET: usize = RingBufferDescriptor::HEAD_CACHE_POSITION_OFFSET; // 256
pub const HEAD_POSITION_OFFSET: usize = RingBufferDescriptor::HEAD_POSITION_OFFSET; // 384
pub const CORRELATION_COUNTER_OFFSET: usize = RingBufferDescriptor::CORRELATION_COUNTER_OFFSET; // 512
pub const CONSUMER_HEARTBEAT_OFFSET: usize = RingBufferDescriptor::CONSUMER_HEARTBEAT_OFFSET; // 640

pub const RECORD_HEADER_LENGTH: usize = RecordDescriptor::HEADER_LENGTH; // 8
pub const RECORD_ALIGNMENT: usize = RecordDescriptor::ALIGNMENT; // 8
pub const LENGTH_OFFSET: usize = 0;
pub const TYPE_OFFSET: usize = 4;
pub const PADDING_MSG_TYPE_ID: i32 = agrona::concurrent::ringbuffer::PADDING_MSG_TYPE_ID; // -1
pub const MIN_CAPACITY: usize = AgronaManyToOneRingBuffer::<UnsafeBuffer>::MIN_CAPACITY; // 16

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteResult {
    Success,
    Full,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAction {
    Abort,
    Break,
    Commit,
    Continue,
}

/// RAII claim on a [`ManyToOneRingBuffer`], backed by [`agrona::concurrent::ringbuffer::RingBufferClaim`].
///
/// Automatically aborts (turning the slot into a padding record) on `Drop` if neither `commit()`
/// nor `abort()` was called, preventing a panicked or early-returning producer from wedging the ring.
pub struct RingBufferClaim<'a> {
    inner: AgronaRingBufferClaim<'a, AgronaManyToOneRingBuffer<UnsafeBuffer>>,
    raw_buffer: AtomicBuffer,
}

impl<'a> RingBufferClaim<'a> {
    #[inline]
    pub fn buffer(&self) -> AtomicBuffer {
        self.raw_buffer
            .sub_buffer(self.inner.offset(), self.inner.len())
    }

    #[inline]
    pub fn offset(&self) -> usize {
        self.inner.offset()
    }

    #[inline]
    pub fn raw_buffer(&self) -> AtomicBuffer {
        self.raw_buffer
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[inline]
    pub fn put_bytes(&mut self, rel_offset: usize, src: &[u8]) -> Result<()> {
        Ok(self.inner.put_bytes(rel_offset, src)?)
    }

    #[inline]
    pub fn set_memory(&mut self, rel_offset: usize, length: usize, value: u8) -> Result<()> {
        Ok(self.inner.set_memory(rel_offset, length, value)?)
    }

    /// # Safety
    /// Caller must ensure exclusive access while this claim is held before `commit`/`abort`,
    /// and that no concurrent unblocking overwrites the slot.
    #[inline]
    pub unsafe fn data_mut(&mut self) -> &mut [u8] {
        self.raw_buffer
            .as_mut_slice(self.inner.offset(), self.inner.len())
    }

    #[inline]
    pub fn commit(self) -> bool {
        self.inner.commit().is_ok()
    }

    #[inline]
    pub fn abort(self) -> bool {
        self.inner.abort().is_ok()
    }
}

/// Lock-free many-producer, single-consumer ring buffer backed by
/// [`agrona::concurrent::ringbuffer::ManyToOneRingBuffer`].
pub struct ManyToOneRingBuffer {
    inner: AgronaManyToOneRingBuffer<UnsafeBuffer>,
    raw_buffer: AtomicBuffer,
}

impl Clone for ManyToOneRingBuffer {
    fn clone(&self) -> Self {
        Self::new(self.raw_buffer).expect("valid existing ManyToOneRingBuffer")
    }
}

impl std::fmt::Debug for ManyToOneRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManyToOneRingBuffer")
            .field("capacity", &self.capacity())
            .field("max_message_length", &self.max_message_length())
            .finish()
    }
}

impl ManyToOneRingBuffer {
    pub fn new(buffer: AtomicBuffer) -> Result<Self> {
        let inner = AgronaManyToOneRingBuffer::new(buffer.as_unsafe_buffer())?;
        Ok(Self {
            inner,
            raw_buffer: buffer,
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[inline]
    pub fn max_message_length(&self) -> usize {
        self.inner.max_msg_length()
    }

    #[inline]
    pub fn buffer(&self) -> AtomicBuffer {
        self.raw_buffer
    }

    #[inline]
    pub fn next_correlation_id(&self) -> i64 {
        self.inner.next_correlation_id()
    }

    #[inline]
    pub fn consumer_heartbeat_time(&self, now_ms: i64) {
        self.inner.set_consumer_heartbeat_time(now_ms);
    }

    #[inline]
    pub fn consumer_heartbeat_time_value(&self) -> i64 {
        self.inner.consumer_heartbeat_time()
    }

    #[inline]
    pub fn consumer_position(&self) -> i64 {
        self.inner.consumer_position()
    }

    #[inline]
    pub fn producer_position(&self) -> i64 {
        self.inner.producer_position()
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.inner.size()
    }

    #[inline]
    pub fn write(&self, msg_type_id: i32, msg: &[u8]) -> WriteResult {
        match self.inner.write(msg_type_id, msg) {
            Ok(true) => WriteResult::Success,
            Ok(false) => WriteResult::Full,
            Err(_) => WriteResult::Error,
        }
    }

    #[inline]
    pub fn try_claim(&self, msg_type_id: i32, length: usize) -> Result<Option<RingBufferClaim<'_>>> {
        Ok(self
            .inner
            .try_claim_guard(msg_type_id, length)?
            .map(|inner| RingBufferClaim {
                inner,
                raw_buffer: self.raw_buffer,
            }))
    }

    #[inline]
    pub fn commit(&self, msg_offset: usize) -> bool {
        self.inner.commit(msg_offset).is_ok()
    }

    #[inline]
    pub fn abort(&self, msg_offset: usize) -> bool {
        self.inner.abort(msg_offset).is_ok()
    }

    pub fn read<F>(&mut self, mut handler: F, message_count_limit: usize) -> usize
    where
        F: FnMut(i32, UnsafeBufferRef<'_>, usize, usize),
    {
        self.inner.read_fn(
            |msg_type_id, buf, off, len| {
                handler(msg_type_id, buf, off, len);
            },
            message_count_limit,
        )
    }

    /// Single-consumer unchecked read for callers enforcing consumer exclusivity externally.
    ///
    /// # Safety
    /// Must not run concurrently with any other consumer `read`/`controlled_read` on this ring.
    pub unsafe fn read_unchecked<F>(&self, mut handler: F, message_count_limit: usize) -> usize
    where
        F: FnMut(i32, UnsafeBufferRef<'_>, usize, usize),
    {
        self.inner.read_fn(
            |msg_type_id, buf, off, len| {
                handler(msg_type_id, buf, off, len);
            },
            message_count_limit,
        )
    }

    pub fn controlled_read<F>(&mut self, mut handler: F, message_count_limit: usize) -> usize
    where
        F: FnMut(i32, UnsafeBufferRef<'_>, usize, usize) -> ReadAction,
    {
        self.inner.controlled_read_fn(
            |msg_type_id, buf, off, len| match handler(msg_type_id, buf, off, len) {
                ReadAction::Abort => Action::Abort,
                ReadAction::Break => Action::Break,
                ReadAction::Commit => Action::Commit,
                ReadAction::Continue => Action::Continue,
            },
            message_count_limit,
        )
    }

    #[inline]
    pub fn unblock(&self) -> bool {
        self.inner.unblock()
    }
}

pub const fn ring_buffer_required_size(capacity: usize) -> usize {
    capacity + TRAILER_LENGTH
}

pub const fn min_capacity() -> usize {
    MIN_CAPACITY
}

pub const fn max_message_length(capacity: usize) -> usize {
    if capacity <= MIN_CAPACITY {
        0
    } else {
        let eighth = capacity / 8;
        if eighth < RECORD_HEADER_LENGTH {
            RECORD_HEADER_LENGTH
        } else {
            eighth
        }
    }
}

pub const fn trailer_offset_from_capacity(capacity: usize) -> usize {
    capacity
}
