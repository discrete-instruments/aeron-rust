use std::sync::{Arc, Mutex};

use agrona::buffer::{ExpandableArrayBuffer, UnsafeBuffer};
use agrona::concurrent::broadcast::{
    BroadcastBufferDescriptor, BroadcastReceiver as AgronaBroadcastReceiver,
    BroadcastTransmitter as AgronaBroadcastTransmitter, CopyBroadcastReceiver, RecordDescriptor,
};

use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

pub const TRAILER_LENGTH: usize = BroadcastBufferDescriptor::TRAILER_LENGTH; // 128 bytes
pub const TAIL_INTENT_COUNTER_OFFSET: usize = BroadcastBufferDescriptor::TAIL_INTENT_COUNTER_OFFSET;
pub const TAIL_COUNTER_OFFSET: usize = BroadcastBufferDescriptor::TAIL_COUNTER_OFFSET;
pub const LATEST_COUNTER_OFFSET: usize = BroadcastBufferDescriptor::LATEST_COUNTER_OFFSET;

pub const RECORD_HEADER_LENGTH: usize = RecordDescriptor::HEADER_LENGTH; // 8
pub const RECORD_ALIGNMENT: usize = RecordDescriptor::RECORD_ALIGNMENT; // 8
pub const LENGTH_OFFSET: usize = RecordDescriptor::LENGTH_OFFSET;
pub const TYPE_OFFSET: usize = RecordDescriptor::TYPE_OFFSET;
pub const PADDING_MSG_TYPE_ID: i32 = RecordDescriptor::PADDING_MSG_TYPE_ID;
pub const DEFAULT_SCRATCH_BUFFER_LENGTH: usize = CopyBroadcastReceiver::<UnsafeBuffer>::SCRATCH_BUFFER_LENGTH;

/// Broadcast transmitter backed by [`agrona::concurrent::broadcast::BroadcastTransmitter`].
#[derive(Clone)]
pub struct BroadcastTransmitter {
    inner: Arc<Mutex<AgronaBroadcastTransmitter<UnsafeBuffer>>>,
    capacity: usize,
    max_message_length: usize,
}

impl std::fmt::Debug for BroadcastTransmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastTransmitter")
            .field("capacity", &self.capacity)
            .field("max_message_length", &self.max_message_length)
            .finish()
    }
}

impl BroadcastTransmitter {
    pub fn new(buffer: AtomicBuffer) -> Result<Self> {
        let tx = AgronaBroadcastTransmitter::new(buffer.as_unsafe_buffer())?;
        let capacity = tx.capacity();
        let max_message_length = tx.max_msg_length();
        Ok(Self {
            inner: Arc::new(Mutex::new(tx)),
            capacity,
            max_message_length,
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    pub fn transmit(&self, msg_type_id: i32, msg: &[u8]) -> Result<()> {
        let mut guard = self.inner.lock().expect("BroadcastTransmitter mutex poisoned");
        guard.transmit(msg_type_id, msg)?;
        Ok(())
    }

    pub fn transmit_with<F>(&self, msg_type_id: i32, length: usize, encoder: F) -> Result<()>
    where
        F: FnOnce(AtomicBuffer, usize),
    {
        let mut guard = self.inner.lock().expect("BroadcastTransmitter mutex poisoned");
        guard.transmit_with(msg_type_id, length, |buf, payload_offset| {
            encoder(AtomicBuffer::from_unsafe_buffer(*buf), payload_offset);
        })?;
        Ok(())
    }
}

/// Safe broadcast receiver backed by [`agrona::concurrent::broadcast::CopyBroadcastReceiver`].
pub struct BroadcastReceiver {
    inner: CopyBroadcastReceiver<UnsafeBuffer, ExpandableArrayBuffer>,
}

impl BroadcastReceiver {
    pub fn new(buffer: AtomicBuffer) -> Result<Self> {
        let rx = AgronaBroadcastReceiver::new(buffer.as_unsafe_buffer())?;
        Ok(Self {
            inner: CopyBroadcastReceiver::with_scratch(
                rx,
                ExpandableArrayBuffer::with_capacity(DEFAULT_SCRATCH_BUFFER_LENGTH),
            ),
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.receiver().capacity()
    }

    #[inline]
    pub fn lapped_count(&self) -> u64 {
        self.inner.receiver().lapped_count().max(0) as u64
    }

    /// Receive up to one message via safe scratch-copy + post-copy validation.
    /// Returns `Ok(1)` if a message was delivered, `Ok(0)` if empty, or `Err(BroadcastLapped)` if lapped.
    pub fn receive<F>(&mut self, mut handler: F) -> Result<usize>
    where
        F: FnMut(i32, AtomicBuffer, usize, usize),
    {
        self.inner
            .receive_fn(|type_id, buf, off, len| {
                handler(type_id, AtomicBuffer::from_unsafe_buffer(*buf), off, len);
            })
            .map_err(|e| match e {
                agrona::AgronaError::InvalidState(m) if m.contains("keep up") => {
                    AeronError::BroadcastLapped(m)
                }
                other => other.into(),
            })
    }
}
