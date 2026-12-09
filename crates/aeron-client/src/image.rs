use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use aeron_common::bitutil::{align, is_aligned};
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::error::Result;
use aeron_common::logbuffer::descriptor::{
    active_transport_count, compute_term_id_from_position, end_of_stream_position,
    index_by_position, initial_term_id, is_publication_revoked, mtu_length, position_bits_to_shift,
    raw_tail_active_volatile,
};
use aeron_common::logbuffer::frame_descriptor::{
    frame_length_volatile, frame_term_id, is_padding_frame,
};
use aeron_common::logbuffer::term_block_scanner::scan as block_scan;
use aeron_common::logbuffer::term_reader::{
    controlled_read_bounded_with_close, read_bounded_with_close,
};
use aeron_common::logbuffer::{ControlledAction, Header, LogBuffers};
use aeron_common::protocol::{DATA_HEADER_LENGTH, FRAME_ALIGNMENT};

use crate::client_conductor::ClientConductorInner;

struct PollGuard<'a>(&'a AtomicBool);

impl<'a> PollGuard<'a> {
    #[inline]
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for PollGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Subscription-side stream image representing one remote or local publication session.
pub struct Image {
    conductor: Option<Arc<ClientConductorInner>>,
    correlation_id: i64,
    subscription_registration_id: i64,
    session_id: i32,
    stream_id: i32,
    join_position: i64,
    initial_term_id: i32,
    term_length: usize,
    term_length_mask: usize,
    position_bits_to_shift: usize,
    source_identity: String,
    subscriber_position: AtomicCounter,
    log_buffers: Option<LogBuffers>,
    term_buffers: [AtomicBuffer; 3],
    meta_data: AtomicBuffer,
    is_closed: AtomicBool,
    polling: AtomicBool,
    final_position: AtomicI64,
    eos_position: AtomicI64,
    is_revoked: AtomicBool,
}

impl Image {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conductor: Arc<ClientConductorInner>,
        correlation_id: i64,
        subscription_registration_id: i64,
        session_id: i32,
        stream_id: i32,
        subscriber_position: AtomicCounter,
        log_buffers: LogBuffers,
        source_identity: String,
    ) -> Self {
        Self::new_inner(
            Some(conductor),
            correlation_id,
            subscription_registration_id,
            session_id,
            stream_id,
            subscriber_position,
            log_buffers,
            source_identity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_standalone(
        correlation_id: i64,
        subscription_registration_id: i64,
        session_id: i32,
        stream_id: i32,
        subscriber_position: AtomicCounter,
        log_buffers: LogBuffers,
        source_identity: impl Into<String>,
    ) -> Self {
        Self::new_inner(
            None,
            correlation_id,
            subscription_registration_id,
            session_id,
            stream_id,
            subscriber_position,
            log_buffers,
            source_identity.into(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        conductor: Option<Arc<ClientConductorInner>>,
        correlation_id: i64,
        subscription_registration_id: i64,
        session_id: i32,
        stream_id: i32,
        subscriber_position: AtomicCounter,
        log_buffers: LogBuffers,
        source_identity: String,
    ) -> Self {
        let meta_data = log_buffers.meta_data();
        let term_length = log_buffers.term_length();
        let term_length_mask = term_length - 1;
        let position_bits_to_shift = position_bits_to_shift(term_length);
        let initial_term = initial_term_id(meta_data);
        let join_position = subscriber_position.get();
        let term_buffers = *log_buffers.term_buffers();

        Self {
            conductor,
            correlation_id,
            subscription_registration_id,
            session_id,
            stream_id,
            join_position,
            initial_term_id: initial_term,
            term_length,
            term_length_mask,
            position_bits_to_shift,
            source_identity,
            subscriber_position,
            log_buffers: Some(log_buffers),
            term_buffers,
            meta_data,
            is_closed: AtomicBool::new(false),
            polling: AtomicBool::new(false),
            final_position: AtomicI64::new(join_position),
            eos_position: AtomicI64::new(i64::MAX),
            is_revoked: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn correlation_id(&self) -> i64 {
        self.correlation_id
    }

    #[inline]
    pub fn subscription_registration_id(&self) -> i64 {
        self.subscription_registration_id
    }

    #[inline]
    pub fn session_id(&self) -> i32 {
        self.session_id
    }

    #[inline]
    pub fn stream_id(&self) -> i32 {
        self.stream_id
    }

    #[inline]
    pub fn join_position(&self) -> i64 {
        self.join_position
    }

    #[inline]
    pub fn initial_term_id(&self) -> i32 {
        self.initial_term_id
    }

    #[inline]
    pub fn term_buffer_length(&self) -> usize {
        self.term_length
    }

    #[inline]
    pub fn mtu_length(&self) -> usize {
        mtu_length(self.meta_data) as usize
    }

    #[inline]
    pub fn position_bits_to_shift(&self) -> usize {
        self.position_bits_to_shift
    }

    #[inline]
    pub fn source_identity(&self) -> &str {
        &self.source_identity
    }

    #[inline]
    pub fn subscriber_position_id(&self) -> i32 {
        self.subscriber_position.id()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn position(&self) -> i64 {
        if self.is_closed() {
            self.final_position.load(Ordering::Acquire)
        } else {
            self.subscriber_position.get()
        }
    }

    #[inline]
    pub fn set_position(&self, new_position: i64) {
        assert!(
            new_position >= 0 && is_aligned(new_position as usize, FRAME_ALIGNMENT),
            "new_position must be non-negative and frame-aligned: {new_position}"
        );
        if !self.is_closed() {
            self.subscriber_position.set_ordered(new_position);
        }
    }

    #[inline]
    pub fn end_of_stream_position(&self) -> i64 {
        if self.is_closed() {
            self.eos_position.load(Ordering::Acquire)
        } else {
            end_of_stream_position(self.meta_data)
        }
    }

    #[inline]
    pub fn is_end_of_stream(&self) -> bool {
        if self.is_closed() {
            return self.final_position.load(Ordering::Acquire)
                >= self.eos_position.load(Ordering::Acquire);
        }
        self.subscriber_position.get() >= end_of_stream_position(self.meta_data)
    }

    #[inline]
    pub fn active_transport_count(&self) -> i32 {
        if self.is_closed() {
            0
        } else {
            active_transport_count(self.meta_data)
        }
    }

    #[inline]
    pub fn is_publication_revoked(&self) -> bool {
        if self.is_closed() {
            self.is_revoked.load(Ordering::Acquire)
        } else {
            is_publication_revoked(self.meta_data)
        }
    }

    pub fn active_term_raw_tail(&self) -> i64 {
        raw_tail_active_volatile(self.meta_data)
    }

    pub fn reject(&self, reason: &str) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let pos = self.position();
        if let Some(conductor) = &self.conductor {
            conductor.reject_image(self.correlation_id, pos, reason)
        } else {
            Ok(())
        }
    }

    pub(crate) fn close_and_linger(&self) -> LogBuffers {
        if !self.is_closed.load(Ordering::Acquire) {
            self.final_position
                .store(self.subscriber_position.get(), Ordering::Release);
            self.eos_position
                .store(end_of_stream_position(self.meta_data), Ordering::Release);
            self.is_revoked
                .store(is_publication_revoked(self.meta_data), Ordering::Release);
            self.is_closed.store(true, Ordering::Release);
        }
        self.log_buffers
            .as_ref()
            .expect("Image log_buffers missing")
            .clone()
    }

    #[inline]
    fn active_term_buffer(&self, position: i64) -> AtomicBuffer {
        self.term_buffers[index_by_position(position, self.position_bits_to_shift)]
    }

    /// Non-destructive readiness check at an explicit stream position.
    ///
    /// Returns `true` when at least one committed non-padding fragment is readable at `position`.
    pub fn has_available_data_at(&self, position: i64) -> bool {
        if self.is_closed()
            || position < 0
            || !is_aligned(position as usize, FRAME_ALIGNMENT)
        {
            return false;
        }
        let mut pos = position;
        for _ in 0..=(self.term_length / FRAME_ALIGNMENT) {
            let term_idx = index_by_position(pos, self.position_bits_to_shift);
            let offset = (pos as usize) & self.term_length_mask;
            if offset + DATA_HEADER_LENGTH > self.term_length {
                return false;
            }
            let term_buf = self.term_buffers[term_idx];
            let flen = frame_length_volatile(term_buf, offset);
            if flen < DATA_HEADER_LENGTH as i32 {
                return false;
            }
            let aligned_len = align(flen as usize, FRAME_ALIGNMENT);
            let Some(end) = offset.checked_add(aligned_len) else {
                return false;
            };
            if end > self.term_length {
                return false;
            }
            let expected_term_id =
                compute_term_id_from_position(pos, self.position_bits_to_shift, self.initial_term_id);
            if frame_term_id(term_buf, offset) != expected_term_id {
                return false;
            }
            if is_padding_frame(term_buf, offset) {
                let Some(next) = pos.checked_add(aligned_len as i64) else {
                    return false;
                };
                pos = next;
                continue;
            }
            return true;
        }
        false
    }

    #[inline]
    pub fn has_available_data(&self) -> bool {
        self.has_available_data_at(self.position())
    }

    #[inline]
    pub fn poll<F>(&self, handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header),
    {
        if self.is_closed() || fragment_limit == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let initial_position = self.subscriber_position.get();
        if initial_position < 0 {
            return 0;
        }
        let initial_offset = (initial_position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(initial_position);
        let mut header = Header::with_bits_to_shift(self.initial_term_id, self.position_bits_to_shift);

        read_bounded_with_close(
            term_buffer,
            initial_offset,
            term_buffer.len(),
            fragment_limit,
            &mut header,
            handler,
            initial_position,
            &self.subscriber_position,
            &self.is_closed,
        )
    }

    #[inline]
    pub fn controlled_poll<F>(&self, handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header) -> ControlledAction,
    {
        if self.is_closed() || fragment_limit == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let initial_position = self.subscriber_position.get();
        if initial_position < 0 {
            return 0;
        }
        let initial_offset = (initial_position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(initial_position);
        let mut header = Header::with_bits_to_shift(self.initial_term_id, self.position_bits_to_shift);

        let (count, _) = controlled_read_bounded_with_close(
            term_buffer,
            initial_offset,
            term_buffer.len(),
            fragment_limit,
            &mut header,
            handler,
            initial_position,
            &self.subscriber_position,
            &self.is_closed,
        );
        count
    }

    #[inline]
    pub fn bounded_poll<F>(&self, handler: F, limit_position: i64, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header),
    {
        if self.is_closed() || fragment_limit == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let initial_position = self.subscriber_position.get();
        if initial_position < 0 || initial_position >= limit_position {
            return 0;
        }
        let initial_offset = (initial_position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(initial_position);
        let max_offset = (initial_offset as i64)
            .saturating_add(limit_position.saturating_sub(initial_position))
            .min(term_buffer.len() as i64) as usize;
        let mut header = Header::with_bits_to_shift(self.initial_term_id, self.position_bits_to_shift);

        read_bounded_with_close(
            term_buffer,
            initial_offset,
            max_offset,
            fragment_limit,
            &mut header,
            handler,
            initial_position,
            &self.subscriber_position,
            &self.is_closed,
        )
    }

    #[inline]
    pub fn bounded_controlled_poll<F>(
        &self,
        handler: F,
        limit_position: i64,
        fragment_limit: usize,
    ) -> usize
    where
        F: FnMut(&[u8], &Header) -> ControlledAction,
    {
        if self.is_closed() || fragment_limit == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let initial_position = self.subscriber_position.get();
        if initial_position < 0 || initial_position >= limit_position {
            return 0;
        }
        let initial_offset = (initial_position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(initial_position);
        let max_offset = (initial_offset as i64)
            .saturating_add(limit_position.saturating_sub(initial_position))
            .min(term_buffer.len() as i64) as usize;
        let mut header = Header::with_bits_to_shift(self.initial_term_id, self.position_bits_to_shift);

        let (count, _) = controlled_read_bounded_with_close(
            term_buffer,
            initial_offset,
            max_offset,
            fragment_limit,
            &mut header,
            handler,
            initial_position,
            &self.subscriber_position,
            &self.is_closed,
        );
        count
    }

    #[inline]
    pub fn block_poll<F>(&self, mut handler: F, block_length_limit: usize) -> usize
    where
        F: FnMut(&[u8], i32, usize),
    {
        if self.is_closed() || block_length_limit == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let position = self.subscriber_position.get();
        if position < 0 {
            return 0;
        }
        let term_offset = (position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(position);
        let limit_offset = term_offset
            .saturating_add(block_length_limit)
            .min(term_buffer.len());
        let resulting_offset = block_scan(term_buffer, term_offset, limit_offset);
        if resulting_offset > term_buffer.len() {
            return 0;
        }
        let length = resulting_offset.saturating_sub(term_offset);

        if length > 0 {
            let term_id = aeron_common::logbuffer::descriptor::compute_term_id_from_position(
                position,
                self.position_bits_to_shift,
                self.initial_term_id,
            );
            let slice = unsafe { term_buffer.as_slice(term_offset, length) };
            handler(slice, term_id, term_offset);
            if !self.is_closed() {
                self.subscriber_position.set_ordered(position + length as i64);
            }
        }

        length
    }

    #[inline]
    pub fn raw_poll<F>(&self, mut raw_block_handler: F, max_length: usize) -> usize
    where
        F: FnMut(AtomicBuffer, usize, usize, i32, i32),
    {
        if self.is_closed() || max_length == 0 {
            return 0;
        }
        let Some(_poll_guard) = PollGuard::try_acquire(&self.polling) else {
            return 0;
        };
        let position = self.subscriber_position.get();
        if position < 0 {
            return 0;
        }
        let term_offset = (position as usize) & self.term_length_mask;
        let term_buffer = self.active_term_buffer(position);
        let limit_offset = term_offset
            .saturating_add(max_length)
            .min(term_buffer.len());
        let resulting_offset = block_scan(term_buffer, term_offset, limit_offset);
        if resulting_offset > term_buffer.len() {
            return 0;
        }
        let length = resulting_offset.saturating_sub(term_offset);

        if length > 0 {
            let term_id = aeron_common::logbuffer::descriptor::compute_term_id_from_position(
                position,
                self.position_bits_to_shift,
                self.initial_term_id,
            );
            raw_block_handler(term_buffer, term_offset, length, self.session_id, term_id);
            if !self.is_closed() {
                self.subscriber_position.set_ordered(position + length as i64);
            }
        }

        length
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if let (Some(conductor), Some(logs)) = (&self.conductor, self.log_buffers.take()) {
            conductor.linger_log_buffers_if_off_thread(logs);
        }
    }
}
