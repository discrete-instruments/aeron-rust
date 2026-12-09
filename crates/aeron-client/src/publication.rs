use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use agrona::concurrent::CachePadded;

use aeron_common::bitutil::{align, is_aligned, SIZE_OF_LONG};
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter, CountersReader};
use aeron_common::counters::{find_local_sockaddrs, ChannelEndpointStatus};
use aeron_common::error::{
    AeronError, OfferError, Result, ADMIN_ACTION, BACK_PRESSURED, CLOSED, MAX_POSITION_EXCEEDED,
    NOT_CONNECTED,
};
use aeron_common::logbuffer::descriptor::{
    active_term_count, compute_fragmented_frame_length, compute_position,
    compute_term_begin_position, default_frame_header, index_by_term_count, initial_term_id,
    initialise_tail_with_term_id, is_connected as log_is_connected, mtu_length, pack_tail,
    position_bits_to_shift, raw_tail_volatile, rotate_log, term_id, term_offset,
    LOG_ACTIVE_TERM_COUNT_OFFSET, TERM_TAIL_COUNTERS_OFFSET,
};
use aeron_common::logbuffer::frame_descriptor::{
    compute_max_message_length, frame_length_ordered, set_frame_flags, set_frame_type,
    BEGIN_FRAG_FLAG, END_FRAG_FLAG, PADDING_FRAME_TYPE,
};
use aeron_common::logbuffer::{BufferClaim, HeaderWriter, LogBuffers};
use aeron_common::protocol::{
    DataHeader, DATA_HEADER_LENGTH, DATA_RESERVED_VALUE_OFFSET, FRAME_ALIGNMENT, HDR_TYPE_DATA,
};

use crate::client_conductor::ClientConductorInner;

enum ReservedValue<'a> {
    None,
    Fixed(i64),
    Supplier(&'a mut dyn FnMut(AtomicBuffer, usize, usize) -> i64),
}

impl ReservedValue<'_> {
    #[inline]
    fn write(&mut self, term_buffer: AtomicBuffer, frame_offset: usize, frame_length: usize) {
        match self {
            Self::None => {}
            Self::Fixed(rv) => term_buffer.put_long(frame_offset + DATA_RESERVED_VALUE_OFFSET, *rv),
            Self::Supplier(f) => {
                let rv = f(term_buffer, frame_offset, frame_length);
                term_buffer.put_long(frame_offset + DATA_RESERVED_VALUE_OFFSET, rv);
            }
        }
    }
}

/// Thread-safe multi-producer publication (`Send + Sync`).
pub struct ConcurrentPublication {
    conductor: Option<Arc<ClientConductorInner>>,
    counters_reader: Option<CountersReader>,
    channel: String,
    stream_id: i32,
    session_id: i32,
    original_registration_id: i64,
    registration_id: i64,
    channel_status_id: i32,
    position_limit: AtomicCounter,
    term_buffers: [AtomicBuffer; 3],
    log_meta_data: AtomicBuffer,
    log_buffers: LogBuffers,
    header_writer: HeaderWriter,
    initial_term_id: i32,
    term_buffer_length: usize,
    max_message_length: usize,
    max_payload_length: usize,
    max_possible_position: i64,
    position_bits_to_shift: usize,
    is_closed: CachePadded<AtomicBool>,
    revoke_on_close: CachePadded<AtomicBool>,
}

impl ConcurrentPublication {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conductor: Option<Arc<ClientConductorInner>>,
        counters_reader: Option<CountersReader>,
        channel: String,
        stream_id: i32,
        session_id: i32,
        position_limit: AtomicCounter,
        channel_status_id: i32,
        log_buffers: LogBuffers,
        original_registration_id: i64,
        registration_id: i64,
    ) -> Self {
        let log_meta_data = log_buffers.meta_data();
        let term_buffer_length = log_buffers.term_length();
        let max_message_length = compute_max_message_length(term_buffer_length);
        let max_payload_length = (mtu_length(log_meta_data) as usize).saturating_sub(DATA_HEADER_LENGTH);
        let max_possible_position = (term_buffer_length as i64) * (1i64 << 31);
        let initial_term = initial_term_id(log_meta_data);
        let pos_bits = position_bits_to_shift(term_buffer_length);
        let header_writer = HeaderWriter::new(default_frame_header(log_meta_data));
        let term_buffers = *log_buffers.term_buffers();

        Self {
            conductor,
            counters_reader,
            channel,
            stream_id,
            session_id,
            original_registration_id,
            registration_id,
            channel_status_id,
            position_limit,
            term_buffers,
            log_meta_data,
            log_buffers,
            header_writer,
            initial_term_id: initial_term,
            term_buffer_length,
            max_message_length,
            max_payload_length,
            max_possible_position,
            position_bits_to_shift: pos_bits,
            is_closed: CachePadded::new(AtomicBool::new(false)),
            revoke_on_close: CachePadded::new(AtomicBool::new(false)),
        }
    }

    pub fn new_standalone(
        channel: impl Into<String>,
        stream_id: i32,
        session_id: i32,
        position_limit: AtomicCounter,
        log_buffers: LogBuffers,
        registration_id: i64,
    ) -> Self {
        Self::new(
            None,
            None,
            channel.into(),
            stream_id,
            session_id,
            position_limit,
            ChannelEndpointStatus::NO_ID_ALLOCATED,
            log_buffers,
            registration_id,
            registration_id,
        )
    }

    #[inline]
    pub fn registration_id(&self) -> i64 {
        self.registration_id
    }

    #[inline]
    pub fn original_registration_id(&self) -> i64 {
        self.original_registration_id
    }

    #[inline]
    pub fn is_original(&self) -> bool {
        self.original_registration_id == self.registration_id
    }

    #[inline]
    pub fn position_bits_to_shift(&self) -> usize {
        self.position_bits_to_shift
    }

    #[inline]
    pub fn max_possible_position(&self) -> i64 {
        self.max_possible_position
    }

    pub fn local_socket_addresses(&self) -> Vec<String> {
        self.counters_reader
            .as_ref()
            .map(|cr| find_local_sockaddrs(cr, self.channel_status_id))
            .unwrap_or_default()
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
    pub fn channel(&self) -> &str {
        &self.channel
    }

    #[inline]
    pub fn initial_term_id(&self) -> i32 {
        self.initial_term_id
    }

    #[inline]
    pub fn term_buffer_length(&self) -> usize {
        self.term_buffer_length
    }

    #[inline]
    pub fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    #[inline]
    pub fn max_payload_length(&self) -> usize {
        self.max_payload_length
    }

    #[inline]
    pub fn position_limit_id(&self) -> i32 {
        self.position_limit.id()
    }

    #[inline]
    pub fn channel_status_id(&self) -> i32 {
        self.channel_status_id
    }

    pub fn channel_status(&self) -> i64 {
        if self.is_closed() || self.channel_status_id == ChannelEndpointStatus::NO_ID_ALLOCATED {
            return ChannelEndpointStatus::NO_ID_ALLOCATED as i64;
        }
        self.counters_reader
            .as_ref()
            .and_then(|cr| cr.get_counter_value(self.channel_status_id).ok())
            .unwrap_or(ChannelEndpointStatus::NO_ID_ALLOCATED as i64)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire)
            || self.conductor.as_ref().is_some_and(|c| c.is_closed())
    }

    #[inline]
    pub fn is_connected(&self) -> bool {
        !self.is_closed() && log_is_connected(self.log_meta_data)
    }

    #[inline]
    pub fn position(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        let term_count = active_term_count(self.log_meta_data);
        let index = index_by_term_count(term_count);
        let raw_tail = raw_tail_volatile(self.log_meta_data, index);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, self.term_buffer_length as i32);
        compute_position(tid, toff, self.position_bits_to_shift, self.initial_term_id)
    }

    #[inline]
    pub fn available_window(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        self.position_limit.get() - self.position()
    }

    #[inline]
    pub fn position_limit(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        self.position_limit.get()
    }

    pub fn revoke_on_close(&self) {
        self.revoke_on_close.store(true, Ordering::Release);
    }

    pub fn revoke(&self) -> Result<()> {
        self.revoke_on_close.store(true, Ordering::Release);
        self.close()
    }

    pub fn close(&self) -> Result<()> {
        if !self.is_closed.swap(true, Ordering::AcqRel) {
            if let Some(conductor) = &self.conductor {
                let revoke = self.revoke_on_close.load(Ordering::Acquire);
                conductor.release_publication(
                    self.original_registration_id,
                    self.registration_id,
                    revoke,
                    self.log_buffers.clone(),
                )?;
            }
        }
        Ok(())
    }

    pub fn async_add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_add_destination(self.original_registration_id, endpoint_channel)
    }

    pub fn async_remove_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_remove_destination(self.original_registration_id, endpoint_channel)
    }

    pub fn async_remove_destination_by_id(&self, destination_registration_id: i64) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_remove_destination_by_id(
            self.original_registration_id,
            destination_registration_id,
        )
    }

    pub fn add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.add_destination(self.original_registration_id, endpoint_channel)
    }

    pub fn remove_destination(&self, endpoint_channel: &str) -> Result<()> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.remove_destination(self.original_registration_id, endpoint_channel)
    }

    pub fn remove_destination_by_id(&self, destination_registration_id: i64) -> Result<()> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.remove_destination_by_id(self.original_registration_id, destination_registration_id)
    }

    #[inline]
    pub fn offer(&self, buffer: &[u8]) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_raw(buffer, None))
    }

    #[inline]
    pub fn offer_with_reserved_value(
        &self,
        buffer: &[u8],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_raw(buffer, reserved_value))
    }

    #[inline]
    pub fn offer_two(
        &self,
        buf1: &[u8],
        buf2: &[u8],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_vectored_raw(&[buf1, buf2], reserved_value))
    }

    #[inline]
    pub fn offer_vectored(
        &self,
        bufs: &[&[u8]],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_vectored_raw(bufs, reserved_value))
    }

    #[inline]
    pub fn offer_raw(&self, buffer: &[u8], reserved_value: Option<i64>) -> i64 {
        self.offer_vectored_raw(&[buffer], reserved_value)
    }

    #[inline]
    pub fn offer_with_reserved_value_supplier<F>(
        &self,
        buffer: &[u8],
        mut reserved_value_supplier: F,
    ) -> std::result::Result<i64, OfferError>
    where
        F: FnMut(AtomicBuffer, usize, usize) -> i64,
    {
        OfferError::from_position(self.offer_vectored_internal(
            &[buffer],
            ReservedValue::Supplier(&mut reserved_value_supplier),
        ))
    }

    #[inline]
    pub fn offer_vectored_raw(&self, bufs: &[&[u8]], reserved_value: Option<i64>) -> i64 {
        let rv = match reserved_value {
            Some(v) => ReservedValue::Fixed(v),
            None => ReservedValue::None,
        };
        self.offer_vectored_internal(bufs, rv)
    }

    #[inline]
    fn offer_vectored_internal(&self, bufs: &[&[u8]], reserved_value: ReservedValue<'_>) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        let length: usize = bufs
            .iter()
            .try_fold(0usize, |acc, b| acc.checked_add(b.len()))
            .expect("vectored length overflow");
        assert!(
            length <= self.max_message_length,
            "message length {length} exceeds max_message_length {}",
            self.max_message_length
        );

        let limit = self.position_limit.get();
        let term_count = active_term_count(self.log_meta_data);
        let index = index_by_term_count(term_count);
        let term_buffer = self.term_buffers[index];
        let tail_counter_offset = TERM_TAIL_COUNTERS_OFFSET + (index * SIZE_OF_LONG);
        let raw_tail = self.log_meta_data.get_long_volatile(tail_counter_offset);
        let toff = term_offset(raw_tail, term_buffer.len() as i32);
        let tid = term_id(raw_tail);

        if term_count != tid.wrapping_sub(self.initial_term_id) {
            return ADMIN_ACTION;
        }

        let position = compute_position(tid, toff, self.position_bits_to_shift, self.initial_term_id);
        if position < limit {
            if length <= self.max_payload_length {
                self.append_unfragmented(term_buffer, tail_counter_offset, bufs, length, reserved_value)
            } else {
                self.append_fragmented(term_buffer, tail_counter_offset, bufs, length, reserved_value)
            }
        } else {
            self.back_pressure_status(position, length)
        }
    }

    #[inline]
    pub fn try_claim(
        &self,
        length: usize,
    ) -> std::result::Result<(i64, BufferClaim<'_>), OfferError> {
        if self.is_closed() {
            return Err(OfferError::Closed);
        }
        assert!(
            length <= self.max_payload_length,
            "claim length {length} exceeds max_payload_length {}",
            self.max_payload_length
        );

        let limit = self.position_limit.get();
        let term_count = active_term_count(self.log_meta_data);
        let index = index_by_term_count(term_count);
        let term_buffer = self.term_buffers[index];
        let tail_counter_offset = TERM_TAIL_COUNTERS_OFFSET + (index * SIZE_OF_LONG);
        let raw_tail = self.log_meta_data.get_long_volatile(tail_counter_offset);
        let toff = term_offset(raw_tail, term_buffer.len() as i32);
        let tid = term_id(raw_tail);

        if term_count != tid.wrapping_sub(self.initial_term_id) {
            return Err(OfferError::AdminAction);
        }

        let position = compute_position(tid, toff, self.position_bits_to_shift, self.initial_term_id);
        if position >= limit {
            return OfferError::from_position(self.back_pressure_status(position, length))
                .map(|_| unreachable!());
        }

        let frame_length = length + DATA_HEADER_LENGTH;
        let aligned_length = align(frame_length, FRAME_ALIGNMENT);
        let term_len = term_buffer.len() as i32;

        let claimed_tail = self
            .log_meta_data
            .get_and_add_long(tail_counter_offset, aligned_length as i64);
        let claimed_tid = term_id(claimed_tail);
        let claimed_toff = term_offset(claimed_tail, term_len);
        let resulting_offset = claimed_toff + aligned_length as i32;
        let new_pos = compute_position(
            claimed_tid,
            resulting_offset,
            self.position_bits_to_shift,
            self.initial_term_id,
        );

        if resulting_offset > term_len {
            let err_pos = self.handle_end_of_log(term_buffer, term_len, claimed_tid, claimed_toff, new_pos);
            OfferError::from_position(err_pos).map(|_| unreachable!())
        } else {
            self.header_writer
                .write(term_buffer, claimed_toff as usize, frame_length as i32, claimed_tid);
            let claim = BufferClaim::wrap(term_buffer, claimed_toff as usize, frame_length);
            Ok((new_pos, claim))
        }
    }

    #[inline]
    fn append_unfragmented(
        &self,
        term_buffer: AtomicBuffer,
        tail_counter_offset: usize,
        bufs: &[&[u8]],
        length: usize,
        mut reserved_value: ReservedValue<'_>,
    ) -> i64 {
        let frame_length = length + DATA_HEADER_LENGTH;
        let aligned_length = align(frame_length, FRAME_ALIGNMENT);
        let term_len = term_buffer.len() as i32;

        let raw_tail = self
            .log_meta_data
            .get_and_add_long(tail_counter_offset, aligned_length as i64);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, term_len);
        let resulting_offset = toff + aligned_length as i32;
        let position = compute_position(tid, resulting_offset, self.position_bits_to_shift, self.initial_term_id);

        if resulting_offset > term_len {
            return self.handle_end_of_log(term_buffer, term_len, tid, toff, position);
        }

        let offset = toff as usize;
        self.header_writer
            .write(term_buffer, offset, frame_length as i32, tid);

        let mut payload_off = offset + DATA_HEADER_LENGTH;
        for b in bufs {
            if !b.is_empty() {
                // SAFETY: slot was claimed exclusively via tail FAA and stays unpublished until frame_length_ordered.
                unsafe { term_buffer.copy_from_slice_plain(payload_off, b) };
                payload_off += b.len();
            }
        }

        reserved_value.write(term_buffer, offset, frame_length);

        frame_length_ordered(term_buffer, offset, frame_length as i32);
        position
    }

    #[inline]
    fn append_fragmented(
        &self,
        term_buffer: AtomicBuffer,
        tail_counter_offset: usize,
        bufs: &[&[u8]],
        length: usize,
        mut reserved_value: ReservedValue<'_>,
    ) -> i64 {
        let framed_length = compute_fragmented_frame_length(length, self.max_payload_length);
        let term_len = term_buffer.len() as i32;

        let raw_tail = self
            .log_meta_data
            .get_and_add_long(tail_counter_offset, framed_length as i64);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, term_len);
        let resulting_offset = toff + framed_length as i32;
        let position = compute_position(tid, resulting_offset, self.position_bits_to_shift, self.initial_term_id);

        if resulting_offset > term_len {
            return self.handle_end_of_log(term_buffer, term_len, tid, toff, position);
        }

        let mut frame_offset = toff as usize;
        let mut flags = BEGIN_FRAG_FLAG;
        let mut remaining = length;
        let mut buf_idx = 0usize;
        let mut buf_pos = 0usize;

        while remaining > 0 {
            let bytes_to_write = remaining.min(self.max_payload_length);
            let frame_length = bytes_to_write + DATA_HEADER_LENGTH;
            let aligned_length = align(frame_length, FRAME_ALIGNMENT);

            self.header_writer
                .write(term_buffer, frame_offset, frame_length as i32, tid);

            let mut written = 0usize;
            let mut payload_off = frame_offset + DATA_HEADER_LENGTH;
            while written < bytes_to_write {
                let slice = bufs[buf_idx];
                let avail = slice.len() - buf_pos;
                if avail == 0 {
                    buf_idx += 1;
                    buf_pos = 0;
                    continue;
                }
                let take = (bytes_to_write - written).min(avail);
                // SAFETY: fragment slot was claimed exclusively via tail FAA and stays unpublished until frame_length_ordered.
                unsafe {
                    term_buffer.copy_from_slice_plain(payload_off, &slice[buf_pos..buf_pos + take]);
                }
                payload_off += take;
                written += take;
                buf_pos += take;
            }

            if remaining <= self.max_payload_length {
                flags |= END_FRAG_FLAG;
            }
            set_frame_flags(term_buffer, frame_offset, flags);

            reserved_value.write(term_buffer, frame_offset, frame_length);

            frame_length_ordered(term_buffer, frame_offset, frame_length as i32);

            flags = 0;
            frame_offset += aligned_length;
            remaining -= bytes_to_write;
        }

        position
    }

    fn handle_end_of_log(
        &self,
        term_buffer: AtomicBuffer,
        term_length: i32,
        tid: i32,
        toff: i32,
        position: i64,
    ) -> i64 {
        if toff < term_length {
            let offset = toff as usize;
            let padding_length = term_length - toff;
            self.header_writer
                .write(term_buffer, offset, padding_length, tid);
            set_frame_type(term_buffer, offset, PADDING_FRAME_TYPE);
            frame_length_ordered(term_buffer, offset, padding_length);
        }

        if position >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }

        rotate_log(
            self.log_meta_data,
            tid.wrapping_sub(self.initial_term_id),
            tid,
        );

        ADMIN_ACTION
    }

    fn back_pressure_status(&self, current_position: i64, message_length: usize) -> i64 {
        let framed = compute_fragmented_frame_length(message_length, self.max_payload_length);
        if current_position + framed as i64 >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }
        if log_is_connected(self.log_meta_data) {
            BACK_PRESSURED
        } else {
            NOT_CONNECTED
        }
    }
}

impl Drop for ConcurrentPublication {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Single-writer exclusive publication (`Send`, NOT `Sync` via `&mut self` publish methods).
pub struct ExclusivePublication {
    conductor: Option<Arc<ClientConductorInner>>,
    counters_reader: Option<CountersReader>,
    channel: String,
    stream_id: i32,
    session_id: i32,
    registration_id: i64,
    channel_status_id: i32,
    position_limit: AtomicCounter,
    position_limit_cache: i64,
    term_buffers: [AtomicBuffer; 3],
    log_meta_data: AtomicBuffer,
    log_buffers: LogBuffers,
    header_writer: HeaderWriter,
    initial_term_id: i32,
    term_buffer_length: usize,
    max_message_length: usize,
    max_payload_length: usize,
    max_possible_position: i64,
    position_bits_to_shift: usize,
    term_id: i32,
    term_offset: usize,
    active_partition_index: usize,
    term_begin_position: i64,
    is_closed: bool,
    revoke_on_close: bool,
}

impl ExclusivePublication {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conductor: Option<Arc<ClientConductorInner>>,
        counters_reader: Option<CountersReader>,
        channel: String,
        stream_id: i32,
        session_id: i32,
        position_limit: AtomicCounter,
        channel_status_id: i32,
        log_buffers: LogBuffers,
        registration_id: i64,
    ) -> Self {
        let log_meta_data = log_buffers.meta_data();
        let term_buffer_length = log_buffers.term_length();
        let max_message_length = compute_max_message_length(term_buffer_length);
        let max_payload_length = (mtu_length(log_meta_data) as usize).saturating_sub(DATA_HEADER_LENGTH);
        let max_possible_position = (term_buffer_length as i64) * (1i64 << 31);
        let initial_term = initial_term_id(log_meta_data);
        let pos_bits = position_bits_to_shift(term_buffer_length);
        let header_writer = HeaderWriter::new(default_frame_header(log_meta_data));
        let term_buffers = *log_buffers.term_buffers();

        let term_count = active_term_count(log_meta_data);
        let active_partition_index = index_by_term_count(term_count);
        let raw_tail = raw_tail_volatile(log_meta_data, active_partition_index);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, term_buffer_length as i32) as usize;
        let term_begin_position = compute_term_begin_position(tid, pos_bits, initial_term);

        Self {
            conductor,
            counters_reader,
            channel,
            stream_id,
            session_id,
            registration_id,
            channel_status_id,
            position_limit,
            position_limit_cache: i64::MIN,
            term_buffers,
            log_meta_data,
            log_buffers,
            header_writer,
            initial_term_id: initial_term,
            term_buffer_length,
            max_message_length,
            max_payload_length,
            max_possible_position,
            position_bits_to_shift: pos_bits,
            term_id: tid,
            term_offset: toff,
            active_partition_index,
            term_begin_position,
            is_closed: false,
            revoke_on_close: false,
        }
    }

    pub fn new_standalone(
        channel: impl Into<String>,
        stream_id: i32,
        session_id: i32,
        position_limit: AtomicCounter,
        log_buffers: LogBuffers,
        registration_id: i64,
    ) -> Self {
        Self::new(
            None,
            None,
            channel.into(),
            stream_id,
            session_id,
            position_limit,
            ChannelEndpointStatus::NO_ID_ALLOCATED,
            log_buffers,
            registration_id,
        )
    }

    #[inline]
    pub fn registration_id(&self) -> i64 {
        self.registration_id
    }

    #[inline]
    pub fn original_registration_id(&self) -> i64 {
        self.registration_id
    }

    #[inline]
    pub fn is_original(&self) -> bool {
        true
    }

    #[inline]
    pub fn channel_status_id(&self) -> i32 {
        self.channel_status_id
    }

    #[inline]
    pub fn position_limit_id(&self) -> i32 {
        self.position_limit.id()
    }

    #[inline]
    fn ensure_position_limit(&mut self, position: i64) -> bool {
        if position < self.position_limit_cache {
            return true;
        }
        let limit = self.position_limit.get();
        self.position_limit_cache = limit;
        position < limit
    }

    #[inline]
    pub fn position_limit(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        self.position_limit.get()
    }

    #[inline]
    pub fn max_possible_position(&self) -> i64 {
        self.max_possible_position
    }

    pub fn local_socket_addresses(&self) -> Vec<String> {
        self.counters_reader
            .as_ref()
            .map(|cr| find_local_sockaddrs(cr, self.channel_status_id))
            .unwrap_or_default()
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
    pub fn channel(&self) -> &str {
        &self.channel
    }

    #[inline]
    pub fn initial_term_id(&self) -> i32 {
        self.initial_term_id
    }

    #[inline]
    pub fn term_id(&self) -> i32 {
        self.term_id
    }

    #[inline]
    pub fn term_offset(&self) -> usize {
        self.term_offset
    }

    #[inline]
    pub fn position_bits_to_shift(&self) -> usize {
        self.position_bits_to_shift
    }

    #[inline]
    pub fn term_buffer_length(&self) -> usize {
        self.term_buffer_length
    }

    #[inline]
    pub fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    #[inline]
    pub fn max_payload_length(&self) -> usize {
        self.max_payload_length
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed || self.conductor.as_ref().is_some_and(|c| c.is_closed())
    }

    #[inline]
    pub fn is_connected(&self) -> bool {
        !self.is_closed() && log_is_connected(self.log_meta_data)
    }

    #[inline]
    pub fn position(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        self.term_begin_position + self.term_offset as i64
    }

    #[inline]
    pub fn available_window(&self) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        self.position_limit.get() - (self.term_begin_position + self.term_offset as i64)
    }

    pub fn channel_status(&self) -> i64 {
        if self.is_closed() || self.channel_status_id == ChannelEndpointStatus::NO_ID_ALLOCATED {
            return ChannelEndpointStatus::NO_ID_ALLOCATED as i64;
        }
        self.counters_reader
            .as_ref()
            .and_then(|cr| cr.get_counter_value(self.channel_status_id).ok())
            .unwrap_or(ChannelEndpointStatus::NO_ID_ALLOCATED as i64)
    }

    pub fn revoke_on_close(&mut self) {
        self.revoke_on_close = true;
    }

    pub fn revoke(&mut self) -> Result<()> {
        self.revoke_on_close = true;
        self.close()
    }

    pub fn close(&mut self) -> Result<()> {
        if !self.is_closed {
            self.is_closed = true;
            if let Some(conductor) = &self.conductor {
                conductor.release_publication(
                    self.registration_id,
                    self.registration_id,
                    self.revoke_on_close,
                    self.log_buffers.clone(),
                )?;
            }
        }
        Ok(())
    }

    pub fn async_add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_add_destination(self.registration_id, endpoint_channel)
    }

    pub fn async_remove_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_remove_destination(self.registration_id, endpoint_channel)
    }

    pub fn async_remove_destination_by_id(&self, destination_registration_id: i64) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.start_remove_destination_by_id(
            self.registration_id,
            destination_registration_id,
        )
    }

    pub fn add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.add_destination(self.registration_id, endpoint_channel)
    }

    pub fn remove_destination(&self, endpoint_channel: &str) -> Result<()> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.remove_destination(self.registration_id, endpoint_channel)
    }

    pub fn remove_destination_by_id(&self, destination_registration_id: i64) -> Result<()> {
        if self.is_closed() {
            return Err(AeronError::Closed("publication is closed".into()));
        }
        let conductor = self
            .conductor
            .as_ref()
            .ok_or_else(|| aeron_common::AeronError::IllegalState("no conductor attached".into()))?;
        conductor.remove_destination_by_id(self.registration_id, destination_registration_id)
    }

    #[inline]
    pub fn offer(&mut self, buffer: &[u8]) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_raw(buffer, None))
    }

    #[inline]
    pub fn offer_with_reserved_value(
        &mut self,
        buffer: &[u8],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_raw(buffer, reserved_value))
    }

    #[inline]
    pub fn offer_two(
        &mut self,
        buf1: &[u8],
        buf2: &[u8],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_vectored_raw(&[buf1, buf2], reserved_value))
    }

    #[inline]
    pub fn offer_vectored(
        &mut self,
        bufs: &[&[u8]],
        reserved_value: Option<i64>,
    ) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_vectored_raw(bufs, reserved_value))
    }

    #[inline]
    pub fn offer_with_reserved_value_supplier<F>(
        &mut self,
        buffer: &[u8],
        mut reserved_value_supplier: F,
    ) -> std::result::Result<i64, OfferError>
    where
        F: FnMut(AtomicBuffer, usize, usize) -> i64,
    {
        OfferError::from_position(self.offer_vectored_internal(
            &[buffer],
            ReservedValue::Supplier(&mut reserved_value_supplier),
        ))
    }

    #[inline]
    pub fn offer_raw(&mut self, buffer: &[u8], reserved_value: Option<i64>) -> i64 {
        self.offer_vectored_raw(&[buffer], reserved_value)
    }

    #[inline]
    pub fn offer_vectored_raw(&mut self, bufs: &[&[u8]], reserved_value: Option<i64>) -> i64 {
        let rv = match reserved_value {
            Some(v) => ReservedValue::Fixed(v),
            None => ReservedValue::None,
        };
        self.offer_vectored_internal(bufs, rv)
    }

    #[inline]
    fn offer_vectored_internal(&mut self, bufs: &[&[u8]], reserved_value: ReservedValue<'_>) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        let length: usize = bufs
            .iter()
            .try_fold(0usize, |acc, b| acc.checked_add(b.len()))
            .expect("vectored length overflow");
        assert!(
            length <= self.max_message_length,
            "message length {length} exceeds max_message_length {}",
            self.max_message_length
        );

        let position = self.term_begin_position + self.term_offset as i64;
        if position >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }
        if self.ensure_position_limit(position) {
            if self.term_offset >= self.term_buffer_length {
                self.rotate_term();
            }
            let tail_counter_offset =
                TERM_TAIL_COUNTERS_OFFSET + (self.active_partition_index * SIZE_OF_LONG);
            let term_buffer = self.term_buffers[self.active_partition_index];

            let resulting_offset = if length <= self.max_payload_length {
                self.append_unfragmented(term_buffer, tail_counter_offset, bufs, length, reserved_value)
            } else {
                self.append_fragmented(term_buffer, tail_counter_offset, bufs, length, reserved_value)
            };

            self.new_position(resulting_offset)
        } else {
            self.back_pressure_status(position, length)
        }
    }

    #[inline]
    pub fn try_claim(
        &mut self,
        length: usize,
    ) -> std::result::Result<(i64, BufferClaim<'_>), OfferError> {
        if self.is_closed() {
            return Err(OfferError::Closed);
        }
        assert!(
            length <= self.max_payload_length,
            "claim length {length} exceeds max_payload_length {}",
            self.max_payload_length
        );

        let position = self.term_begin_position + self.term_offset as i64;
        if position >= self.max_possible_position {
            return Err(OfferError::MaxPositionExceeded);
        }
        if !self.ensure_position_limit(position) {
            return OfferError::from_position(self.back_pressure_status(position, length))
                .map(|_| unreachable!());
        }
        if self.term_offset >= self.term_buffer_length {
            self.rotate_term();
        }

        let tail_counter_offset =
            TERM_TAIL_COUNTERS_OFFSET + (self.active_partition_index * SIZE_OF_LONG);
        let term_buffer = self.term_buffers[self.active_partition_index];
        let frame_length = length + DATA_HEADER_LENGTH;
        let aligned_length = align(frame_length, FRAME_ALIGNMENT);
        let term_len = term_buffer.len();
        let resulting_offset = self.term_offset + aligned_length;

        self.log_meta_data.put_long_release(
            tail_counter_offset,
            pack_tail(self.term_id, resulting_offset as i32),
        );

        if resulting_offset > term_len {
            let err_pos = self.handle_end_of_log_and_new_pos(term_buffer, term_len);
            OfferError::from_position(err_pos).map(|_| unreachable!())
        } else {
            let claimed_off = self.term_offset;
            self.header_writer
                .write(term_buffer, claimed_off, frame_length as i32, self.term_id);
            self.term_offset = resulting_offset;
            let new_pos = self.term_begin_position + resulting_offset as i64;
            let claim = BufferClaim::wrap(term_buffer, claimed_off, frame_length);
            Ok((new_pos, claim))
        }
    }

    /// Appends a padding frame with `length` payload bytes (`length + 32` total bytes aligned to 32)
    /// into the current term. Passing `0` appends a 32-byte padding header frame.
    #[inline]
    pub fn append_padding(&mut self, length: usize) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.append_padding_raw(length))
    }

    #[inline]
    pub fn append_padding_raw(&mut self, length: usize) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }
        assert!(
            length <= compute_fragmented_frame_length(self.max_message_length, self.max_payload_length)
                && length <= self.term_buffer_length - DATA_HEADER_LENGTH,
            "padding length {length} exceeds allowed padding capacity"
        );

        let position = self.term_begin_position + self.term_offset as i64;
        if position >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }
        if self.ensure_position_limit(position) {
            if self.term_offset >= self.term_buffer_length {
                self.rotate_term();
            }
            let tail_counter_offset =
                TERM_TAIL_COUNTERS_OFFSET + (self.active_partition_index * SIZE_OF_LONG);
            let term_buffer = self.term_buffers[self.active_partition_index];
            let frame_length = length + DATA_HEADER_LENGTH;
            let aligned_length = align(frame_length, FRAME_ALIGNMENT);
            let term_len = term_buffer.len();
            let resulting_offset = self.term_offset + aligned_length;

            self.log_meta_data.put_long_release(
                tail_counter_offset,
                pack_tail(self.term_id, resulting_offset as i32),
            );

            if resulting_offset > term_len {
                self.handle_end_of_log_and_new_pos(term_buffer, term_len)
            } else {
                let offset = self.term_offset;
                self.header_writer
                    .write(term_buffer, offset, frame_length as i32, self.term_id);
                set_frame_type(term_buffer, offset, PADDING_FRAME_TYPE);
                frame_length_ordered(term_buffer, offset, frame_length as i32);
                self.new_position(Some(resulting_offset))
            }
        } else {
            self.back_pressure_status(position, length)
        }
    }

    /// Validates that `buffer` is properly formatted for [`Self::offer_block`].
    pub fn validate_block(&self, buffer: &[u8]) -> Result<()> {
        if buffer.len() < DATA_HEADER_LENGTH || !is_aligned(buffer.len(), FRAME_ALIGNMENT) {
            return Err(AeronError::IllegalArgument(format!(
                "block length {} must be >= {} and a multiple of {}",
                buffer.len(),
                DATA_HEADER_LENGTH,
                FRAME_ALIGNMENT
            )));
        }
        let expected_offset = if self.term_offset >= self.term_buffer_length {
            0
        } else {
            self.term_offset
        };
        let remaining = self.term_buffer_length - expected_offset;
        if buffer.len() > remaining {
            return Err(AeronError::IllegalArgument(format!(
                "invalid block length {}, remaining space in term is {remaining}",
                buffer.len()
            )));
        }
        let expected_term_id = if self.term_offset >= self.term_buffer_length {
            self.term_id.wrapping_add(1)
        } else {
            self.term_id
        };
        let dh = DataHeader::decode(unsafe { AtomicBuffer::from_slice(buffer) }, 0);
        if dh.term_offset != expected_offset as i32
            || dh.session_id != self.session_id
            || dh.stream_id != self.stream_id
            || dh.term_id != expected_term_id
            || dh.header_type != HDR_TYPE_DATA
        {
            return Err(AeronError::IllegalArgument(format!(
                "improperly formatted block: termOffset={} (expected={}), sessionId={} (expected={}), streamId={} (expected={}), termId={} (expected={}), frameType={} (expected={})",
                dh.term_offset,
                expected_offset,
                dh.session_id,
                self.session_id,
                dh.stream_id,
                self.stream_id,
                dh.term_id,
                expected_term_id,
                dh.header_type,
                HDR_TYPE_DATA,
            )));
        }
        Ok(())
    }

    /// Offers a block of pre-formatted message fragments directly into the current term.
    #[inline]
    pub fn offer_block(&mut self, buffer: &[u8]) -> std::result::Result<i64, OfferError> {
        OfferError::from_position(self.offer_block_raw(buffer))
    }

    #[inline]
    pub fn offer_block_raw(&mut self, buffer: &[u8]) -> i64 {
        if self.is_closed() {
            return CLOSED;
        }

        let position = self.term_begin_position + self.term_offset as i64;
        if position >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }
        if self.ensure_position_limit(position) {
            if let Err(err) = self.validate_block(buffer) {
                panic!("{err}");
            }
            if self.term_offset >= self.term_buffer_length {
                self.rotate_term();
            }
            let tail_counter_offset =
                TERM_TAIL_COUNTERS_OFFSET + (self.active_partition_index * SIZE_OF_LONG);
            let term_buffer = self.term_buffers[self.active_partition_index];
            let resulting_offset = self.term_offset + buffer.len();

            self.log_meta_data.put_long_release(
                tail_counter_offset,
                pack_tail(self.term_id, resulting_offset as i32),
            );

            let src = unsafe { AtomicBuffer::from_slice(buffer) };
            if buffer.len() > DATA_HEADER_LENGTH {
                term_buffer.put_bytes(
                    self.term_offset + DATA_HEADER_LENGTH,
                    &buffer[DATA_HEADER_LENGTH..],
                );
            }
            term_buffer.put_long(self.term_offset + 24, src.get_long(24));
            term_buffer.put_long(self.term_offset + 16, src.get_long(16));
            term_buffer.put_long(self.term_offset + 8, src.get_long(8));
            term_buffer.put_int(self.term_offset + 4, src.get_int(4));
            term_buffer.put_int_release(self.term_offset, src.get_int(0));

            self.new_position(Some(resulting_offset))
        } else {
            self.back_pressure_status(position, buffer.len())
        }
    }

    fn new_position(&mut self, resulting_offset: Option<usize>) -> i64 {
        if let Some(off) = resulting_offset {
            self.term_offset = off;
            return self.term_begin_position + off as i64;
        }
        if self.term_begin_position + self.term_buffer_length as i64 >= self.max_possible_position {
            self.term_offset = self.term_buffer_length;
            return MAX_POSITION_EXCEEDED;
        }
        self.rotate_term();
        ADMIN_ACTION
    }

    fn handle_end_of_log_and_new_pos(&mut self, term_buffer: AtomicBuffer, term_length: usize) -> i64 {
        self.handle_end_of_log(term_buffer, term_length);
        self.new_position(None)
    }

    fn rotate_term(&mut self) {
        let next_index = (self.active_partition_index + 1) % 3;
        let next_term_id = self.term_id.wrapping_add(1);
        self.active_partition_index = next_index;
        self.term_offset = 0;
        self.term_id = next_term_id;
        self.term_begin_position += self.term_buffer_length as i64;

        let term_count = next_term_id.wrapping_sub(self.initial_term_id);
        initialise_tail_with_term_id(self.log_meta_data, next_index, next_term_id);
        self.log_meta_data
            .put_int_release(LOG_ACTIVE_TERM_COUNT_OFFSET, term_count);
    }

    fn handle_end_of_log(&self, term_buffer: AtomicBuffer, term_length: usize) {
        if self.term_offset < term_length {
            let offset = self.term_offset;
            let padding_length = (term_length - offset) as i32;
            self.header_writer
                .write(term_buffer, offset, padding_length, self.term_id);
            set_frame_type(term_buffer, offset, PADDING_FRAME_TYPE);
            frame_length_ordered(term_buffer, offset, padding_length);
        }
    }

    #[inline]
    fn append_unfragmented(
        &self,
        term_buffer: AtomicBuffer,
        tail_counter_offset: usize,
        bufs: &[&[u8]],
        length: usize,
        mut reserved_value: ReservedValue<'_>,
    ) -> Option<usize> {
        let frame_length = length + DATA_HEADER_LENGTH;
        let aligned_length = align(frame_length, FRAME_ALIGNMENT);
        let term_len = term_buffer.len();
        let resulting_offset = self.term_offset + aligned_length;

        self.log_meta_data.put_long_release(
            tail_counter_offset,
            pack_tail(self.term_id, resulting_offset as i32),
        );

        if resulting_offset > term_len {
            self.handle_end_of_log(term_buffer, term_len);
            return None;
        }

        let offset = self.term_offset;
        self.header_writer
            .write_exclusive_uncommitted(term_buffer, offset, frame_length as i32, self.term_id);

        let mut payload_off = offset + DATA_HEADER_LENGTH;
        for b in bufs {
            if !b.is_empty() {
                // SAFETY: exclusive publication owns [offset..resulting_offset); commit_exclusive publishes via release.
                unsafe { term_buffer.copy_from_slice_plain(payload_off, b) };
                payload_off += b.len();
            }
        }

        reserved_value.write(term_buffer, offset, frame_length);

        self.header_writer.commit_exclusive(
            term_buffer,
            offset,
            frame_length as i32,
            aeron_common::protocol::DATA_UNFRAGMENTED,
        );
        Some(resulting_offset)
    }

    #[inline]
    fn append_fragmented(
        &self,
        term_buffer: AtomicBuffer,
        tail_counter_offset: usize,
        bufs: &[&[u8]],
        length: usize,
        mut reserved_value: ReservedValue<'_>,
    ) -> Option<usize> {
        let framed_length = compute_fragmented_frame_length(length, self.max_payload_length);
        let term_len = term_buffer.len();
        let resulting_offset = self.term_offset + framed_length;

        self.log_meta_data.put_long_release(
            tail_counter_offset,
            pack_tail(self.term_id, resulting_offset as i32),
        );

        if resulting_offset > term_len {
            self.handle_end_of_log(term_buffer, term_len);
            return None;
        }

        let mut frame_offset = self.term_offset;
        let mut flags = BEGIN_FRAG_FLAG;
        let mut remaining = length;
        let mut buf_idx = 0usize;
        let mut buf_pos = 0usize;

        while remaining > 0 {
            let bytes_to_write = remaining.min(self.max_payload_length);
            let frame_length = bytes_to_write + DATA_HEADER_LENGTH;
            let aligned_length = align(frame_length, FRAME_ALIGNMENT);

            self.header_writer.write_exclusive_uncommitted(
                term_buffer,
                frame_offset,
                frame_length as i32,
                self.term_id,
            );

            let mut written = 0usize;
            let mut payload_off = frame_offset + DATA_HEADER_LENGTH;
            while written < bytes_to_write {
                let slice = bufs[buf_idx];
                let avail = slice.len() - buf_pos;
                if avail == 0 {
                    buf_idx += 1;
                    buf_pos = 0;
                    continue;
                }
                let take = (bytes_to_write - written).min(avail);
                // SAFETY: exclusive publication owns the claimed fragment until commit_exclusive's release store.
                unsafe {
                    term_buffer.copy_from_slice_plain(payload_off, &slice[buf_pos..buf_pos + take]);
                }
                payload_off += take;
                written += take;
                buf_pos += take;
            }

            if remaining <= self.max_payload_length {
                flags |= END_FRAG_FLAG;
            }

            reserved_value.write(term_buffer, frame_offset, frame_length);

            self.header_writer
                .commit_exclusive(term_buffer, frame_offset, frame_length as i32, flags);

            flags = 0;
            frame_offset += aligned_length;
            remaining -= bytes_to_write;
        }

        Some(resulting_offset)
    }

    fn back_pressure_status(&self, current_position: i64, message_length: usize) -> i64 {
        let framed = compute_fragmented_frame_length(message_length, self.max_payload_length);
        if current_position + framed as i64 >= self.max_possible_position {
            return MAX_POSITION_EXCEEDED;
        }
        if log_is_connected(self.log_meta_data) {
            BACK_PRESSURED
        } else {
            NOT_CONNECTED
        }
    }
}

impl Drop for ExclusivePublication {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
