use agrona::collections::Int2ObjectHashMap;

use aeron_common::bitutil::NULL_VALUE;
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::logbuffer::{ControlledAction, Header};
use aeron_common::protocol::{DATA_HEADER_LENGTH, FLAGS_FIELD_OFFSET, FRAME_LENGTH_FIELD_OFFSET};

pub const INIT_MIN_CAPACITY: usize = 4096;
const MAX_FREE_BUILDER_POOL: usize = 16;

#[repr(C, align(8))]
struct InlineHeader([u8; DATA_HEADER_LENGTH]);

/// Reusable buffer builder for reassembling fragmented Aeron messages.
pub struct BufferBuilder {
    buffer: Vec<u8>,
    max_message_length: usize,
    next_term_offset: i32,
    first_term_offset: i32,
    header_buffer: InlineHeader,
    complete_header: Header,
}

impl Default for BufferBuilder {
    fn default() -> Self {
        Self::new(0)
    }
}

impl BufferBuilder {
    #[inline]
    pub fn new(initial_capacity: usize) -> Self {
        Self::with_max_message_length(initial_capacity, usize::MAX)
    }

    #[inline]
    pub fn with_max_message_length(initial_capacity: usize, max_message_length: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(initial_capacity),
            max_message_length,
            next_term_offset: NULL_VALUE,
            first_term_offset: 0,
            header_buffer: InlineHeader([0u8; DATA_HEADER_LENGTH]),
            complete_header: Header::with_bits_to_shift(0, 0),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }

    #[inline]
    pub fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    #[inline]
    pub fn limit(&self) -> usize {
        self.buffer.len()
    }

    #[inline]
    pub fn set_limit(&mut self, limit: usize) {
        assert!(limit <= self.buffer.len(), "limit out of bounds");
        self.buffer.truncate(limit);
    }

    #[inline]
    pub fn next_term_offset(&self) -> i32 {
        self.next_term_offset
    }

    #[inline]
    pub fn set_next_term_offset(&mut self, offset: i32) -> &mut Self {
        self.next_term_offset = offset;
        self
    }

    #[inline]
    pub fn reset(&mut self) -> &mut Self {
        self.buffer.clear();
        self.next_term_offset = NULL_VALUE;
        self
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.buffer
    }

    #[inline]
    pub fn append_checked(&mut self, data: &[u8]) -> bool {
        let Some(required) = self.buffer.len().checked_add(data.len()) else {
            return false;
        };
        if required > self.max_message_length {
            return false;
        }
        if required > self.buffer.capacity() {
            let mut new_cap = self.buffer.capacity().max(INIT_MIN_CAPACITY);
            while new_cap < required {
                new_cap = new_cap.saturating_add(new_cap >> 1);
            }
            new_cap = new_cap.min(self.max_message_length);
            self.buffer
                .reserve(new_cap.saturating_sub(self.buffer.len()));
        }
        self.buffer.extend_from_slice(data);
        true
    }

    #[inline]
    pub fn append(&mut self, data: &[u8]) -> &mut Self {
        assert!(
            self.append_checked(data),
            "assembled message exceeds max_message_length {}",
            self.max_message_length
        );
        self
    }

    #[inline]
    pub fn capture_header(&mut self, header: &Header) -> &mut Self {
        self.complete_header
            .set_initial_term_id(header.initial_term_id());
        self.complete_header
            .set_position_bits_to_shift(header.position_bits_to_shift());
        self.first_term_offset = header.term_offset();

        header
            .buffer()
            .get_bytes(header.offset(), &mut self.header_buffer.0);
        self
    }

    /// Builds the assembled message slice and completed header using a caller-owned scratch
    /// buffer so `self.header_buffer` stays immutable on `ControlledAction::Abort` and no
    /// self-referential pointer aliases `&self.buffer`.
    #[inline]
    pub fn build_complete_header_into<'a>(
        &'a self,
        last_header: &Header,
        scratch: &'a mut [u8; DATA_HEADER_LENGTH],
    ) -> (&'a [u8], Header) {
        let fragmented_len = last_header
            .next_term_offset()
            .saturating_sub(self.first_term_offset);
        *scratch = self.header_buffer.0;
        let frame_len = (DATA_HEADER_LENGTH + self.buffer.len()) as i32;
        scratch[FRAME_LENGTH_FIELD_OFFSET..FRAME_LENGTH_FIELD_OFFSET + 4]
            .copy_from_slice(&frame_len.to_le_bytes());
        scratch[FLAGS_FIELD_OFFSET] |= last_header.flags();

        let mut hdr = Header::with_bits_to_shift(
            self.complete_header.initial_term_id(),
            self.complete_header.position_bits_to_shift(),
        );
        hdr.set_buffer(unsafe { AtomicBuffer::from_slice(scratch) }, 0);
        hdr.set_fragmented_frame_length(fragmented_len);
        (&self.buffer, hdr)
    }

    #[inline]
    pub fn complete_header(&mut self, last_header: &Header) -> &Header {
        let fragmented_len = last_header
            .next_term_offset()
            .saturating_sub(self.first_term_offset);

        let frame_len = (DATA_HEADER_LENGTH + self.buffer.len()) as i32;
        self.header_buffer.0[FRAME_LENGTH_FIELD_OFFSET..FRAME_LENGTH_FIELD_OFFSET + 4]
            .copy_from_slice(&frame_len.to_le_bytes());
        self.header_buffer.0[FLAGS_FIELD_OFFSET] |= last_header.flags();

        let hdr_ab = unsafe { AtomicBuffer::from_slice(&self.header_buffer.0) };
        self.complete_header.set_buffer(hdr_ab, 0);
        self.complete_header
            .set_fragmented_frame_length(fragmented_len);
        &self.complete_header
    }
}

/// Reassembles fragmented messages for a single `Image` (single session).
pub struct ImageFragmentAssembler<F> {
    delegate: F,
    builder: BufferBuilder,
}

impl<F> ImageFragmentAssembler<F>
where
    F: FnMut(&[u8], &Header),
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self::with_max_message_length(delegate, initial_capacity, usize::MAX)
    }

    pub fn with_max_message_length(
        delegate: F,
        initial_capacity: usize,
        max_message_length: usize,
    ) -> Self {
        Self {
            delegate,
            builder: BufferBuilder::with_max_message_length(initial_capacity, max_message_length),
        }
    }

    pub fn builder_mut(&mut self) -> &mut BufferBuilder {
        &mut self.builder
    }

    pub fn clear(&mut self) {
        self.builder.reset();
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            (self.delegate)(data, header);
        } else if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            self.builder.reset().capture_header(header);
            if self.builder.append_checked(data) {
                self.builder.set_next_term_offset(header.next_term_offset());
            } else {
                self.builder.reset();
            }
        } else if self.builder.next_term_offset() >= 0
            && header.term_offset() == self.builder.next_term_offset()
        {
            if !self.builder.append_checked(data) {
                self.builder.reset();
                return;
            }
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let mut scratch = InlineHeader([0u8; DATA_HEADER_LENGTH]);
                let (assembled, complete_header) =
                    self.builder.build_complete_header_into(header, &mut scratch.0);
                (self.delegate)(assembled, &complete_header);
                self.builder.reset();
            } else {
                self.builder.set_next_term_offset(header.next_term_offset());
            }
        } else {
            self.builder.reset();
        }
    }
}

/// Controlled reassembly for a single `Image`.
pub struct ImageControlledFragmentAssembler<F> {
    delegate: F,
    builder: BufferBuilder,
}

impl<F> ImageControlledFragmentAssembler<F>
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self::with_max_message_length(delegate, initial_capacity, usize::MAX)
    }

    pub fn with_max_message_length(
        delegate: F,
        initial_capacity: usize,
        max_message_length: usize,
    ) -> Self {
        Self {
            delegate,
            builder: BufferBuilder::with_max_message_length(initial_capacity, max_message_length),
        }
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) -> ControlledAction {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            return (self.delegate)(data, header);
        }

        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            self.builder.reset().capture_header(header);
            if self.builder.append_checked(data) {
                self.builder.set_next_term_offset(header.next_term_offset());
            } else {
                self.builder.reset();
            }
            return ControlledAction::Continue;
        }

        if self.builder.next_term_offset() >= 0
            && header.term_offset() == self.builder.next_term_offset()
        {
            let prev_limit = self.builder.limit();
            if !self.builder.append_checked(data) {
                self.builder.reset();
                return ControlledAction::Continue;
            }
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let action = {
                    let mut scratch = InlineHeader([0u8; DATA_HEADER_LENGTH]);
                    let (assembled, complete_header) =
                        self.builder.build_complete_header_into(header, &mut scratch.0);
                    (self.delegate)(assembled, &complete_header)
                };
                if action == ControlledAction::Abort {
                    self.builder.set_limit(prev_limit);
                } else {
                    self.builder.reset();
                }
                return action;
            } else {
                self.builder.set_next_term_offset(header.next_term_offset());
            }
        } else {
            self.builder.reset();
        }

        ControlledAction::Continue
    }
}

/// Reassembles fragmented messages across multiple interleaved sessions on a `Subscription`.
pub struct FragmentAssembler<F> {
    delegate: F,
    initial_capacity: usize,
    max_message_length: usize,
    builders: Int2ObjectHashMap<BufferBuilder>,
    free_pool: Vec<BufferBuilder>,
}

impl<F> FragmentAssembler<F>
where
    F: FnMut(&[u8], &Header),
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self::with_max_message_length(delegate, initial_capacity, usize::MAX)
    }

    pub fn with_max_message_length(
        delegate: F,
        initial_capacity: usize,
        max_message_length: usize,
    ) -> Self {
        Self {
            delegate,
            initial_capacity,
            max_message_length,
            builders: Int2ObjectHashMap::new(),
            free_pool: Vec::new(),
        }
    }

    pub fn delete_session_buffer(&mut self, session_id: i32) {
        if let Some(mut builder) = self.builders.remove(session_id) {
            if self.free_pool.len() < MAX_FREE_BUILDER_POOL {
                builder.reset();
                self.free_pool.push(builder);
            }
        }
    }

    pub fn clear(&mut self) {
        self.builders.clear();
        self.free_pool.clear();
    }

    #[inline]
    pub fn free_pool_len(&self) -> usize {
        self.free_pool.len()
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            (self.delegate)(data, header);
            return;
        }

        let session_id = header.session_id();
        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            if let Some(builder) = self.builders.get_mut(session_id) {
                builder.reset().capture_header(header);
                if builder.append_checked(data) {
                    builder.set_next_term_offset(header.next_term_offset());
                } else {
                    builder.reset();
                }
            } else {
                let mut builder = self.free_pool.pop().unwrap_or_else(|| {
                    BufferBuilder::with_max_message_length(
                        self.initial_capacity,
                        self.max_message_length,
                    )
                });
                builder.max_message_length = self.max_message_length;
                builder.reset().capture_header(header);
                if builder.append_checked(data) {
                    builder.set_next_term_offset(header.next_term_offset());
                } else {
                    builder.reset();
                }
                self.builders.put(session_id, builder);
            }
            return;
        }

        let Some(builder) = self.builders.get_mut(session_id) else {
            return;
        };

        if builder.next_term_offset() >= 0
            && header.term_offset() == builder.next_term_offset()
        {
            if !builder.append_checked(data) {
                builder.reset();
                return;
            }
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let mut scratch = InlineHeader([0u8; DATA_HEADER_LENGTH]);
                let (assembled, complete_header) =
                    builder.build_complete_header_into(header, &mut scratch.0);
                (self.delegate)(assembled, &complete_header);
                builder.reset();
            } else {
                builder.set_next_term_offset(header.next_term_offset());
            }
        } else {
            builder.reset();
        }
    }
}

/// Controlled reassembly across multiple interleaved sessions on a `Subscription`.
pub struct ControlledFragmentAssembler<F> {
    delegate: F,
    initial_capacity: usize,
    max_message_length: usize,
    builders: Int2ObjectHashMap<BufferBuilder>,
    free_pool: Vec<BufferBuilder>,
}

impl<F> ControlledFragmentAssembler<F>
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self::with_max_message_length(delegate, initial_capacity, usize::MAX)
    }

    pub fn with_max_message_length(
        delegate: F,
        initial_capacity: usize,
        max_message_length: usize,
    ) -> Self {
        Self {
            delegate,
            initial_capacity,
            max_message_length,
            builders: Int2ObjectHashMap::new(),
            free_pool: Vec::new(),
        }
    }

    pub fn delete_session_buffer(&mut self, session_id: i32) {
        if let Some(mut builder) = self.builders.remove(session_id) {
            if self.free_pool.len() < MAX_FREE_BUILDER_POOL {
                builder.reset();
                self.free_pool.push(builder);
            }
        }
    }

    pub fn clear(&mut self) {
        self.builders.clear();
        self.free_pool.clear();
    }

    #[inline]
    pub fn free_pool_len(&self) -> usize {
        self.free_pool.len()
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) -> ControlledAction {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            return (self.delegate)(data, header);
        }

        let session_id = header.session_id();
        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            if let Some(builder) = self.builders.get_mut(session_id) {
                builder.reset().capture_header(header);
                if builder.append_checked(data) {
                    builder.set_next_term_offset(header.next_term_offset());
                } else {
                    builder.reset();
                }
            } else {
                let mut builder = self.free_pool.pop().unwrap_or_else(|| {
                    BufferBuilder::with_max_message_length(
                        self.initial_capacity,
                        self.max_message_length,
                    )
                });
                builder.max_message_length = self.max_message_length;
                builder.reset().capture_header(header);
                if builder.append_checked(data) {
                    builder.set_next_term_offset(header.next_term_offset());
                } else {
                    builder.reset();
                }
                self.builders.put(session_id, builder);
            }
            return ControlledAction::Continue;
        }

        let Some(builder) = self.builders.get_mut(session_id) else {
            return ControlledAction::Continue;
        };

        if builder.next_term_offset() >= 0
            && header.term_offset() == builder.next_term_offset()
        {
            let prev_limit = builder.limit();
            if !builder.append_checked(data) {
                builder.reset();
                return ControlledAction::Continue;
            }
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let action = {
                    let mut scratch = InlineHeader([0u8; DATA_HEADER_LENGTH]);
                    let (assembled, complete_header) =
                        builder.build_complete_header_into(header, &mut scratch.0);
                    (self.delegate)(assembled, &complete_header)
                };
                if action == ControlledAction::Abort {
                    builder.set_limit(prev_limit);
                } else {
                    builder.reset();
                }
                return action;
            } else {
                builder.set_next_term_offset(header.next_term_offset());
            }
        } else {
            builder.reset();
        }

        ControlledAction::Continue
    }
}
