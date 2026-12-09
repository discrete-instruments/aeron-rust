use agrona::collections::Int2ObjectHashMap;

use aeron_common::bitutil::NULL_VALUE;
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::logbuffer::{ControlledAction, Header};
use aeron_common::protocol::{DATA_HEADER_LENGTH, FLAGS_FIELD_OFFSET, FRAME_LENGTH_FIELD_OFFSET};

pub const INIT_MIN_CAPACITY: usize = 4096;

#[repr(C, align(8))]
struct InlineHeader([u8; DATA_HEADER_LENGTH]);

/// Reusable buffer builder for reassembling fragmented Aeron messages.
pub struct BufferBuilder {
    buffer: Vec<u8>,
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
        Self {
            buffer: Vec::with_capacity(initial_capacity),
            next_term_offset: NULL_VALUE,
            first_term_offset: 0,
            header_buffer: InlineHeader([0u8; DATA_HEADER_LENGTH]),
            complete_header: Header::new(0, 0),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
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
    pub fn append(&mut self, data: &[u8]) -> &mut Self {
        let required = self.buffer.len().saturating_add(data.len());
        if required > self.buffer.capacity() {
            let mut new_cap = self.buffer.capacity().max(INIT_MIN_CAPACITY);
            while new_cap < required {
                new_cap = new_cap.saturating_add(new_cap >> 1);
            }
            self.buffer.reserve(new_cap - self.buffer.len());
        }
        self.buffer.extend_from_slice(data);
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

    #[inline]
    pub fn complete_header(&mut self, last_header: &Header) -> &Header {
        let fragmented_len = last_header.next_term_offset() - self.first_term_offset;

        let hdr_ab = AtomicBuffer::from_raw(
            self.header_buffer.0.as_mut_ptr(),
            DATA_HEADER_LENGTH,
        );
        hdr_ab.put_int(
            FRAME_LENGTH_FIELD_OFFSET,
            (DATA_HEADER_LENGTH + self.buffer.len()) as i32,
        );
        let merged_flags = self.header_buffer.0[FLAGS_FIELD_OFFSET] | last_header.flags();
        self.header_buffer.0[FLAGS_FIELD_OFFSET] = merged_flags;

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
        Self {
            delegate,
            builder: BufferBuilder::new(initial_capacity),
        }
    }

    pub fn builder_mut(&mut self) -> &mut BufferBuilder {
        &mut self.builder
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            (self.delegate)(data, header);
        } else if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            self.builder
                .reset()
                .capture_header(header)
                .append(data)
                .set_next_term_offset(header.next_term_offset());
        } else if header.term_offset() == self.builder.next_term_offset() {
            self.builder.append(data);
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let complete_header = *self.builder.complete_header(header);
                let assembled = self.builder.data();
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
        Self {
            delegate,
            builder: BufferBuilder::new(initial_capacity),
        }
    }

    #[inline]
    pub fn on_fragment(&mut self, data: &[u8], header: &Header) -> ControlledAction {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            return (self.delegate)(data, header);
        }

        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            self.builder
                .reset()
                .capture_header(header)
                .append(data)
                .set_next_term_offset(header.next_term_offset());
            return ControlledAction::Continue;
        }

        if header.term_offset() == self.builder.next_term_offset() {
            let prev_limit = self.builder.limit();
            self.builder.append(data);
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let complete_header = *self.builder.complete_header(header);
                let assembled = self.builder.data();
                let action = (self.delegate)(assembled, &complete_header);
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
    builders: Int2ObjectHashMap<BufferBuilder>,
}

impl<F> FragmentAssembler<F>
where
    F: FnMut(&[u8], &Header),
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self {
            delegate,
            initial_capacity,
            builders: Int2ObjectHashMap::new(),
        }
    }

    pub fn delete_session_buffer(&mut self, session_id: i32) {
        self.builders.remove(session_id);
    }

    pub fn clear(&mut self) {
        self.builders.clear();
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
                builder
                    .reset()
                    .capture_header(header)
                    .append(data)
                    .set_next_term_offset(header.next_term_offset());
            } else {
                let mut builder = BufferBuilder::new(self.initial_capacity);
                builder
                    .capture_header(header)
                    .append(data)
                    .set_next_term_offset(header.next_term_offset());
                self.builders.put(session_id, builder);
            }
            return;
        }

        let Some(builder) = self.builders.get_mut(session_id) else {
            return;
        };

        if header.term_offset() == builder.next_term_offset() {
            builder.append(data);
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let complete_header = *builder.complete_header(header);
                let assembled = builder.data();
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
    builders: Int2ObjectHashMap<BufferBuilder>,
}

impl<F> ControlledFragmentAssembler<F>
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    pub fn new(delegate: F) -> Self {
        Self::with_capacity(delegate, 0)
    }

    pub fn with_capacity(delegate: F, initial_capacity: usize) -> Self {
        Self {
            delegate,
            initial_capacity,
            builders: Int2ObjectHashMap::new(),
        }
    }

    pub fn delete_session_buffer(&mut self, session_id: i32) {
        self.builders.remove(session_id);
    }

    pub fn clear(&mut self) {
        self.builders.clear();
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
                builder
                    .reset()
                    .capture_header(header)
                    .append(data)
                    .set_next_term_offset(header.next_term_offset());
            } else {
                let mut builder = BufferBuilder::new(self.initial_capacity);
                builder
                    .capture_header(header)
                    .append(data)
                    .set_next_term_offset(header.next_term_offset());
                self.builders.put(session_id, builder);
            }
            return ControlledAction::Continue;
        }

        let Some(builder) = self.builders.get_mut(session_id) else {
            return ControlledAction::Continue;
        };

        if header.term_offset() == builder.next_term_offset() {
            let prev_limit = builder.limit();
            builder.append(data);
            if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                let complete_header = *builder.complete_header(header);
                let assembled = builder.data();
                let action = (self.delegate)(assembled, &complete_header);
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
