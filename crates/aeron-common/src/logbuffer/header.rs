use crate::concurrent::AtomicBuffer;
use crate::logbuffer::descriptor::{compute_position, position_bits_to_shift};
use crate::protocol::{
    DATA_RESERVED_VALUE_OFFSET, DATA_SESSION_ID_FIELD_OFFSET, DATA_STREAM_ID_FIELD_OFFSET,
    DATA_TERM_ID_FIELD_OFFSET, DATA_TERM_OFFSET_FIELD_OFFSET, FLAGS_FIELD_OFFSET,
    FRAME_LENGTH_FIELD_OFFSET, TYPE_FIELD_OFFSET, VERSION_FIELD_OFFSET,
};

/// Metadata header passed to fragment handlers when polling a `Subscription` or `Image`.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    buffer: AtomicBuffer,
    offset: usize,
    initial_term_id: i32,
    position_bits_to_shift: usize,
    fragmented_frame_length: i32,
}

impl Header {
    #[inline]
    pub fn new(initial_term_id: i32, term_length: usize) -> Self {
        Self {
            buffer: AtomicBuffer::empty(),
            offset: 0,
            initial_term_id,
            position_bits_to_shift: position_bits_to_shift(term_length),
            fragmented_frame_length: crate::bitutil::NULL_VALUE,
        }
    }

    #[inline]
    pub fn with_bits_to_shift(initial_term_id: i32, position_bits_to_shift: usize) -> Self {
        Self {
            buffer: AtomicBuffer::empty(),
            offset: 0,
            initial_term_id,
            position_bits_to_shift,
            fragmented_frame_length: crate::bitutil::NULL_VALUE,
        }
    }

    #[inline]
    pub fn set_buffer(&mut self, buffer: AtomicBuffer, offset: usize) {
        self.buffer = buffer;
        self.offset = offset;
        self.fragmented_frame_length = crate::bitutil::NULL_VALUE;
    }

    #[inline]
    pub fn set_offset(&mut self, offset: usize) {
        self.offset = offset;
        self.fragmented_frame_length = crate::bitutil::NULL_VALUE;
    }

    #[inline]
    pub fn set_initial_term_id(&mut self, initial_term_id: i32) {
        self.initial_term_id = initial_term_id;
    }

    #[inline]
    pub fn set_position_bits_to_shift(&mut self, bits: usize) {
        self.position_bits_to_shift = bits;
    }

    #[inline]
    pub fn set_fragmented_frame_length(&mut self, length: i32) {
        self.fragmented_frame_length = length;
    }

    #[inline]
    pub fn initial_term_id(&self) -> i32 {
        self.initial_term_id
    }

    #[inline]
    pub fn position_bits_to_shift(&self) -> usize {
        self.position_bits_to_shift
    }

    #[inline]
    pub fn offset(&self) -> usize {
        self.offset
    }

    #[inline]
    pub fn frame_length(&self) -> i32 {
        self.buffer.get_int(self.offset + FRAME_LENGTH_FIELD_OFFSET)
    }

    #[inline]
    pub fn version(&self) -> i8 {
        self.buffer.get_byte(self.offset + VERSION_FIELD_OFFSET) as i8
    }

    #[inline]
    pub fn flags(&self) -> u8 {
        self.buffer.get_byte(self.offset + FLAGS_FIELD_OFFSET)
    }

    #[inline]
    pub fn header_type(&self) -> i16 {
        self.buffer.get_short(self.offset + TYPE_FIELD_OFFSET)
    }

    #[inline]
    pub fn term_offset(&self) -> i32 {
        self.buffer
            .get_int(self.offset + DATA_TERM_OFFSET_FIELD_OFFSET)
    }

    #[inline]
    pub fn session_id(&self) -> i32 {
        self.buffer
            .get_int(self.offset + DATA_SESSION_ID_FIELD_OFFSET)
    }

    #[inline]
    pub fn stream_id(&self) -> i32 {
        self.buffer
            .get_int(self.offset + DATA_STREAM_ID_FIELD_OFFSET)
    }

    #[inline]
    pub fn term_id(&self) -> i32 {
        self.buffer
            .get_int(self.offset + DATA_TERM_ID_FIELD_OFFSET)
    }

    #[inline]
    pub fn reserved_value(&self) -> i64 {
        self.buffer
            .get_long(self.offset + DATA_RESERVED_VALUE_OFFSET)
    }

    #[inline]
    pub fn term_occupancy_length(&self) -> i32 {
        if self.fragmented_frame_length != crate::bitutil::NULL_VALUE {
            self.fragmented_frame_length
        } else {
            crate::bitutil::align(
                self.frame_length().max(0) as usize,
                crate::protocol::FRAME_ALIGNMENT,
            ) as i32
        }
    }

    #[inline]
    pub fn next_term_offset(&self) -> i32 {
        crate::bitutil::align_i32(
            self.term_offset() + self.term_occupancy_length(),
            crate::protocol::FRAME_ALIGNMENT as i32,
        )
    }

    #[inline]
    pub fn position(&self) -> i64 {
        compute_position(
            self.term_id(),
            self.term_offset() + self.term_occupancy_length(),
            self.position_bits_to_shift,
            self.initial_term_id,
        )
    }

    #[inline]
    pub fn fragmented_frame_length(&self) -> i32 {
        self.term_occupancy_length()
    }

    #[inline]
    pub fn buffer(&self) -> AtomicBuffer {
        self.buffer
    }
}

/// High-speed header writer matching `HeaderWriter.java`:
/// writes negative frame_length + version/flags/type in one 8-byte release store, followed by a
/// store-store fence, then `term_offset | session_id` and `stream_id | term_id`.
#[derive(Debug, Clone, Copy)]
pub struct HeaderWriter {
    version_flags_type_le: u32,
    session_id_le: u32,
    stream_id_le: u32,
}

impl HeaderWriter {
    pub fn new(default_header: AtomicBuffer) -> Self {
        Self {
            version_flags_type_le: default_header.get_int(VERSION_FIELD_OFFSET) as u32,
            session_id_le: default_header.get_int(DATA_SESSION_ID_FIELD_OFFSET) as u32,
            stream_id_le: default_header.get_int(DATA_STREAM_ID_FIELD_OFFSET) as u32,
        }
    }

    #[inline]
    pub fn write(&self, term_buffer: AtomicBuffer, offset: usize, length: i32, term_id: i32) {
        #[cfg(target_endian = "little")]
        {
            let neg_len = (-length) as u32 as u64;
            let first_word = ((self.version_flags_type_le as u64) << 32) | neg_len;
            term_buffer.put_long_release(offset + FRAME_LENGTH_FIELD_OFFSET, first_word as i64);

            let second_word = ((self.session_id_le as u64) << 32) | ((offset as u32) as u64);
            term_buffer.put_long(offset + DATA_TERM_OFFSET_FIELD_OFFSET, second_word as i64);

            let third_word = (((term_id as u32) as u64) << 32) | (self.stream_id_le as u64);
            term_buffer.put_long(offset + DATA_STREAM_ID_FIELD_OFFSET, third_word as i64);
        }

        #[cfg(not(target_endian = "little"))]
        {
            term_buffer.put_int_release(offset + FRAME_LENGTH_FIELD_OFFSET, -length);
            term_buffer.put_int(offset + VERSION_FIELD_OFFSET, self.version_flags_type_le as i32);
            term_buffer.put_int(offset + DATA_TERM_OFFSET_FIELD_OFFSET, offset as i32);
            term_buffer.put_int(offset + DATA_SESSION_ID_FIELD_OFFSET, self.session_id_le as i32);
            term_buffer.put_int(offset + DATA_STREAM_ID_FIELD_OFFSET, self.stream_id_le as i32);
            term_buffer.put_int(offset + DATA_TERM_ID_FIELD_OFFSET, term_id);
        }
    }

    #[inline]
    pub fn write_exclusive_body(&self, term_buffer: AtomicBuffer, offset: usize, term_id: i32) {
        #[cfg(target_endian = "little")]
        {
            let second_word = ((self.session_id_le as u64) << 32) | ((offset as u32) as u64);
            term_buffer.put_long(offset + DATA_TERM_OFFSET_FIELD_OFFSET, second_word as i64);

            let third_word = (((term_id as u32) as u64) << 32) | (self.stream_id_le as u64);
            term_buffer.put_long(offset + DATA_STREAM_ID_FIELD_OFFSET, third_word as i64);
        }

        #[cfg(not(target_endian = "little"))]
        {
            term_buffer.put_int(offset + DATA_TERM_OFFSET_FIELD_OFFSET, offset as i32);
            term_buffer.put_int(offset + DATA_SESSION_ID_FIELD_OFFSET, self.session_id_le as i32);
            term_buffer.put_int(offset + DATA_STREAM_ID_FIELD_OFFSET, self.stream_id_le as i32);
            term_buffer.put_int(offset + DATA_TERM_ID_FIELD_OFFSET, term_id);
        }
    }

    #[inline]
    pub fn commit_exclusive(
        &self,
        term_buffer: AtomicBuffer,
        offset: usize,
        length: i32,
        flags: u8,
    ) {
        #[cfg(target_endian = "little")]
        {
            let vft = (self.version_flags_type_le & !0xFF00) | ((flags as u32) << 8);
            let first_word = ((vft as u64) << 32) | (length as u32 as u64);
            term_buffer.put_long_release(offset + FRAME_LENGTH_FIELD_OFFSET, first_word as i64);
        }

        #[cfg(not(target_endian = "little"))]
        {
            let vft = (self.version_flags_type_le & !0xFF00) | ((flags as u32) << 8);
            term_buffer.put_int(offset + VERSION_FIELD_OFFSET, vft as i32);
            term_buffer.put_int_release(offset + FRAME_LENGTH_FIELD_OFFSET, length);
        }
    }
}
