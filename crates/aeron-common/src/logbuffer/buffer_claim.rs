use std::marker::PhantomData;

use crate::concurrent::AtomicBuffer;
use crate::logbuffer::frame_descriptor::{frame_length_ordered, set_frame_flags, set_frame_type};
use crate::protocol::{
    DATA_HEADER_LENGTH, DATA_RESERVED_VALUE_OFFSET, FLAGS_FIELD_OFFSET, HDR_TYPE_PAD,
    TYPE_FIELD_OFFSET,
};

/// Zero-copy claimed region in a publication term buffer.
///
/// Automatically aborts (writing `HDR_TYPE_PAD` + positive frame length) if dropped without calling
/// `commit()` or `abort()`, preventing a forgotten claim or panic from stalling the stream.
pub struct BufferClaim<'a> {
    buffer: AtomicBuffer,
    finished: bool,
    _marker: PhantomData<&'a mut [u8]>,
}

impl<'a> BufferClaim<'a> {
    #[inline]
    pub fn wrap(term_buffer: AtomicBuffer, offset: usize, frame_length: usize) -> Self {
        Self {
            buffer: term_buffer.sub_buffer(offset, frame_length),
            finished: false,
            _marker: PhantomData,
        }
    }

    #[inline]
    pub fn buffer(&self) -> AtomicBuffer {
        self.buffer
    }

    #[inline]
    pub fn offset(&self) -> usize {
        DATA_HEADER_LENGTH
    }

    #[inline]
    pub fn length(&self) -> usize {
        self.buffer.len() - DATA_HEADER_LENGTH
    }

    #[inline]
    pub fn data_mut(&mut self) -> &mut [u8] {
        let len = self.length();
        unsafe { self.buffer.as_mut_slice(DATA_HEADER_LENGTH, len) }
    }

    #[inline]
    pub fn header_type(&self) -> u16 {
        self.buffer.get_u16(TYPE_FIELD_OFFSET)
    }

    #[inline]
    pub fn set_header_type(&mut self, header_type: i16) -> &mut Self {
        set_frame_type(self.buffer, 0, header_type);
        self
    }

    #[inline]
    pub fn flags(&self) -> u8 {
        self.buffer.get_byte(FLAGS_FIELD_OFFSET)
    }

    #[inline]
    pub fn set_flags(&mut self, flags: u8) -> &mut Self {
        set_frame_flags(self.buffer, 0, flags);
        self
    }

    #[inline]
    pub fn reserved_value(&self) -> i64 {
        self.buffer.get_long(DATA_RESERVED_VALUE_OFFSET)
    }

    #[inline]
    pub fn set_reserved_value(&mut self, value: i64) -> &mut Self {
        self.buffer.put_long(DATA_RESERVED_VALUE_OFFSET, value);
        self
    }

    #[inline]
    pub fn put_bytes(&mut self, src: &[u8]) -> &mut Self {
        assert!(src.len() <= self.length(), "BufferClaim overflow");
        self.buffer.put_bytes(DATA_HEADER_LENGTH, src);
        self
    }

    #[inline]
    pub fn commit(mut self) {
        self.finished = true;
        let frame_len = self.buffer.len() as i32;
        frame_length_ordered(self.buffer, 0, frame_len);
    }

    #[inline]
    pub fn abort(mut self) {
        self.do_abort();
    }

    #[inline]
    fn do_abort(&mut self) {
        if !self.finished {
            self.finished = true;
            let frame_len = self.buffer.len() as i32;
            set_frame_type(self.buffer, 0, HDR_TYPE_PAD);
            frame_length_ordered(self.buffer, 0, frame_len);
        }
    }
}

impl Drop for BufferClaim<'_> {
    fn drop(&mut self) {
        self.do_abort();
    }
}
