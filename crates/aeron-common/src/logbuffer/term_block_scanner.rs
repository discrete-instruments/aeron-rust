use crate::bitutil::align;
use crate::concurrent::AtomicBuffer;
use crate::logbuffer::frame_descriptor::{frame_length_volatile, is_padding_frame};
use crate::protocol::FRAME_ALIGNMENT;

#[inline]
pub fn scan(term_buffer: AtomicBuffer, term_offset: usize, limit_offset: usize) -> usize {
    let mut offset = term_offset;

    while offset < limit_offset {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let aligned_frame_length = align(frame_length as usize, FRAME_ALIGNMENT);

        if is_padding_frame(term_buffer, offset) {
            if term_offset == offset {
                offset += aligned_frame_length;
            }
            break;
        }

        if offset + aligned_frame_length > limit_offset {
            break;
        }

        offset += aligned_frame_length;
    }

    offset
}
