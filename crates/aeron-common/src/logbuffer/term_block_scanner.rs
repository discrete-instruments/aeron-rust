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

        let Some(aligned_frame_length) = (frame_length as usize)
            .checked_add(FRAME_ALIGNMENT - 1)
            .map(|v| v & !(FRAME_ALIGNMENT - 1))
        else {
            break;
        };

        if is_padding_frame(term_buffer, offset) {
            if term_offset == offset {
                if let Some(end) = offset.checked_add(aligned_frame_length) {
                    if end <= limit_offset {
                        offset = end;
                    }
                }
            }
            break;
        }

        let Some(end) = offset.checked_add(aligned_frame_length) else {
            break;
        };
        if end > limit_offset {
            break;
        }

        offset = end;
    }

    offset
}
