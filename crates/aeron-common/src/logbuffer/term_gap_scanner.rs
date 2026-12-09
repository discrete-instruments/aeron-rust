use crate::bitutil::align;
use crate::concurrent::AtomicBuffer;
use crate::logbuffer::frame_descriptor::frame_length_volatile;
use crate::protocol::{DATA_HEADER_LENGTH, FRAME_ALIGNMENT};

#[inline]
pub fn scan_for_gap<F>(
    term_buffer: AtomicBuffer,
    term_id: i32,
    term_offset: usize,
    limit_offset: usize,
    mut handler: F,
) -> usize
where
    F: FnMut(i32, usize, usize),
{
    let mut offset = term_offset;
    while offset < limit_offset {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }
        offset += align(frame_length as usize, FRAME_ALIGNMENT);
    }

    let gap_begin_offset = offset;
    if offset < limit_offset {
        offset += DATA_HEADER_LENGTH;
        while offset < limit_offset {
            if frame_length_volatile(term_buffer, offset) != 0 {
                break;
            }
            offset += DATA_HEADER_LENGTH;
        }

        let gap_length = offset - gap_begin_offset;
        handler(term_id, gap_begin_offset, gap_length);
    }

    gap_begin_offset
}
