use crate::concurrent::AtomicBuffer;
use crate::logbuffer::descriptor::apply_default_header;
use crate::logbuffer::frame_descriptor::{
    frame_length_ordered, set_frame_term_id, set_frame_term_offset, set_frame_type,
};
use crate::protocol::{FRAME_ALIGNMENT, HDR_TYPE_PAD};

pub fn try_fill_gap(
    log_meta_data: AtomicBuffer,
    term_buffer: AtomicBuffer,
    term_id: i32,
    gap_offset: usize,
    gap_length: usize,
) -> bool {
    if gap_length == 0
        || gap_length > i32::MAX as usize
        || !crate::bitutil::is_aligned(gap_length, FRAME_ALIGNMENT)
        || gap_offset
            .checked_add(gap_length)
            .is_none_or(|end| end > term_buffer.len())
    {
        return false;
    }
    let mut offset = gap_offset + gap_length;
    while offset > gap_offset {
        offset -= FRAME_ALIGNMENT;
        if term_buffer.get_int_acquire(offset) != 0 {
            return false;
        }
    }

    apply_default_header(log_meta_data, term_buffer, gap_offset);
    set_frame_type(term_buffer, gap_offset, HDR_TYPE_PAD);
    set_frame_term_offset(term_buffer, gap_offset);
    set_frame_term_id(term_buffer, gap_offset, term_id);
    frame_length_ordered(term_buffer, gap_offset, gap_length as i32);

    true
}
