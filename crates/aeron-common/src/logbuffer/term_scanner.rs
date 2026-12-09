use crate::bitutil::align;
use crate::concurrent::AtomicBuffer;
use crate::logbuffer::frame_descriptor::{frame_length_volatile, is_padding_frame};
use crate::protocol::{DATA_HEADER_LENGTH, FRAME_ALIGNMENT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanResult {
    pub available: i32,
    pub padding: i32,
}

#[inline]
pub fn scan_for_availability(term_buffer: AtomicBuffer, offset: usize, max_length: usize) -> ScanResult {
    let limit = max_length.min(term_buffer.len().saturating_sub(offset)) as i32;
    let mut available: i32 = 0;
    let mut padding: i32 = 0;

    loop {
        let term_offset = offset + available as usize;
        if term_offset >= term_buffer.len() {
            break;
        }
        let frame_length = frame_length_volatile(term_buffer, term_offset);
        if frame_length <= 0 {
            break;
        }

        let mut aligned_frame_length = align(frame_length as usize, FRAME_ALIGNMENT) as i32;
        if is_padding_frame(term_buffer, term_offset) {
            padding = aligned_frame_length - DATA_HEADER_LENGTH as i32;
            aligned_frame_length = DATA_HEADER_LENGTH as i32;
        }

        available += aligned_frame_length;

        if available > limit {
            if aligned_frame_length == available {
                available = -available;
            } else {
                available -= aligned_frame_length;
            }
            padding = 0;
            break;
        }

        if !(padding == 0 && available < limit) {
            break;
        }
    }

    ScanResult { available, padding }
}
