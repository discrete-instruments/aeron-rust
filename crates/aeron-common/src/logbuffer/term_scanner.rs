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
    let limit = max_length.min(term_buffer.len().saturating_sub(offset));
    let mut available = 0usize;
    let mut padding = 0usize;

    loop {
        let term_offset = offset + available;
        if term_offset >= term_buffer.len() {
            break;
        }
        let frame_length = frame_length_volatile(term_buffer, term_offset);
        if frame_length <= 0 {
            break;
        }

        let Some(mut aligned_frame_length) = (frame_length as usize)
            .checked_add(FRAME_ALIGNMENT - 1)
            .map(|v| v & !(FRAME_ALIGNMENT - 1))
        else {
            break;
        };
        if is_padding_frame(term_buffer, term_offset) {
            padding = aligned_frame_length.saturating_sub(DATA_HEADER_LENGTH);
            aligned_frame_length = DATA_HEADER_LENGTH;
        }

        let Some(next_available) = available.checked_add(aligned_frame_length) else {
            break;
        };
        available = next_available;

        if available > limit {
            if aligned_frame_length == available {
                return ScanResult {
                    available: -(aligned_frame_length.min(i32::MAX as usize) as i32),
                    padding: 0,
                };
            }
            available -= aligned_frame_length;
            padding = 0;
            break;
        }

        if !(padding == 0 && available < limit) {
            break;
        }
    }

    ScanResult {
        available: available as i32,
        padding: padding as i32,
    }
}
