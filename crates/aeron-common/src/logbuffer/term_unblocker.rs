use crate::concurrent::AtomicBuffer;
use crate::logbuffer::descriptor::{
    active_term_count, apply_default_header, index_by_term_count, position_bits_to_shift,
    raw_tail_volatile, rotate_log, term_id, term_offset,
};
use crate::logbuffer::frame_descriptor::{
    frame_length_ordered, frame_length_volatile, set_frame_term_id, set_frame_term_offset,
    set_frame_type,
};
use crate::protocol::{FRAME_ALIGNMENT, HDR_TYPE_PAD};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnblockStatus {
    NoAction,
    Unblocked,
    UnblockedToEnd,
}

fn reset_header(
    log_meta_data: AtomicBuffer,
    term_buffer: AtomicBuffer,
    term_offset_val: usize,
    term_id_val: i32,
    frame_length: i32,
) {
    apply_default_header(log_meta_data, term_buffer, term_offset_val);
    set_frame_type(term_buffer, term_offset_val, HDR_TYPE_PAD);
    set_frame_term_offset(term_buffer, term_offset_val);
    set_frame_term_id(term_buffer, term_offset_val, term_id_val);
    frame_length_ordered(term_buffer, term_offset_val, frame_length);
}

fn scan_back_to_confirm_zeroed(buffer: AtomicBuffer, from: usize, limit: usize) -> bool {
    let mut i = from;
    while i > limit {
        i -= FRAME_ALIGNMENT;
        if frame_length_volatile(buffer, i) != 0 {
            return false;
        }
    }
    true
}

pub fn unblock_term(
    log_meta_data: AtomicBuffer,
    term_buffer: AtomicBuffer,
    blocked_offset: usize,
    tail_offset: usize,
    term_id_val: i32,
) -> UnblockStatus {
    if blocked_offset >= term_buffer.len() {
        return UnblockStatus::NoAction;
    }
    let mut status = UnblockStatus::NoAction;
    let mut frame_length = frame_length_volatile(term_buffer, blocked_offset);

    if frame_length < 0 {
        if let Some(pos_len) = frame_length.checked_neg() {
            reset_header(
                log_meta_data,
                term_buffer,
                blocked_offset,
                term_id_val,
                pos_len,
            );
            status = UnblockStatus::Unblocked;
        }
    } else if frame_length == 0 {
        let mut current_offset = blocked_offset + FRAME_ALIGNMENT;

        while current_offset < tail_offset {
            frame_length = frame_length_volatile(term_buffer, current_offset);
            if frame_length != 0 {
                if scan_back_to_confirm_zeroed(term_buffer, current_offset, blocked_offset) {
                    let length = (current_offset - blocked_offset) as i32;
                    reset_header(
                        log_meta_data,
                        term_buffer,
                        blocked_offset,
                        term_id_val,
                        length,
                    );
                    status = UnblockStatus::Unblocked;
                }
                break;
            }
            current_offset += FRAME_ALIGNMENT;
        }

        if current_offset == term_buffer.len()
            && tail_offset == term_buffer.len()
            && scan_back_to_confirm_zeroed(term_buffer, current_offset, blocked_offset)
        {
            let length = (current_offset - blocked_offset) as i32;
            reset_header(
                log_meta_data,
                term_buffer,
                blocked_offset,
                term_id_val,
                length,
            );
            status = UnblockStatus::UnblockedToEnd;
        }
    }

    status
}

pub fn unblock_log_buffer(
    term_buffers: &[AtomicBuffer; 3],
    log_meta_data: AtomicBuffer,
    blocked_position: i64,
    term_length: usize,
) -> bool {
    let bits_to_shift = position_bits_to_shift(term_length);
    let blocked_term_count = (blocked_position >> bits_to_shift) as i32;
    let blocked_offset = (blocked_position as usize) & (term_length - 1);
    let active_count = active_term_count(log_meta_data);

    if active_count == blocked_term_count.wrapping_sub(1) && blocked_offset == 0 {
        let current_term_id = term_id(raw_tail_volatile(
            log_meta_data,
            index_by_term_count(active_count),
        ));
        rotate_log(log_meta_data, active_count, current_term_id);
        return true;
    }

    let blocked_index = index_by_term_count(blocked_term_count);
    let raw_tail = raw_tail_volatile(log_meta_data, blocked_index);
    let tid = term_id(raw_tail);
    let tail_off = term_offset(raw_tail, term_length as i32) as usize;
    let term_buffer = term_buffers[blocked_index];

    match unblock_term(log_meta_data, term_buffer, blocked_offset, tail_off, tid) {
        UnblockStatus::NoAction => false,
        UnblockStatus::UnblockedToEnd => {
            rotate_log(log_meta_data, blocked_term_count, tid);
            true
        }
        UnblockStatus::Unblocked => true,
    }
}
