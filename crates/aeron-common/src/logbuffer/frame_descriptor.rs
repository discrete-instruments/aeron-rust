use crate::bitutil::is_aligned;
use crate::concurrent::AtomicBuffer;
use crate::protocol::{
    DATA_BEGIN_FLAG, DATA_END_FLAG, DATA_EOS_FLAG, DATA_REVOKED_FLAG, DATA_SESSION_ID_FIELD_OFFSET,
    DATA_TERM_ID_FIELD_OFFSET, DATA_TERM_OFFSET_FIELD_OFFSET, DATA_UNFRAGMENTED,
    FLAGS_FIELD_OFFSET, FRAME_ALIGNMENT, FRAME_LENGTH_FIELD_OFFSET, FRAME_MAX_MESSAGE_LENGTH,
    HDR_TYPE_PAD, TYPE_FIELD_OFFSET, VERSION_FIELD_OFFSET,
};

pub const MAX_MESSAGE_LENGTH: usize = FRAME_MAX_MESSAGE_LENGTH;
pub const BEGIN_FRAG_FLAG: u8 = DATA_BEGIN_FLAG;
pub const END_FRAG_FLAG: u8 = DATA_END_FLAG;
pub const EOS_FLAG: u8 = DATA_EOS_FLAG;
pub const REVOKED_FLAG: u8 = DATA_REVOKED_FLAG;
pub const UNFRAGMENTED: u8 = DATA_UNFRAGMENTED;
pub const PADDING_FRAME_TYPE: i16 = HDR_TYPE_PAD;

#[inline]
pub fn compute_max_message_length(term_length: usize) -> usize {
    (term_length >> 3).min(MAX_MESSAGE_LENGTH)
}

#[inline]
pub fn is_frame_aligned(length: usize) -> bool {
    is_aligned(length, FRAME_ALIGNMENT)
}

#[inline]
pub fn frame_version(buf: AtomicBuffer, term_offset: usize) -> i8 {
    buf.get_byte(term_offset + VERSION_FIELD_OFFSET) as i8
}

#[inline]
pub fn frame_flags(buf: AtomicBuffer, term_offset: usize) -> u8 {
    buf.get_byte(term_offset + FLAGS_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_flags(buf: AtomicBuffer, term_offset: usize, flags: u8) {
    buf.put_byte(term_offset + FLAGS_FIELD_OFFSET, flags);
}

#[inline]
pub fn frame_type(buf: AtomicBuffer, term_offset: usize) -> i16 {
    if (term_offset & 3) == 0 {
        (buf.get_int(term_offset + VERSION_FIELD_OFFSET) >> 16) as i16
    } else {
        buf.get_short(term_offset + TYPE_FIELD_OFFSET)
    }
}

#[inline]
pub fn set_frame_type(buf: AtomicBuffer, term_offset: usize, hdr_type: i16) {
    buf.put_short(term_offset + TYPE_FIELD_OFFSET, hdr_type);
}

#[inline]
pub fn is_padding_frame(buf: AtomicBuffer, term_offset: usize) -> bool {
    frame_type(buf, term_offset) == PADDING_FRAME_TYPE
}

#[inline]
pub fn frame_length(buf: AtomicBuffer, term_offset: usize) -> i32 {
    buf.get_int(term_offset + FRAME_LENGTH_FIELD_OFFSET)
}

#[inline]
pub fn frame_length_volatile(buf: AtomicBuffer, term_offset: usize) -> i32 {
    buf.get_int_acquire(term_offset + FRAME_LENGTH_FIELD_OFFSET)
}

#[inline]
pub fn frame_length_ordered(buf: AtomicBuffer, term_offset: usize, length: i32) {
    buf.put_int_release(term_offset + FRAME_LENGTH_FIELD_OFFSET, length);
}

#[inline]
pub fn set_frame_term_offset(buf: AtomicBuffer, term_offset: usize) {
    buf.put_int(
        term_offset + DATA_TERM_OFFSET_FIELD_OFFSET,
        term_offset as i32,
    );
}

#[inline]
pub fn frame_term_id(buf: AtomicBuffer, term_offset: usize) -> i32 {
    buf.get_int(term_offset + DATA_TERM_ID_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_term_id(buf: AtomicBuffer, term_offset: usize, term_id: i32) {
    buf.put_int(term_offset + DATA_TERM_ID_FIELD_OFFSET, term_id);
}

#[inline]
pub fn frame_session_id(buf: AtomicBuffer, term_offset: usize) -> i32 {
    buf.get_int(term_offset + DATA_SESSION_ID_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_session_id(buf: AtomicBuffer, term_offset: usize, session_id: i32) {
    buf.put_int(term_offset + DATA_SESSION_ID_FIELD_OFFSET, session_id);
}
