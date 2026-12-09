use crate::concurrent::AtomicBuffer;
use crate::protocol::DATA_HEADER_LENGTH;

#[inline]
pub fn insert(term_buffer: AtomicBuffer, term_offset: usize, packet: AtomicBuffer, length: usize) {
    if term_buffer.get_int_relaxed(term_offset) == 0 {
        if length > DATA_HEADER_LENGTH {
            term_buffer.put_bytes_from(
                term_offset + DATA_HEADER_LENGTH,
                &packet,
                DATA_HEADER_LENGTH,
                length - DATA_HEADER_LENGTH,
            );
        }

        term_buffer.put_long(term_offset + 24, packet.get_long(24));
        term_buffer.put_long(term_offset + 16, packet.get_long(16));
        term_buffer.put_long(term_offset + 8, packet.get_long(8));

        term_buffer.put_long_release(term_offset, packet.get_long(0));
    }
}
