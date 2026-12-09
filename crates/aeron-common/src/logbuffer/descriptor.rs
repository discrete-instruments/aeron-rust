use crate::bitutil::{
    align_u64, is_power_of_two, number_of_trailing_zeroes_i32, CACHE_LINE_LENGTH, SIZE_OF_BYTE,
    SIZE_OF_INT, SIZE_OF_LONG,
};
use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};
use crate::protocol::{
    CURRENT_VERSION, DATA_DEFAULT_RESERVED_VALUE, DATA_HEADER_LENGTH, DATA_UNFRAGMENTED,
    FRAME_ALIGNMENT, HDR_TYPE_DATA,
};

pub const PARTITION_COUNT: usize = 3;
pub const LOG_META_DATA_SECTION_INDEX: usize = PARTITION_COUNT;
pub const TERM_MIN_LENGTH: usize = 64 * 1024;
pub const TERM_MAX_LENGTH: usize = 1024 * 1024 * 1024;
pub const PAGE_MIN_SIZE: usize = 4 * 1024;
pub const PAGE_MAX_SIZE: usize = 1024 * 1024 * 1024;
pub const PADDING_SIZE: usize = CACHE_LINE_LENGTH;

pub const LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION: u8 = 0;
pub const LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION: u8 = 1;
pub const LOG_BUFFER_TYPE_PUBLICATION_IMAGE: u8 = 2;

pub const TERM_TAIL_COUNTERS_OFFSET: usize = 0;
pub const LOG_ACTIVE_TERM_COUNT_OFFSET: usize = TERM_TAIL_COUNTERS_OFFSET + (SIZE_OF_LONG * PARTITION_COUNT); // 24

pub const LOG_END_OF_STREAM_POSITION_OFFSET: usize = PADDING_SIZE * 2; // 128
pub const LOG_IS_CONNECTED_OFFSET: usize = LOG_END_OF_STREAM_POSITION_OFFSET + SIZE_OF_LONG; // 136
pub const LOG_ACTIVE_TRANSPORT_COUNT_OFFSET: usize = LOG_IS_CONNECTED_OFFSET + SIZE_OF_INT; // 140

pub const LOG_CORRELATION_ID_OFFSET: usize = PADDING_SIZE * 4; // 256
pub const LOG_INITIAL_TERM_ID_OFFSET: usize = LOG_CORRELATION_ID_OFFSET + SIZE_OF_LONG; // 264
pub const LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET: usize = LOG_INITIAL_TERM_ID_OFFSET + SIZE_OF_INT; // 268
pub const LOG_MTU_LENGTH_OFFSET: usize = LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET + SIZE_OF_INT; // 272
pub const LOG_TERM_LENGTH_OFFSET: usize = LOG_MTU_LENGTH_OFFSET + SIZE_OF_INT; // 276
pub const LOG_PAGE_SIZE_OFFSET: usize = LOG_TERM_LENGTH_OFFSET + SIZE_OF_INT; // 280

pub const LOG_PUBLICATION_WINDOW_LENGTH_OFFSET: usize = LOG_PAGE_SIZE_OFFSET + SIZE_OF_INT; // 284
pub const LOG_RECEIVER_WINDOW_LENGTH_OFFSET: usize = LOG_PUBLICATION_WINDOW_LENGTH_OFFSET + SIZE_OF_INT; // 288
pub const LOG_SOCKET_SNDBUF_LENGTH_OFFSET: usize = LOG_RECEIVER_WINDOW_LENGTH_OFFSET + SIZE_OF_INT; // 292
pub const LOG_OS_DEFAULT_SOCKET_SNDBUF_LENGTH_OFFSET: usize = LOG_SOCKET_SNDBUF_LENGTH_OFFSET + SIZE_OF_INT; // 296
pub const LOG_OS_MAX_SOCKET_SNDBUF_LENGTH_OFFSET: usize = LOG_OS_DEFAULT_SOCKET_SNDBUF_LENGTH_OFFSET + SIZE_OF_INT; // 300
pub const LOG_SOCKET_RCVBUF_LENGTH_OFFSET: usize = LOG_OS_MAX_SOCKET_SNDBUF_LENGTH_OFFSET + SIZE_OF_INT; // 304
pub const LOG_OS_DEFAULT_SOCKET_RCVBUF_LENGTH_OFFSET: usize = LOG_SOCKET_RCVBUF_LENGTH_OFFSET + SIZE_OF_INT; // 308
pub const LOG_OS_MAX_SOCKET_RCVBUF_LENGTH_OFFSET: usize = LOG_OS_DEFAULT_SOCKET_RCVBUF_LENGTH_OFFSET + SIZE_OF_INT; // 312
pub const LOG_MAX_RESEND_OFFSET: usize = LOG_OS_MAX_SOCKET_RCVBUF_LENGTH_OFFSET + SIZE_OF_INT; // 316

pub const LOG_DEFAULT_FRAME_HEADER_OFFSET: usize = PADDING_SIZE * 5; // 320
pub const LOG_DEFAULT_FRAME_HEADER_MAX_LENGTH: usize = PADDING_SIZE * 2; // 128

pub const LOG_ENTITY_TAG_OFFSET: usize = LOG_DEFAULT_FRAME_HEADER_OFFSET + LOG_DEFAULT_FRAME_HEADER_MAX_LENGTH; // 448
pub const LOG_RESPONSE_CORRELATION_ID_OFFSET: usize = LOG_ENTITY_TAG_OFFSET + SIZE_OF_LONG; // 456
pub const LOG_LINGER_TIMEOUT_NS_OFFSET: usize = LOG_RESPONSE_CORRELATION_ID_OFFSET + SIZE_OF_LONG; // 464
pub const LOG_UNTETHERED_WINDOW_LIMIT_TIMEOUT_NS_OFFSET: usize = LOG_LINGER_TIMEOUT_NS_OFFSET + SIZE_OF_LONG; // 472
pub const LOG_UNTETHERED_RESTING_TIMEOUT_NS_OFFSET: usize = LOG_UNTETHERED_WINDOW_LIMIT_TIMEOUT_NS_OFFSET + SIZE_OF_LONG; // 480
pub const LOG_GROUP_OFFSET: usize = LOG_UNTETHERED_RESTING_TIMEOUT_NS_OFFSET + SIZE_OF_LONG; // 488
pub const LOG_IS_RESPONSE_OFFSET: usize = LOG_GROUP_OFFSET + SIZE_OF_BYTE; // 489
pub const LOG_REJOIN_OFFSET: usize = LOG_IS_RESPONSE_OFFSET + SIZE_OF_BYTE; // 490
pub const LOG_RELIABLE_OFFSET: usize = LOG_REJOIN_OFFSET + SIZE_OF_BYTE; // 491
pub const LOG_SPARSE_OFFSET: usize = LOG_RELIABLE_OFFSET + SIZE_OF_BYTE; // 492
pub const LOG_SIGNAL_EOS_OFFSET: usize = LOG_SPARSE_OFFSET + SIZE_OF_BYTE; // 493
pub const LOG_SPIES_SIMULATE_CONNECTION_OFFSET: usize = LOG_SIGNAL_EOS_OFFSET + SIZE_OF_BYTE; // 494
pub const LOG_TETHER_OFFSET: usize = LOG_SPIES_SIMULATE_CONNECTION_OFFSET + SIZE_OF_BYTE; // 495
pub const LOG_IS_PUBLICATION_REVOKED_OFFSET: usize = LOG_TETHER_OFFSET + SIZE_OF_BYTE; // 496
pub const LOG_TYPE_OFFSET: usize = LOG_IS_PUBLICATION_REVOKED_OFFSET + SIZE_OF_BYTE; // 497
pub const LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET: usize = LOG_TYPE_OFFSET + SIZE_OF_BYTE + 2; // 500

pub const LOG_META_DATA_LENGTH: usize = PAGE_MIN_SIZE; // 4096

#[inline]
pub fn check_term_length(term_length: usize) -> Result<()> {
    if term_length < TERM_MIN_LENGTH {
        return Err(AeronError::IllegalState(format!(
            "term length less than min length {TERM_MIN_LENGTH}: {term_length}"
        )));
    }
    if term_length > TERM_MAX_LENGTH {
        return Err(AeronError::IllegalState(format!(
            "term length more than max length {TERM_MAX_LENGTH}: {term_length}"
        )));
    }
    if !is_power_of_two(term_length) {
        return Err(AeronError::IllegalState(format!(
            "term length not a power of 2: {term_length}"
        )));
    }
    Ok(())
}

#[inline]
pub fn check_page_size(page_size: usize) -> Result<()> {
    if page_size < PAGE_MIN_SIZE {
        return Err(AeronError::IllegalState(format!(
            "page size less than min {PAGE_MIN_SIZE}: {page_size}"
        )));
    }
    if page_size > PAGE_MAX_SIZE {
        return Err(AeronError::IllegalState(format!(
            "page size more than max {PAGE_MAX_SIZE}: {page_size}"
        )));
    }
    if !is_power_of_two(page_size) {
        return Err(AeronError::IllegalState(format!(
            "page size not a power of 2: {page_size}"
        )));
    }
    Ok(())
}

#[inline]
pub const fn compute_log_length(term_length: usize, page_size: usize) -> usize {
    align_u64(
        (term_length as u64) * (PARTITION_COUNT as u64) + (LOG_META_DATA_LENGTH as u64),
        page_size as u64,
    ) as usize
}

#[inline]
pub const fn position_bits_to_shift(term_length: usize) -> usize {
    number_of_trailing_zeroes_i32(term_length as i32)
}

#[inline]
pub const fn pack_tail(term_id: i32, term_offset: i32) -> i64 {
    ((((term_id as u32) as u64) << 32) | ((term_offset as u32) as u64)) as i64
}

#[inline]
pub const fn term_id(raw_tail: i64) -> i32 {
    (raw_tail >> 32) as i32
}

#[inline]
pub const fn term_offset(raw_tail: i64, term_length: i32) -> i32 {
    let offset = (raw_tail as u64) & 0xFFFF_FFFF;
    if offset < (term_length as u64) {
        offset as i32
    } else {
        term_length
    }
}

#[inline]
pub const fn compute_term_count(term_id: i32, initial_term_id: i32) -> i32 {
    term_id.wrapping_sub(initial_term_id)
}

#[inline]
pub const fn index_by_term_count(term_count: i32) -> usize {
    (term_count.rem_euclid(PARTITION_COUNT as i32)) as usize
}

#[inline]
pub const fn index_by_term(initial_term_id: i32, active_term_id: i32) -> usize {
    index_by_term_count(compute_term_count(active_term_id, initial_term_id))
}

#[inline]
pub const fn index_by_position(position: i64, position_bits_to_shift: usize) -> usize {
    ((position >> position_bits_to_shift) as usize) % PARTITION_COUNT
}

#[inline]
pub const fn compute_position(
    active_term_id: i32,
    term_offset: i32,
    position_bits_to_shift: usize,
    initial_term_id: i32,
) -> i64 {
    let term_count = compute_term_count(active_term_id, initial_term_id) as i64;
    (term_count << position_bits_to_shift) + (term_offset as i64)
}

#[inline]
pub const fn compute_term_begin_position(
    active_term_id: i32,
    position_bits_to_shift: usize,
    initial_term_id: i32,
) -> i64 {
    compute_position(active_term_id, 0, position_bits_to_shift, initial_term_id)
}

#[inline]
pub const fn compute_term_id_from_position(
    position: i64,
    position_bits_to_shift: usize,
    initial_term_id: i32,
) -> i32 {
    ((position >> position_bits_to_shift) as i32).wrapping_add(initial_term_id)
}

#[inline]
pub const fn compute_term_offset_from_position(position: i64, position_bits_to_shift: usize) -> i32 {
    let mask = (1i64 << position_bits_to_shift) - 1;
    (position & mask) as i32
}

#[inline]
pub const fn compute_fragmented_frame_length(length: usize, max_payload_length: usize) -> usize {
    let num_max_payloads = length / max_payload_length;
    let remaining_payload = length % max_payload_length;
    let last_frame_length = if remaining_payload > 0 {
        crate::bitutil::align(remaining_payload + DATA_HEADER_LENGTH, FRAME_ALIGNMENT)
    } else {
        0
    };
    (num_max_payloads * (max_payload_length + DATA_HEADER_LENGTH)) + last_frame_length
}

#[inline]
pub fn active_term_count(meta: AtomicBuffer) -> i32 {
    meta.get_int_acquire(LOG_ACTIVE_TERM_COUNT_OFFSET)
}

#[inline]
pub fn cas_active_term_count(meta: AtomicBuffer, expected: i32, updated: i32) -> bool {
    meta.cas_int(LOG_ACTIVE_TERM_COUNT_OFFSET, expected, updated)
}

#[inline]
pub fn raw_tail_volatile(meta: AtomicBuffer, partition_index: usize) -> i64 {
    meta.get_long_acquire(TERM_TAIL_COUNTERS_OFFSET + partition_index * SIZE_OF_LONG)
}

#[inline]
pub fn raw_tail_active_volatile(meta: AtomicBuffer) -> i64 {
    let term_count = active_term_count(meta);
    let partition_index = index_by_term_count(term_count);
    raw_tail_volatile(meta, partition_index)
}

#[inline]
pub fn cas_raw_tail(
    meta: AtomicBuffer,
    partition_index: usize,
    expected_raw_tail: i64,
    update_raw_tail: i64,
) -> bool {
    meta.cas_long(
        TERM_TAIL_COUNTERS_OFFSET + partition_index * SIZE_OF_LONG,
        expected_raw_tail,
        update_raw_tail,
    )
}

#[inline]
pub fn initialise_tail_with_term_id(meta: AtomicBuffer, partition_index: usize, term_id: i32) {
    meta.put_long_release(
        TERM_TAIL_COUNTERS_OFFSET + partition_index * SIZE_OF_LONG,
        pack_tail(term_id, 0),
    );
}

#[inline]
pub fn initialise_tail_with_term_id_and_offset(
    meta: AtomicBuffer,
    partition_index: usize,
    term_id: i32,
    term_offset: i32,
) {
    meta.put_long_release(
        TERM_TAIL_COUNTERS_OFFSET + partition_index * SIZE_OF_LONG,
        pack_tail(term_id, term_offset),
    );
}

pub fn rotate_log(meta: AtomicBuffer, current_term_count: i32, current_term_id: i32) -> bool {
    let next_term_id = current_term_id.wrapping_add(1);
    let next_term_count = current_term_count.wrapping_add(1);
    let next_index = index_by_term_count(next_term_count);
    let expected_term_id = next_term_id.wrapping_sub(PARTITION_COUNT as i32);

    loop {
        let raw_tail = raw_tail_volatile(meta, next_index);
        if expected_term_id != term_id(raw_tail) {
            break;
        }
        if cas_raw_tail(meta, next_index, raw_tail, pack_tail(next_term_id, 0)) {
            break;
        }
    }

    cas_active_term_count(meta, current_term_count, next_term_count)
}

pub fn fill_default_header(
    meta: AtomicBuffer,
    session_id: i32,
    stream_id: i32,
    initial_term_id: i32,
) {
    meta.put_int(
        LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET,
        DATA_HEADER_LENGTH as i32,
    );
    let hdr = meta.sub_buffer(LOG_DEFAULT_FRAME_HEADER_OFFSET, DATA_HEADER_LENGTH);
    crate::protocol::DataHeader {
        frame_length: 0,
        version: CURRENT_VERSION,
        flags: DATA_UNFRAGMENTED,
        header_type: HDR_TYPE_DATA,
        term_offset: 0,
        session_id,
        stream_id,
        term_id: initial_term_id,
        reserved_value: DATA_DEFAULT_RESERVED_VALUE,
    }
    .encode(hdr, 0);
}

#[inline]
pub fn apply_default_header(meta: AtomicBuffer, term_buffer: AtomicBuffer, term_offset: usize) {
    let hdr_len = meta.get_int(LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET) as usize;
    let len = hdr_len.min(DATA_HEADER_LENGTH);
    if len > crate::bitutil::SIZE_OF_INT {
        term_buffer.put_bytes_from(
            term_offset + crate::bitutil::SIZE_OF_INT,
            &meta,
            LOG_DEFAULT_FRAME_HEADER_OFFSET + crate::bitutil::SIZE_OF_INT,
            len - crate::bitutil::SIZE_OF_INT,
        );
    }
}

#[inline]
pub fn default_frame_header(meta: AtomicBuffer) -> AtomicBuffer {
    meta.sub_buffer(LOG_DEFAULT_FRAME_HEADER_OFFSET, DATA_HEADER_LENGTH)
}

#[inline]
pub fn initial_term_id(meta: AtomicBuffer) -> i32 {
    meta.get_int(LOG_INITIAL_TERM_ID_OFFSET)
}

#[inline]
pub fn mtu_length(meta: AtomicBuffer) -> i32 {
    meta.get_int(LOG_MTU_LENGTH_OFFSET)
}

#[inline]
pub fn term_length(meta: AtomicBuffer) -> i32 {
    meta.get_int(LOG_TERM_LENGTH_OFFSET)
}

#[inline]
pub fn page_size(meta: AtomicBuffer) -> i32 {
    meta.get_int(LOG_PAGE_SIZE_OFFSET)
}

#[inline]
pub fn is_connected(meta: AtomicBuffer) -> bool {
    meta.get_int_acquire(LOG_IS_CONNECTED_OFFSET) == 1
}

#[inline]
pub fn set_is_connected(meta: AtomicBuffer, connected: bool) {
    meta.put_int_release(LOG_IS_CONNECTED_OFFSET, if connected { 1 } else { 0 });
}

#[inline]
pub fn active_transport_count(meta: AtomicBuffer) -> i32 {
    meta.get_int_acquire(LOG_ACTIVE_TRANSPORT_COUNT_OFFSET)
}

#[inline]
pub fn set_active_transport_count(meta: AtomicBuffer, count: i32) {
    meta.put_int_release(LOG_ACTIVE_TRANSPORT_COUNT_OFFSET, count);
}

#[inline]
pub fn end_of_stream_position(meta: AtomicBuffer) -> i64 {
    meta.get_long_acquire(LOG_END_OF_STREAM_POSITION_OFFSET)
}

#[inline]
pub fn set_end_of_stream_position(meta: AtomicBuffer, pos: i64) {
    meta.put_long_release(LOG_END_OF_STREAM_POSITION_OFFSET, pos);
}

#[inline]
pub fn is_publication_revoked(meta: AtomicBuffer) -> bool {
    meta.get_byte_volatile(LOG_IS_PUBLICATION_REVOKED_OFFSET) != 0
}

#[inline]
pub fn set_is_publication_revoked(meta: AtomicBuffer, revoked: bool) {
    meta.put_byte_release(LOG_IS_PUBLICATION_REVOKED_OFFSET, if revoked { 1 } else { 0 });
}

#[allow(clippy::too_many_arguments)]
pub fn metadata_init(
    meta: AtomicBuffer,
    end_of_stream_pos: i64,
    is_connected_val: i32,
    active_transport_count_val: i32,
    correlation_id: i64,
    initial_term_id_val: i32,
    mtu_length_val: i32,
    term_length_val: i32,
    page_size_val: i32,
    publication_window_length: i32,
    receiver_window_length: i32,
    socket_sndbuf_length: i32,
    os_default_socket_sndbuf_length: i32,
    os_max_socket_sndbuf_length: i32,
    socket_rcvbuf_length: i32,
    os_default_socket_rcvbuf_length: i32,
    os_max_socket_rcvbuf_length: i32,
    max_resend: i32,
    session_id: i32,
    stream_id: i32,
    entity_tag: i64,
    response_correlation_id: i64,
    linger_timeout_ns: i64,
    untethered_window_limit_timeout_ns: i64,
    untethered_linger_timeout_ns: i64,
    untethered_resting_timeout_ns: i64,
    group: bool,
    is_response: bool,
    rejoin: bool,
    reliable: bool,
    sparse: bool,
    signal_eos: bool,
    spies_simulate_connection: bool,
    tether: bool,
    log_type: u8,
) {
    meta.put_int_release(LOG_IS_CONNECTED_OFFSET, is_connected_val);
    meta.put_int_release(LOG_ACTIVE_TRANSPORT_COUNT_OFFSET, active_transport_count_val);

    meta.put_long(LOG_CORRELATION_ID_OFFSET, correlation_id);
    meta.put_int(LOG_INITIAL_TERM_ID_OFFSET, initial_term_id_val);
    meta.put_int(LOG_MTU_LENGTH_OFFSET, mtu_length_val);
    meta.put_int(LOG_TERM_LENGTH_OFFSET, term_length_val);
    meta.put_int(LOG_PAGE_SIZE_OFFSET, page_size_val);

    meta.put_int(LOG_PUBLICATION_WINDOW_LENGTH_OFFSET, publication_window_length);
    meta.put_int(LOG_RECEIVER_WINDOW_LENGTH_OFFSET, receiver_window_length);
    meta.put_int(LOG_SOCKET_SNDBUF_LENGTH_OFFSET, socket_sndbuf_length);
    meta.put_int(
        LOG_OS_DEFAULT_SOCKET_SNDBUF_LENGTH_OFFSET,
        os_default_socket_sndbuf_length,
    );
    meta.put_int(
        LOG_OS_MAX_SOCKET_SNDBUF_LENGTH_OFFSET,
        os_max_socket_sndbuf_length,
    );
    meta.put_int(LOG_SOCKET_RCVBUF_LENGTH_OFFSET, socket_rcvbuf_length);
    meta.put_int(
        LOG_OS_DEFAULT_SOCKET_RCVBUF_LENGTH_OFFSET,
        os_default_socket_rcvbuf_length,
    );
    meta.put_int(
        LOG_OS_MAX_SOCKET_RCVBUF_LENGTH_OFFSET,
        os_max_socket_rcvbuf_length,
    );
    meta.put_int(LOG_MAX_RESEND_OFFSET, max_resend);

    fill_default_header(meta, session_id, stream_id, initial_term_id_val);

    meta.put_long(LOG_ENTITY_TAG_OFFSET, entity_tag);
    meta.put_long(LOG_RESPONSE_CORRELATION_ID_OFFSET, response_correlation_id);
    meta.put_long(LOG_LINGER_TIMEOUT_NS_OFFSET, linger_timeout_ns);
    meta.put_long(
        LOG_UNTETHERED_WINDOW_LIMIT_TIMEOUT_NS_OFFSET,
        untethered_window_limit_timeout_ns,
    );
    meta.put_long(
        LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET,
        untethered_linger_timeout_ns,
    );
    meta.put_long(
        LOG_UNTETHERED_RESTING_TIMEOUT_NS_OFFSET,
        untethered_resting_timeout_ns,
    );

    meta.put_byte(LOG_GROUP_OFFSET, group as u8);
    meta.put_byte(LOG_IS_RESPONSE_OFFSET, is_response as u8);
    meta.put_byte(LOG_REJOIN_OFFSET, rejoin as u8);
    meta.put_byte(LOG_RELIABLE_OFFSET, reliable as u8);
    meta.put_byte(LOG_SPARSE_OFFSET, sparse as u8);
    meta.put_byte(LOG_SIGNAL_EOS_OFFSET, signal_eos as u8);
    meta.put_byte(
        LOG_SPIES_SIMULATE_CONNECTION_OFFSET,
        spies_simulate_connection as u8,
    );
    meta.put_byte(LOG_TETHER_OFFSET, tether as u8);
    meta.put_byte_release(LOG_IS_PUBLICATION_REVOKED_OFFSET, 0);
    meta.put_byte(LOG_TYPE_OFFSET, log_type);

    meta.put_long_release(LOG_END_OF_STREAM_POSITION_OFFSET, end_of_stream_pos);
}

/// Initialize the 3 partition tail counters for a log buffer starting at `starting_term_id` and `starting_term_offset`.
pub fn initialise_tail_counters(
    meta: AtomicBuffer,
    initial_term_id: i32,
    starting_term_id: i32,
    starting_term_offset: i32,
) {
    let term_count = compute_term_count(starting_term_id, initial_term_id);
    let mut active_index = index_by_term_count(term_count);

    initialise_tail_with_term_id_and_offset(
        meta,
        active_index,
        starting_term_id,
        starting_term_offset,
    );

    for i in 1..PARTITION_COUNT {
        let expected_term_id = starting_term_id
            .wrapping_add(i as i32)
            .wrapping_sub(PARTITION_COUNT as i32);
        active_index = (active_index + 1) % PARTITION_COUNT;
        initialise_tail_with_term_id(meta, active_index, expected_term_id);
    }

    meta.put_int_release(LOG_ACTIVE_TERM_COUNT_OFFSET, term_count);
}
