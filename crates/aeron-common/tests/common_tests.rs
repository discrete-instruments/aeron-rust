use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::thread;

use aeron_common::bitutil::{
    align, parse_duration_ns, parse_size, semantic_version_compose, semantic_version_major,
    semantic_version_minor, semantic_version_patch, semantic_version_to_string,
};
use aeron_common::channel_uri::{
    validate_subscription_position_params, ChannelUri, ChannelUriStringBuilder,
};
use aeron_common::clock::cached_epoch_clock_with_initial;
use aeron_common::cnc::*;
use aeron_common::command::*;
use aeron_common::concurrent::broadcast::{
    BroadcastReceiver, BroadcastTransmitter, TRAILER_LENGTH as BC_TRAILER_LENGTH,
};
use aeron_common::concurrent::counters::{
    CountersManager, CountersReader, COUNTER_MAX_KEY_LENGTH, COUNTER_MAX_LABEL_LENGTH,
    COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH, RECORD_ALLOCATED, RECORD_RECLAIMED,
};
use aeron_common::concurrent::error_log::{
    has_errors, read_error_log, DistinctErrorLog, HEADER_LENGTH as ERR_LOG_HDR_LEN,
};
use aeron_common::concurrent::ring_buffer::{
    ManyToOneRingBuffer, ReadAction, WriteResult, TRAILER_LENGTH as RB_TRAILER_LENGTH,
};
use aeron_common::concurrent::{AlignedBuffer, DirectBuffer, ManyToOneConcurrentArrayQueue};
use aeron_common::error::ErrorCode;
use aeron_common::logbuffer::descriptor::*;
use aeron_common::logbuffer::frame_descriptor::{frame_length_ordered, set_frame_type};
use aeron_common::logbuffer::term_gap_filler::try_fill_gap;
use aeron_common::logbuffer::term_gap_scanner::scan_for_gap;
use aeron_common::logbuffer::term_rebuilder::insert;
use aeron_common::logbuffer::term_scanner::scan_for_availability;
use aeron_common::logbuffer::term_unblocker::{unblock_log_buffer, unblock_term, UnblockStatus};
use aeron_common::logbuffer::{BufferClaim, HeaderWriter, LogBuffers};
use aeron_common::protocol::*;

#[test]
fn test_binary_layout_constants_parity() {
    // CnC file descriptor
    assert_eq!(CNC_VERSION, semantic_version_compose(0, 2, 0));
    assert_eq!(META_DATA_LENGTH, 128);
    assert_eq!(CNC_VERSION_FIELD_OFFSET, 0);
    assert_eq!(TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, 4);
    assert_eq!(TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, 8);
    assert_eq!(COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET, 12);
    assert_eq!(COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET, 16);
    assert_eq!(ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, 20);
    assert_eq!(CLIENT_LIVENESS_TIMEOUT_FIELD_OFFSET, 24);
    assert_eq!(START_TIMESTAMP_FIELD_OFFSET, 32);
    assert_eq!(PID_FIELD_OFFSET, 40);
    assert_eq!(FILE_PAGE_SIZE_FIELD_OFFSET, 48);

    // RingBuffer & Broadcast trailers
    assert_eq!(RB_TRAILER_LENGTH, 768);
    assert_eq!(BC_TRAILER_LENGTH, 128);

    // Counters
    assert_eq!(COUNTER_VALUE_LENGTH, 128);
    assert_eq!(COUNTER_METADATA_LENGTH, 512);
    assert_eq!(COUNTER_MAX_KEY_LENGTH, 112);
    assert_eq!(COUNTER_MAX_LABEL_LENGTH, 380);

    // Error log header
    assert_eq!(ERR_LOG_HDR_LEN, 24);

    // LogBuffer metadata offsets
    assert_eq!(TERM_TAIL_COUNTERS_OFFSET, 0);
    assert_eq!(LOG_ACTIVE_TERM_COUNT_OFFSET, 24);
    assert_eq!(LOG_END_OF_STREAM_POSITION_OFFSET, 128);
    assert_eq!(LOG_IS_CONNECTED_OFFSET, 136);
    assert_eq!(LOG_ACTIVE_TRANSPORT_COUNT_OFFSET, 140);
    assert_eq!(LOG_CORRELATION_ID_OFFSET, 256);
    assert_eq!(LOG_INITIAL_TERM_ID_OFFSET, 264);
    assert_eq!(LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET, 268);
    assert_eq!(LOG_MTU_LENGTH_OFFSET, 272);
    assert_eq!(LOG_TERM_LENGTH_OFFSET, 276);
    assert_eq!(LOG_PAGE_SIZE_OFFSET, 280);
    assert_eq!(LOG_MAX_RESEND_OFFSET, 316);
    assert_eq!(LOG_DEFAULT_FRAME_HEADER_OFFSET, 320);
    assert_eq!(LOG_ENTITY_TAG_OFFSET, 448);
    assert_eq!(LOG_IS_PUBLICATION_REVOKED_OFFSET, 496);
    assert_eq!(LOG_TYPE_OFFSET, 497);
    assert_eq!(LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET, 500);
    assert_eq!(LOG_META_DATA_LENGTH, 4096);

    // UDP frames
    assert_eq!(MIN_HEADER_LENGTH, 8);
    assert_eq!(DATA_HEADER_LENGTH, 32);
    assert_eq!(SETUP_HEADER_LENGTH, 40);
    assert_eq!(SM_HEADER_LENGTH, 36);
    assert_eq!(SM_HEADER_LENGTH_WITH_GROUP_TAG, 44);
    assert_eq!(NAK_HEADER_LENGTH, 28);
    assert_eq!(RTTM_HEADER_LENGTH, 40);
    assert_eq!(ERR_HEADER_LENGTH, 40);
    assert_eq!(RSP_SETUP_HEADER_LENGTH, 20);
}

#[test]
fn test_bitutil_and_semver() {
    let v = semantic_version_compose(1, 55, 0);
    assert_eq!(semantic_version_major(v), 1);
    assert_eq!(semantic_version_minor(v), 55);
    assert_eq!(semantic_version_patch(v), 0);
    assert_eq!(semantic_version_to_string(v), "1.55.0");

    assert_eq!(align(1, 32), 32);
    assert_eq!(align(32, 32), 32);
    assert_eq!(align(33, 32), 64);
    assert_eq!(parse_size("64k").unwrap(), 64 * 1024);
    assert_eq!(parse_size("16M").unwrap(), 16 * 1024 * 1024);
    assert_eq!(parse_size("1g").unwrap(), 1024 * 1024 * 1024);
    assert_eq!(parse_duration_ns("200ms").unwrap(), 200_000_000);
    assert_eq!(parse_duration_ns("5s").unwrap(), 5_000_000_000);
    assert_eq!(parse_duration_ns("100us").unwrap(), 100_000);
    assert_eq!(parse_duration_ns("42").unwrap(), 42);
}

#[test]
fn test_ring_buffer_wrap_claim_abort_and_unblock() {
    let cap = 1024;
    let raw = AlignedBuffer::with_capacity(cap + RB_TRAILER_LENGTH);
    let mut rb = ManyToOneRingBuffer::new(unsafe { raw.as_atomic_buffer() }).unwrap();
    assert_eq!(rb.capacity(), cap);
    assert_eq!(rb.max_message_length(), cap / 8);

    // Fill near end to exercise padding & wrap
    let payload = [0xABu8; 100];
    for _ in 0..9 {
        assert_eq!(rb.write(1, &payload), WriteResult::Success);
    }
    assert_eq!(rb.write(1, &payload), WriteResult::Full);

    let mut read_count = 0usize;
    read_count += rb.read(
        |msg_type, buf, off, len| {
            assert_eq!(msg_type, 1);
            assert_eq!(len, 100);
            let mut dst = [0u8; 100];
            buf.get_bytes(off, &mut dst);
            assert_eq!(dst, payload);
        },
        100,
    );
    // Wrap might split across 2 contiguous reads
    read_count += rb.read(|_, _, _, _| {}, 100);
    assert_eq!(read_count, 9);

    // Drop an uncommitted claim -> auto-aborts to padding!
    {
        let mut claim = rb.try_claim(2, 32).unwrap().unwrap();
        unsafe { claim.data_mut() }.fill(0x55);
        // dropped without commit
    }
    assert_eq!(rb.write(3, b"after-abort"), WriteResult::Success);

    let mut msgs = Vec::new();
    let mut safety = 0;
    while msgs.is_empty() && safety < 5 {
        rb.read(
            |t, buf, off, len| {
                let mut d = vec![0u8; len];
                buf.get_bytes(off, &mut d);
                msgs.push((t, d));
            },
            10,
        );
        safety += 1;
    }
    assert_eq!(msgs, vec![(3, b"after-abort".to_vec())]);

    // Controlled read abort/break/commit
    assert_eq!(rb.write(10, b"one"), WriteResult::Success);
    assert_eq!(rb.write(11, b"two"), WriteResult::Success);
    let n = rb.controlled_read(
        |t, _, _, _| {
            if t == 10 {
                ReadAction::Commit
            } else {
                ReadAction::Abort
            }
        },
        10,
    );
    assert_eq!(n, 1);
    let mut second = None;
    let n2 = rb.read(|t, _, _, _| second = Some(t), 10);
    assert_eq!(n2, 1);
    assert_eq!(second, Some(11));

    // Unblock test when head record has negative length (crashed producer)
    let raw2 = AlignedBuffer::with_capacity(1024 + RB_TRAILER_LENGTH);
    let mut rb2 = ManyToOneRingBuffer::new(unsafe { raw2.as_atomic_buffer() }).unwrap();
    let claim = rb2.try_claim(5, 16).unwrap().unwrap();
    std::mem::forget(claim); // simulate crashed producer holding negative length
    assert!(rb2.unblock());
    assert_eq!(rb2.write(6, b"ok"), WriteResult::Success);
    let mut got = Vec::new();
    rb2.read(|t, _, _, _| got.push(t), 10);
    assert_eq!(got, vec![6]);

    // Controlled read Commit near buffer end must not read past capacity into trailer
    let raw3 = AlignedBuffer::with_capacity(64 + RB_TRAILER_LENGTH);
    let mut rb3 = ManyToOneRingBuffer::new(unsafe { raw3.as_atomic_buffer() }).unwrap();
    // Each message with 0..8 bytes payload: record_len = 8..16, aligned = 16 bytes
    for i in 1..=6i32 {
        assert_eq!(rb3.write(i, b"abcd"), WriteResult::Success); // 16 bytes each -> 4 fill 64 bytes
        let mut seen = Vec::new();
        rb3.controlled_read(
            |t, _, _, _| {
                seen.push(t);
                ReadAction::Commit
            },
            10,
        );
        assert_eq!(seen, vec![i]);
    }
}

#[test]
fn test_ring_buffer_mpsc_concurrent() {
    let cap = 64 * 1024;
    let raw = Arc::new(AlignedBuffer::with_capacity(cap + RB_TRAILER_LENGTH));
    let mut rb = ManyToOneRingBuffer::new(unsafe { raw.as_atomic_buffer() }).unwrap();

    let producers = 4usize;
    let per_producer = 500usize;
    let handles: Vec<_> = (0..producers)
        .map(|p| {
            let raw_clone = Arc::clone(&raw);
            thread::spawn(move || {
                let rb_p = ManyToOneRingBuffer::new(unsafe { raw_clone.as_atomic_buffer() }).unwrap();
                for i in 0..per_producer {
                    let msg = ((p * 10000 + i) as u64).to_le_bytes();
                    while rb_p.write(1, &msg) == WriteResult::Full {
                        thread::yield_now();
                    }
                }
            })
        })
        .collect();

    let mut total = 0usize;
    while total < producers * per_producer {
        let n = rb.read(|t, _, _, len| {
            assert_eq!(t, 1);
            assert_eq!(len, 8);
        }, 64);
        if n == 0 {
            thread::yield_now();
        }
        total += n;
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(total, producers * per_producer);
}

#[test]
fn test_broadcast_wrap_and_lap_detection() {
    let cap = 1024;
    let raw = AlignedBuffer::with_capacity(cap + BC_TRAILER_LENGTH);
    let tx = BroadcastTransmitter::new(unsafe { raw.as_atomic_buffer() }).unwrap();
    let mut rx = BroadcastReceiver::new(unsafe { raw.as_atomic_buffer() }).unwrap();

    for i in 0..10u32 {
        tx.transmit(100, &i.to_le_bytes()).unwrap();
        let mut received = None;
        assert_eq!(
            rx.receive(|t, buf, off, len| {
                assert_eq!(t, 100);
                assert_eq!(len, 4);
                received = Some(buf.get_i32_order(off, aeron_common::agrona::buffer::ByteOrder::LittleEndian) as u32);
            })
            .unwrap(),
            1
        );
        assert_eq!(received, Some(i));
    }

    // Overwrite entire buffer multiple times to force lap
    let big = [0xCDu8; 120];
    for _ in 0..20 {
        tx.transmit(200, &big).unwrap();
    }
    let err = rx.receive(|_, _, _, _| {});
    assert!(err.is_err());
    assert!(rx.lapped_count() >= 1);
}

#[test]
fn test_counters_alloc_free_reuse() {
    let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 8);
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 8);
    let clock = Arc::new(cached_epoch_clock_with_initial(1000));
    let mut mgr = CountersManager::new(
        unsafe { meta.as_atomic_buffer() },
        unsafe { vals.as_atomic_buffer() },
        clock.clone(),
        500,
    )
    .unwrap();

    let c0 = mgr.new_counter(12, b"key0", "label-0").unwrap();
    c0.set(42);
    mgr.set_counter_registration_id(c0.id(), 999).unwrap();

    let reader = CountersReader::new(
        unsafe { meta.as_atomic_buffer() },
        unsafe { vals.as_atomic_buffer() },
    )
    .unwrap();
    assert_eq!(reader.get_counter_value(0).unwrap(), 42);
    assert_eq!(reader.get_counter_label(0).unwrap(), "label-0");
    assert_eq!(reader.get_counter_state(0).unwrap(), RECORD_ALLOCATED);
    assert_eq!(reader.find_by_type_id_and_registration_id(12, 999), 0);

    mgr.free(0).unwrap();
    assert_eq!(reader.get_counter_state(0).unwrap(), RECORD_RECLAIMED);

    // Before deadline, allocates id 1
    let c1 = mgr.new_counter(12, b"key1", "label-1").unwrap();
    assert_eq!(c1.id(), 1);

    // Advance past reuse deadline -> reuses id 0
    clock.update(1500);
    let c2 = mgr.new_counter(12, b"key2", "label-2").unwrap();
    assert_eq!(c2.id(), 0);
    assert_eq!(c2.get(), 0);
    assert_eq!(reader.get_counter_label(0).unwrap(), "label-2");
}

#[test]
fn test_distinct_error_log() {
    let buf = AlignedBuffer::with_capacity(4096);
    let clock = Arc::new(cached_epoch_clock_with_initial(100));
    let buf_ab = unsafe { buf.as_atomic_buffer() };
    let log = DistinctErrorLog::new(buf_ab, clock.clone());
    assert!(!has_errors(buf_ab));

    assert!(log.record(1, "boom"));
    clock.update(200);
    assert!(log.record(1, "boom"));
    assert!(log.record(2, "other"));
    assert!(has_errors(buf_ab));
    assert_eq!(log.num_observations(), 3);
    assert_eq!(log.distinct_entry_count(), 2);

    let mut entries = Vec::new();
    read_error_log(buf_ab, 0, |count, first, last, msg| {
        entries.push((count, first, last, msg.to_string()));
    });
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], (2, 100, 200, "boom".to_string()));
    assert_eq!(entries[1], (1, 200, 200, "other".to_string()));
}

#[test]
fn test_command_round_trips_and_alignment() {
    let scratch = AlignedBuffer::with_capacity(4096);
    let ab = unsafe { scratch.as_atomic_buffer() };

    // ImageBuffersReady with odd-length log_file_name -> 4-byte aligned source_identity
    let img_ready = ImageBuffersReady {
        correlation_id: 11,
        session_id: 22,
        stream_id: 33,
        subscription_registration_id: 44,
        subscriber_position_id: 55,
        log_file_name: "abc.log".into(), // 7 bytes -> aligned to 8
        source_identity: "127.0.0.1:40123".into(),
    };
    let written = img_ready.encode(ab, 0);
    assert_eq!(
        written,
        ImageBuffersReady::encoded_length(&img_ready.log_file_name, &img_ready.source_identity)
    );
    let decoded = ImageBuffersReady::decode(ab, 0, written).unwrap();
    assert_eq!(decoded, img_ready);

    // CounterMessage with odd-length key -> 4-byte aligned label
    let cm = CounterMessage {
        client_id: 1,
        correlation_id: 2,
        type_id: 100,
        key: vec![1, 2, 3, 4, 5],
        label: "my-counter".into(),
    };
    let cw = cm.encode(ab, 0);
    assert_eq!(cw, CounterMessage::encoded_length(5, 10));
    assert_eq!(CounterMessage::decode(ab, 0, cw, ADD_COUNTER).unwrap(), cm);

    // PublicationErrorFrame IPv4
    let pef = PublicationErrorFrame {
        registration_id: 7,
        destination_registration_id: -1,
        session_id: 8,
        stream_id: 9,
        receiver_id: 10,
        group_tag: -1,
        source_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40123),
        error_code: ErrorCode::ImageRejected,
        error_message: "bad frame".into(),
    };
    let pw = pef.encode(ab, 0);
    assert_eq!(PublicationErrorFrame::decode(ab, 0, pw).unwrap(), pef);
}

#[test]
fn test_logbuffer_algorithms() {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    let terms = logs.term_buffers();

    initialise_tail_counters(meta, 100, 100, 0);
    fill_default_header(meta, 42, 1001, 100);
    let hw = HeaderWriter::new(default_frame_header(meta));

    // Write frame at offset 0 and offset 128, leaving gap at offset 64
    let pkt = AlignedBuffer::with_capacity(64);
    let pkt_ab = unsafe { pkt.as_atomic_buffer() };
    hw.write(pkt_ab, 0, 48, 100);
    pkt_ab.put_bytes(DATA_HEADER_LENGTH, b"0123456789abcdef");
    pkt_ab.put_int_release(0, 48);
    insert(terms[0], 0, pkt_ab, 64);

    // Insert frame at offset 128 -> gap at [64, 128)
    hw.write(pkt_ab, 0, 40, 100);
    pkt_ab.put_int(DATA_TERM_OFFSET_FIELD_OFFSET, 128);
    pkt_ab.put_bytes(DATA_HEADER_LENGTH, b"abcdefgh");
    pkt_ab.put_int_release(0, 40);
    insert(terms[0], 128, pkt_ab, 64);

    let mut gaps = Vec::new();
    let cont = scan_for_gap(terms[0], 100, 0, 192, |tid, off, len| {
        gaps.push((tid, off, len));
    });
    assert_eq!(cont, 64);
    assert_eq!(gaps, vec![(100, 64, 64)]);

    // Fill gap and scan availability
    assert!(try_fill_gap(meta, terms[0], 100, 64, 64));
    let scan1 = scan_for_availability(terms[0], 0, 1408);
    assert_eq!(scan1.available, 96);
    assert_eq!(scan1.padding, 32);
    let scan2 = scan_for_availability(terms[0], 64, 1408);
    assert_eq!(scan2.available, 32);
    assert_eq!(scan2.padding, 32);

    // Unblock negative frame length
    hw.write(terms[0], 256, 64, 100);
    assert_eq!(
        unblock_term(meta, terms[0], 256, 320, 100),
        UnblockStatus::Unblocked
    );
    assert!(terms[0].get_int_volatile(256) == 64);

    // BufferClaim auto-abort on drop
    {
        hw.write(terms[0], 320, 48, 100);
        let _claim = BufferClaim::wrap(terms[0], 320, 48);
    }
    assert_eq!(terms[0].get_int_volatile(320), 48);
    assert_eq!(terms[0].get_short(320 + TYPE_FIELD_OFFSET), HDR_TYPE_PAD);

    // LogBuffer rotation across partitions
    assert!(rotate_log(meta, 0, 100));
    assert_eq!(active_term_count(meta), 1);
    assert_eq!(term_id(raw_tail_volatile(meta, 1)), 101);
    let _ = set_frame_type;
    let _ = frame_length_ordered;
    let _ = unblock_log_buffer;
}

#[test]
fn test_channel_uri_and_mpsc_queue() {
    let uri = ChannelUri::parse("aeron-spy:aeron:udp?endpoint=localhost:40123|mtu=1408|mtu=4096")
        .unwrap();
    assert!(uri.is_spy());
    assert!(uri.is_udp());
    assert_eq!(uri.get("endpoint"), Some("localhost:40123"));
    assert_eq!(uri.get("mtu"), Some("4096")); // last wins

    let built = ChannelUriStringBuilder::new()
        .media("udp")
        .endpoint("127.0.0.1:40123")
        .term_length(65536)
        .mtu(1408)
        .build()
        .unwrap();
    let reparsed = ChannelUri::parse(&built).unwrap();
    assert_eq!(reparsed.get("term-length"), Some("65536"));

    // Subscription position validation (#2294)
    let bad_partial = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|init-term-id=1").unwrap();
    assert!(validate_subscription_position_params(&bad_partial).is_err());

    let bad_align = ChannelUri::parse(
        "aeron:udp?endpoint=127.0.0.1:40123|init-term-id=1|term-id=1|term-offset=16",
    )
    .unwrap();
    assert!(validate_subscription_position_params(&bad_align).is_err());

    let good = ChannelUri::parse(
        "aeron:udp?endpoint=127.0.0.1:40123|init-term-id=1|term-id=2|term-offset=64",
    )
    .unwrap();
    assert_eq!(
        validate_subscription_position_params(&good).unwrap(),
        Some((1, 2, 64))
    );

    // Bounded MPSC queue
    let mut q = ManyToOneConcurrentArrayQueue::new(4);
    for i in 0..4 {
        q.try_offer(i).unwrap();
    }
    assert!(q.try_offer(99).is_err());
    let mut out = Vec::new();
    assert_eq!(q.drain(|v| out.push(v), 10), 4);
    assert_eq!(out, vec![0, 1, 2, 3]);
}

#[test]
fn audit_phase1_common_regressions() {
    use aeron_common::mapped_file::MappedFile;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeron-common-audit-{}-{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. 16 KiB page-size LogBuffers places metadata at total_len - LOG_META_DATA_LENGTH
    let log_path = dir.join("log-16k.logbuffer");
    let term_len = TERM_MIN_LENGTH; // 65536
    let page_size = 16384;
    let total_len = compute_log_length(term_len, page_size); // 212992
    assert_eq!(total_len, 212_992);
    {
        let mapped = Arc::new(MappedFile::create_new(&log_path, total_len, false, false).unwrap());
        let ab = unsafe { mapped.as_atomic_buffer() };
        ab.put_int(
            total_len - LOG_META_DATA_LENGTH + LOG_TERM_LENGTH_OFFSET,
            term_len as i32,
        );
        ab.put_int(
            total_len - LOG_META_DATA_LENGTH + LOG_PAGE_SIZE_OFFSET,
            page_size as i32,
        );
        let logs = LogBuffers::from_mapped(mapped).unwrap();
        assert_eq!(logs.term_length(), term_len);
        assert_eq!(logs.meta_data().get_int(LOG_TERM_LENGTH_OFFSET), term_len as i32);
        assert_eq!(logs.meta_data_slice().unwrap().len(), LOG_META_DATA_LENGTH);
    }

    // 2. parse_size overflow rejection
    assert!(parse_size("18014398509481984k").is_err());
    assert!(parse_size("18446744073709551615g").is_err());

    // 3. try_fill_gap with gap_length == 0 must return false and preserve live frame
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let term = logs.term_buffers()[0];
    term.put_int_release(0, 64);
    assert!(!try_fill_gap(logs.meta_data(), term, 1, 0, 0));
    assert_eq!(term.get_int_volatile(0), 64);

    // 4. read_loss_report_buffer with non-4B-aligned channel (34B) + invalid UTF-8 bytes
    let loss_raw = AlignedBuffer::with_capacity(512);
    let lab = unsafe { loss_raw.as_atomic_buffer() };
    lab.put_long(0, 1);
    lab.put_long(8, 128);
    lab.put_long(16, 10);
    lab.put_long(24, 20);
    lab.put_int(32, 5);
    lab.put_int(36, 9);
    let mut bad_chan = vec![b'x'; 33];
    bad_chan.push(0xFF); // 34 raw bytes -> prefix(4)+34=38 -> aligned 40 bytes
    lab.put_length_prefixed_bytes(40, &bad_chan);
    lab.put_string_ascii(40 + align(4 + bad_chan.len(), 4), "127.0.0.1:40123");
    let mut got = Vec::new();
    let count = read_loss_report_buffer(lab, |_, _, _, _, _, _, _, src| {
        got.push(src.to_string());
    });
    assert_eq!(count, 1);
    assert_eq!(got, vec!["127.0.0.1:40123"]);

    // 5. CountersReader::with_owner survives MappedFile drop
    let cnc_path = dir.join("cnc.dat");
    let meta_len = COUNTER_METADATA_LENGTH * 4;
    let vals_len = COUNTER_VALUE_LENGTH * 4;
    let cnc_len = compute_cnc_file_length(meta_len + vals_len, 4096);
    let reader = {
        let mapped = MappedFile::create_new(&cnc_path, cnc_len, false, true).unwrap();
        let ab = unsafe { mapped.as_atomic_buffer() };
        fill_meta_data(
            ab,
            0,
            0,
            meta_len as i32,
            vals_len as i32,
            5_000_000_000,
            0,
            100,
            1,
            4096,
        );
        signal_cnc_ready(ab);
        let mut mgr = CountersManager::new(
            create_counters_meta_data_buffer(ab),
            create_counters_values_buffer(ab),
            Arc::new(cached_epoch_clock_with_initial(100)),
            0,
        )
        .unwrap();
        let c = mgr.new_counter(7, b"k", "alive-after-drop").unwrap();
        c.set(12345);
        CountersReader::with_owner(
            create_counters_meta_data_buffer(ab),
            create_counters_values_buffer(ab),
            mapped.inner_arc(),
        )
        .unwrap()
    };
    assert_eq!(reader.get_counter_value(0).unwrap(), 12345);
    assert_eq!(reader.get_counter_label(0).unwrap(), "alive-after-drop");

    let _ = std::fs::remove_dir_all(&dir);
}
