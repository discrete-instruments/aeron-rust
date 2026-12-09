use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::thread;
#[cfg(not(miri))]
use std::time::{SystemTime, UNIX_EPOCH};

use aeron_common::bitutil::{align, semantic_version_compose};
use aeron_common::channel_uri::{ChannelUri, ChannelUriStringBuilder};
use aeron_common::clock::{cached_epoch_clock_with_initial, EpochClock, FnClock};
use aeron_common::cnc::*;
use aeron_common::command::{
    CounterMessage, CounterUpdate, ImageBuffersReady, StaticCounterMessage, ON_COUNTER_READY,
    ON_UNAVAILABLE_COUNTER,
};
use aeron_common::concurrent::broadcast::{
    BroadcastReceiver, BroadcastTransmitter, TRAILER_LENGTH as BC_TRAILER_LENGTH,
};
use aeron_common::concurrent::counters::{
    CountersManager, COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH,
};
use aeron_common::concurrent::ring_buffer::{
    ManyToOneRingBuffer, TRAILER_LENGTH as RB_TRAILER_LENGTH,
};
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, AtomicCounter, DirectBuffer};
use aeron_common::counters::{
    encode_local_sockaddr_key, find_local_sockaddr, find_local_sockaddrs, ChannelEndpointStatus,
    DRIVER_LOCAL_SOCKADDR_TYPE_ID, NODE_CONTROL_TOGGLE_TYPE_ID, PERSISTENT_SUBSCRIPTION_STATE_TYPE_ID,
};
use aeron_common::error::ErrorCode;
use aeron_common::logbuffer::descriptor::*;
use aeron_common::logbuffer::frame_descriptor::{frame_length_ordered, is_padding_frame};
use aeron_common::logbuffer::term_reader::{controlled_read_bounded, read_bounded};
use aeron_common::logbuffer::{BufferClaim, ControlledAction, Header, HeaderWriter, LogBuffers};
#[cfg(not(miri))]
use aeron_common::mapped_file::{MappedFile, MemoryAdvice};
use aeron_common::protocol::*;

#[cfg(not(miri))]
fn unique_temp_path(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aeron-common-golden-{name}-{}-{nanos}.dat",
        std::process::id()
    ))
}

#[test]
fn golden_udp_protocol_frame_layouts_and_resolution_entries() {
    // DATA & PAD
    assert_eq!(DATA_HEADER_LENGTH, 32);
    assert_eq!(HDR_TYPE_PAD, 0x00);
    let mut data_bytes = [0u8; DATA_HEADER_LENGTH];
    DataHeader {
        frame_length: 96,
        version: CURRENT_VERSION,
        flags: DATA_BEGIN_FLAG | DATA_END_FLAG,
        header_type: HDR_TYPE_DATA,
        term_offset: 0x0102_0304,
        session_id: 0x1122_3344,
        stream_id: 1001,
        term_id: 7,
        reserved_value: 0x0102_0304_0506_0708,
    }
    .encode(unsafe { AtomicBuffer::from_mut_slice(&mut data_bytes) }, 0);
    assert_eq!(&data_bytes[0..4], &96i32.to_le_bytes());
    assert_eq!(data_bytes[4], CURRENT_VERSION as u8);
    assert_eq!(data_bytes[5], DATA_BEGIN_FLAG | DATA_END_FLAG);
    assert_eq!(&data_bytes[6..8], &HDR_TYPE_DATA.to_le_bytes());
    assert_eq!(&data_bytes[8..12], &0x0102_0304i32.to_le_bytes());
    assert_eq!(&data_bytes[12..16], &0x1122_3344i32.to_le_bytes());
    assert_eq!(&data_bytes[16..20], &1001i32.to_le_bytes());
    assert_eq!(&data_bytes[20..24], &7i32.to_le_bytes());
    assert_eq!(&data_bytes[24..32], &0x0102_0304_0506_0708i64.to_le_bytes());

    // SETUP
    assert_eq!(SETUP_HEADER_LENGTH, 40);
    let mut setup_bytes = [0u8; SETUP_HEADER_LENGTH];
    let setup = SetupFrame {
        flags: 0x40,
        term_offset: 64,
        session_id: 42,
        stream_id: 1002,
        initial_term_id: -3,
        active_term_id: -2,
        term_length: 65536,
        mtu_length: 1408,
        ttl: 16,
    };
    setup.encode(&mut setup_bytes);
    assert_eq!(&setup_bytes[0..4], &40i32.to_le_bytes());
    assert_eq!(&setup_bytes[6..8], &HDR_TYPE_SETUP.to_le_bytes());
    assert_eq!(SetupFrame::decode(&setup_bytes), Some(setup));

    // SM without and with group_tag
    assert_eq!(SM_HEADER_LENGTH, 36);
    assert_eq!(SM_HEADER_LENGTH_WITH_GROUP_TAG, 44);
    let mut sm_plain = [0u8; SM_HEADER_LENGTH];
    let sm = StatusMessageFrame {
        flags: 0x80,
        session_id: 42,
        stream_id: 1002,
        consumption_term_id: 5,
        consumption_term_offset: 128,
        receiver_window: 32768,
        receiver_id: 999,
        group_tag: None,
    };
    assert_eq!(sm.encode(&mut sm_plain), SM_HEADER_LENGTH);
    assert_eq!(StatusMessageFrame::decode(&sm_plain), Some(sm));

    let mut sm_gtag_buf = [0u8; SM_HEADER_LENGTH_WITH_GROUP_TAG];
    let sm_gtag = StatusMessageFrame {
        group_tag: Some(0x1234_5678_9abc_def0),
        ..sm
    };
    assert_eq!(
        sm_gtag.encode(&mut sm_gtag_buf),
        SM_HEADER_LENGTH_WITH_GROUP_TAG
    );
    assert_eq!(StatusMessageFrame::decode(&sm_gtag_buf), Some(sm_gtag));

    // NAK
    assert_eq!(NAK_HEADER_LENGTH, 28);
    let mut nak_buf = [0u8; NAK_HEADER_LENGTH];
    let nak = NakFrame {
        session_id: 11,
        stream_id: 22,
        term_id: 33,
        term_offset: 64,
        length: 1024,
    };
    nak.encode(&mut nak_buf);
    assert_eq!(NakFrame::decode(&nak_buf), Some(nak));

    // ERR
    let mut err_buf = [0u8; 128];
    let err = ErrorFrame {
        flags: 0,
        session_id: 1,
        stream_id: 2,
        receiver_id: 3,
        group_tag: 4,
        error_code: ErrorCode::InvalidChannel,
        error_message: "bad endpoint".to_string(),
    };
    let err_len = err.encode(&mut err_buf);
    assert_eq!(ErrorFrame::decode(&err_buf[..err_len]), Some(err));

    // RTTM
    assert_eq!(RTTM_HEADER_LENGTH, 40);
    let mut rttm_buf = [0u8; RTTM_HEADER_LENGTH];
    let rttm = RttMeasurementFrame {
        flags: 0x80,
        session_id: 5,
        stream_id: 6,
        echo_timestamp: 123_456,
        reception_delta: 789,
        receiver_id: 99,
    };
    rttm.encode(&mut rttm_buf);
    assert_eq!(RttMeasurementFrame::decode(&rttm_buf), Some(rttm));

    // RSP_SETUP
    assert_eq!(RSP_SETUP_HEADER_LENGTH, 20);
    let mut rsp_buf = [0u8; RSP_SETUP_HEADER_LENGTH];
    let rsp = ResponseSetupFrame {
        session_id: 7,
        stream_id: 8,
        response_session_id: 9,
    };
    rsp.encode(&mut rsp_buf);
    assert_eq!(ResponseSetupFrame::decode(&rsp_buf), Some(rsp));

    // RES + ResolutionEntry IPv4/IPv6 over dirty buffer (0xAA), alignment + pad zeroing + truncation
    assert_eq!(HDR_TYPE_RES, 0x07);
    assert_eq!(RES_HEADER_LENGTH, 8);
    assert_eq!(RES_MAX_NAME_LENGTH, 512);
    let mut dirty = [0xAAu8; 128];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut dirty) };
    let v4 = ResolutionEntry {
        res_type: RES_TYPE_NAME_TO_IP4_MD,
        res_flags: 1,
        udp_port: 40123,
        age_in_ms: 250,
        address: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        name: "node-a".to_string(),
    };
    let v4_len = v4.encode(ab, 0);
    assert_eq!(v4_len, v4.encoded_length());
    assert_eq!(v4_len % 8, 0);
    // "node-a" = 6 bytes after 14 bytes (name_off=12 + 2 len = 14) -> 20 -> aligned to 24 => bytes [20..24] must be zero
    assert_eq!(&dirty[20..24], &[0, 0, 0, 0]);
    assert_eq!(
        ResolutionEntry::entry_length_in(ab, 0, v4_len),
        Some(v4_len)
    );
    assert_eq!(ResolutionEntry::decode(ab, 0, v4_len), Some((v4.clone(), v4_len)));
    // Truncated slice rejects cleanly
    assert_eq!(ResolutionEntry::decode(ab, 0, v4_len - 5), None);
    assert_eq!(ResolutionEntry::entry_length_in(ab, 0, 10), None);

    let v6 = ResolutionEntry {
        res_type: RES_TYPE_NAME_TO_IP6_MD,
        res_flags: 0,
        udp_port: 40456,
        age_in_ms: 500,
        address: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        name: "ipv6-peer".to_string(),
    };
    let v6_len = v6.encode(ab, v4_len);
    assert_eq!(v6_len, v6.encoded_length());
    assert_eq!(v6_len % 8, 0);
    assert_eq!(ResolutionEntry::decode(ab, v4_len, v6_len), Some((v6, v6_len)));
}

#[test]
fn golden_cnc_descriptor_slices_log_metadata_and_loss_report() {
    assert_eq!(CNC_VERSION, semantic_version_compose(0, 2, 0));
    assert_eq!(META_DATA_LENGTH, 128);
    assert_eq!(LOG_META_DATA_LENGTH, 4096);
    assert_eq!(TERM_TAIL_COUNTERS_OFFSET, 0);
    assert_eq!(LOG_ACTIVE_TERM_COUNT_OFFSET, 24);
    assert_eq!(LOG_END_OF_STREAM_POSITION_OFFSET, 128);
    assert_eq!(LOG_IS_CONNECTED_OFFSET, 136);
    assert_eq!(LOG_ACTIVE_TRANSPORT_COUNT_OFFSET, 140);
    assert_eq!(LOG_CORRELATION_ID_OFFSET, 256);
    assert_eq!(LOG_INITIAL_TERM_ID_OFFSET, 264);
    assert_eq!(LOG_DEFAULT_FRAME_HEADER_OFFSET, 320);
    assert_eq!(LOG_ENTITY_TAG_OFFSET, 448);
    assert_eq!(LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET, 500);
    assert_eq!(PERSISTENT_SUBSCRIPTION_STATE_TYPE_ID, 114);
    assert_eq!(NODE_CONTROL_TOGGLE_TYPE_ID, 233);

    // Owned BufferSlice partitioning across mapped cnc.dat + MappedFile VM helpers
    #[cfg(not(miri))]
    {
        let cnc_path = unique_temp_path("cnc");
        let to_driver_len = 4096 + RB_TRAILER_LENGTH;
        let to_clients_len = 4096 + BC_TRAILER_LENGTH;
        let counters_meta_len = COUNTER_METADATA_LENGTH * 8;
        let counters_vals_len = COUNTER_VALUE_LENGTH * 8;
        let err_log_len = 4096;
        let total = META_DATA_LENGTH
            + to_driver_len
            + to_clients_len
            + counters_meta_len
            + counters_vals_len
            + err_log_len;

        let mapped = MappedFile::create_new(&cnc_path, total, false, true).unwrap();
        let ab = unsafe { mapped.as_atomic_buffer() };
        ab.put_int(CNC_VERSION_FIELD_OFFSET, CNC_VERSION);
        ab.put_int(TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, to_driver_len as i32);
        ab.put_int(TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, to_clients_len as i32);
        ab.put_int(
            COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
            counters_meta_len as i32,
        );
        ab.put_int(
            COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
            counters_vals_len as i32,
        );
        ab.put_int(ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, err_log_len as i32);
        ab.put_int(FILE_PAGE_SIZE_FIELD_OFFSET, MappedFile::page_size() as i32);

        assert!(MappedFile::page_size() >= 4096);
        mapped.pre_touch();
        mapped.pre_touch_write();
        mapped.advise(MemoryAdvice::Sequential).unwrap();
        assert!(is_cnc_file_length_sufficient(ab));
        assert_eq!(meta_data_slice(&mapped).unwrap().len(), META_DATA_LENGTH);
        assert_eq!(to_driver_slice(&mapped).unwrap().len(), to_driver_len);
        assert_eq!(to_clients_slice(&mapped).unwrap().len(), to_clients_len);
        assert_eq!(
            counters_meta_data_slice(&mapped).unwrap().len(),
            counters_meta_len
        );
        assert_eq!(
            counters_values_slice(&mapped).unwrap().len(),
            counters_vals_len
        );
        assert_eq!(error_log_slice(&mapped).unwrap().len(), err_log_len);
        drop(mapped);
        let _ = std::fs::remove_file(&cnc_path);
    }

    // Loss report buffer read (64-byte aligned entries, 4-byte aligned channel field)
    let loss_raw = AlignedBuffer::with_capacity(512);
    let lab = unsafe { loss_raw.as_atomic_buffer() };
    lab.put_long(0, 3); // observation_count
    lab.put_long(8, 2048); // total_bytes_lost
    lab.put_long(16, 100); // first_ts
    lab.put_long(24, 200); // last_ts
    lab.put_int(32, 77); // session_id
    lab.put_int(36, 1001); // stream_id
    let p1 = align(lab.put_string_ascii(40, "aeron:udp"), 4);
    let _p2 = lab.put_string_ascii(40 + p1, "127.0.0.1:40123");

    let mut entries = Vec::new();
    let count = read_loss_report_buffer(
        lab,
        |obs, bytes, first_ts, last_ts, sid, stid, chan, src| {
            entries.push((
                obs,
                bytes,
                first_ts,
                last_ts,
                sid,
                stid,
                chan.to_string(),
                src.to_string(),
            ));
        },
    );
    assert_eq!(count, 1);
    assert_eq!(
        entries[0],
        (
            3,
            2048,
            100,
            200,
            77,
            1001,
            "aeron:udp".to_string(),
            "127.0.0.1:40123".to_string()
        )
    );
}

#[test]
fn command_pad_zeroing_and_counter_update_decode_for() {
    // Fill target buffers with 0xAA before encoding to prove trailing alignment bytes are zeroed
    let mut dirty = [0xAAu8; 512];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut dirty) };

    let cm = CounterMessage {
        client_id: 1,
        correlation_id: 2,
        type_id: 1000,
        key: vec![1, 2, 3, 4, 5], // 5 bytes -> aligned to 8 => 3 pad bytes
        label: "lbl".to_string(),
    };
    let cm_len = cm.encode(ab, 0);
    assert_eq!(cm_len, CounterMessage::encoded_length(5, 3));
    assert_eq!(&dirty[29..32], &[0, 0, 0]);

    dirty.fill(0xAA);
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut dirty) };
    let scm = StaticCounterMessage {
        client_id: 1,
        correlation_id: 2,
        registration_id: 3,
        type_id: 1001,
        key: vec![9], // 1 byte -> aligned to 4 => 3 pad bytes
        label: "stat".to_string(),
    };
    let scm_len = scm.encode(ab, 0);
    assert_eq!(scm_len, StaticCounterMessage::encoded_length(1, 4));
    assert_eq!(&dirty[33..36], &[0, 0, 0]);

    dirty.fill(0xAA);
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut dirty) };
    let ibr = ImageBuffersReady {
        correlation_id: 10,
        session_id: 20,
        stream_id: 30,
        subscription_registration_id: 40,
        subscriber_position_id: 1,
        log_file_name: "ab".to_string(), // offset 28 + 4 + 2 = 34 -> 2 pad bytes [34..36]
        source_identity: "peer".to_string(),
    };
    let ibr_len = ibr.encode(ab, 0);
    assert_eq!(ibr_len, ImageBuffersReady::encoded_length("ab", "peer"));
    assert_eq!(&dirty[34..36], &[0, 0]);

    // CounterUpdate::decode_for distinguishes ON_COUNTER_READY vs ON_UNAVAILABLE_COUNTER
    let cu_raw = AlignedBuffer::with_capacity(64);
    let cu_ab = unsafe { cu_raw.as_atomic_buffer() };
    CounterUpdate {
        correlation_id: 55,
        counter_id: 9,
    }
    .encode(cu_ab, 0);
    assert_eq!(
        CounterUpdate::decode_for(cu_ab, 0, CounterUpdate::LENGTH, ON_COUNTER_READY)
            .unwrap()
            .counter_id,
        9
    );
    assert!(CounterUpdate::decode_for(cu_ab, 0, 4, ON_UNAVAILABLE_COUNTER).is_err());
}

#[test]
fn atomic_counter_propose_max_multithreaded_and_agrona_v2_11_primitives() {
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 2);
    let ab = unsafe { vals.as_atomic_buffer() };
    let counter = Arc::new(AtomicCounter::new(ab, 0).unwrap());
    counter.set(0);

    let handles: Vec<_> = (0..4)
        .map(|tid| {
            let c = Arc::clone(&counter);
            thread::spawn(move || {
                for step in 1..=2500 {
                    let candidate = (step * 4 + tid) as i64;
                    c.propose_max(candidate);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(counter.get(), 2500 * 4 + 3);

    // AtomicBuffer *_relaxed / *_acquire / *_release & set_memory / put_bytes_from
    let scratch = AlignedBuffer::with_capacity(64);
    let sab = unsafe { scratch.as_atomic_buffer() };
    sab.set_memory(0, 32, 0x5A);
    let src = AlignedBuffer::with_capacity(16);
    let src_ab = unsafe { src.as_atomic_buffer() };
    src_ab.put_bytes_relaxed(0, b"agrona-v211!");
    sab.put_bytes_from(8, &src_ab, 0, 12);
    let mut out = [0u8; 12];
    sab.get_bytes_relaxed(8, &mut out);
    assert_eq!(&out, b"agrona-v211!");
    sab.put_int_relaxed(32, -123_456);
    assert_eq!(sab.get_int_relaxed(32), -123_456);
    sab.put_int_release(36, 777);
    assert_eq!(sab.get_int_acquire(36), 777);
    sab.put_long_release(40, 0x0102_0304_0506_0708);
    assert_eq!(sab.get_long_acquire(40), 0x0102_0304_0506_0708);

    // ManyToOneRingBuffer try_claim auto-abort on Drop across panic unwind
    let rb_raw = AlignedBuffer::with_capacity(4096 + RB_TRAILER_LENGTH);
    let mut rb = ManyToOneRingBuffer::new(unsafe { rb_raw.as_atomic_buffer() }).unwrap();
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut claim = rb.try_claim(10, 16).unwrap().unwrap();
        claim.put_bytes(0, b"uncommitted-msg!").unwrap();
        panic!("simulated unwind before commit");
    }));
    assert!(res.is_err());
    assert_eq!(rb.read(|_, _, _, _| panic!("aborted claim must not be read"), 8), 0);

    // BroadcastTransmitter::transmit_with zero-copy roundtrip
    let bc_raw = AlignedBuffer::with_capacity(4096 + BC_TRAILER_LENGTH);
    let tx = BroadcastTransmitter::new(unsafe { bc_raw.as_atomic_buffer() }).unwrap();
    let mut rx = BroadcastReceiver::new(unsafe { bc_raw.as_atomic_buffer() }).unwrap();
    tx.transmit_with(42, 11, |buf, off| {
        buf.put_bytes_relaxed(off, b"zero-copy!!");
    })
    .unwrap();
    let mut got = Vec::new();
    assert_eq!(
        rx.receive(|ty, buf, off, len| {
            assert_eq!(ty, 42);
            let mut v = vec![0u8; len];
            buf.get_bytes(off, &mut v);
            got = v;
        })
        .unwrap(),
        1
    );
    assert_eq!(&got, b"zero-copy!!");

    // FnClock smoke check
    let ticks = AtomicI64::new(42);
    let clock = FnClock(|| ticks.load(Ordering::Relaxed));
    assert_eq!(clock.time(), 42);
}

#[test]
fn buffer_claim_typed_writers_drop_unwind_and_term_reader_unwind_safety() {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let term = logs.term_buffers()[0];

    // Write valid frame #1 using BufferClaim typed writers
    let mut def_hdr = [0u8; DATA_HEADER_LENGTH];
    DataHeader {
        frame_length: DATA_HEADER_LENGTH as i32,
        version: CURRENT_VERSION,
        flags: DATA_UNFRAGMENTED,
        header_type: HDR_TYPE_DATA,
        term_offset: 0,
        session_id: 9,
        stream_id: 1,
        term_id: 1,
        reserved_value: 0,
    }
    .encode(unsafe { AtomicBuffer::from_mut_slice(&mut def_hdr) }, 0);
    let hw = HeaderWriter::new(unsafe { AtomicBuffer::from_slice(&def_hdr) });

    let frame1_len = DATA_HEADER_LENGTH + 32;
    hw.write(term, 0, frame1_len as i32, 1);
    let mut claim1 = BufferClaim::wrap(term, 0, frame1_len);
    claim1
        .put_u8(0, 0x7E)
        .put_u16(1, 0xABCD)
        .put_i32(4, -555)
        .put_u32(8, 0xCAFE_BABE)
        .put_i64(16, -9_000_000_001)
        .put_u64(24, 0xDEAD_BEEF_1234_5678);
    claim1.commit();

    // Verify frame #1 payload bytes
    assert_eq!(term.get_byte(DATA_HEADER_LENGTH), 0x7E);
    assert_eq!(term.get_u16(DATA_HEADER_LENGTH + 1), 0xABCD);
    assert_eq!(term.get_int(DATA_HEADER_LENGTH + 4), -555);
    assert_eq!(term.get_int(DATA_HEADER_LENGTH + 8) as u32, 0xCAFE_BABE);
    assert_eq!(term.get_long(DATA_HEADER_LENGTH + 16), -9_000_000_001);
    assert_eq!(
        term.get_long(DATA_HEADER_LENGTH + 24) as u64,
        0xDEAD_BEEF_1234_5678
    );

    // Frame #2 claims & panics before commit -> Drop must convert to padding (positive len, never wedged negative)
    hw.write(term, frame1_len, frame1_len as i32, 1);
    frame_length_ordered(term, frame1_len, -(frame1_len as i32));
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let mut c2 = BufferClaim::wrap(term, frame1_len, frame1_len);
        c2.put_bytes_at(0, b"aborted");
        panic!("panic inside claim before commit");
    }));
    assert!(panic_res.is_err());
    assert!(term.get_int(frame1_len) > 0);
    assert!(is_padding_frame(term, frame1_len));

    // Frame #3 valid after padding frame
    let off3 = frame1_len * 2;
    hw.write(term, off3, frame1_len as i32, 1);
    let mut c3 = BufferClaim::wrap(term, off3, frame1_len);
    c3.put_bytes_at(0, b"frame-3");
    c3.commit();

    // TermReader unwind safety: frame #1 succeeds, frame #3 panics -> position advances past frame #1 + #2
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH);
    let sub_pos = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 0).unwrap();
    sub_pos.set(0);
    let mut hdr = Header::new(1, TERM_MIN_LENGTH);
    let r = catch_unwind(AssertUnwindSafe(|| {
        let mut seen = 0;
        read_bounded(
            term,
            0,
            off3 + frame1_len,
            10,
            &mut hdr,
            |_data, _h| {
                seen += 1;
                if seen == 2 {
                    panic!("panic in user handler on second frame");
                }
            },
            0,
            &sub_pos,
        );
    }));
    assert!(r.is_err());
    assert!(sub_pos.get() >= (frame1_len * 2) as i64);

    // ControlledTermReader unwind safety: aborting/panicking on frame #3 leaves frame #3 uncommitted!
    sub_pos.set(0);
    let r2 = catch_unwind(AssertUnwindSafe(|| {
        let mut seen = 0;
        controlled_read_bounded(
            term,
            0,
            off3 + frame1_len,
            10,
            &mut hdr,
            |_data, _h| {
                seen += 1;
                if seen == 2 {
                    panic!("panic in controlled handler");
                }
                ControlledAction::Continue
            },
            0,
            &sub_pos,
        );
    }));
    assert!(r2.is_err());
    assert_eq!(sub_pos.get(), (frame1_len * 2) as i64);

    // Checked arithmetic overflow guard: huge term_offset near usize::MAX must return 0 cleanly
    assert_eq!(
        read_bounded(
            term,
            usize::MAX - 8,
            usize::MAX,
            4,
            &mut hdr,
            |_, _| panic!("must not deliver overflowed frame"),
            0,
            &sub_pos,
        ),
        0
    );
}

#[test]
fn counters_sockaddr_active_filter_and_uri_builder_roundtrips() {
    let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 8);
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 8);
    let clock = Arc::new(cached_epoch_clock_with_initial(1000)) as Arc<dyn EpochClock>;
    let mut mgr = CountersManager::new(
        unsafe { meta.as_atomic_buffer() },
        unsafe { vals.as_atomic_buffer() },
        clock,
        0,
    )
    .unwrap();

    let chan_id = 5;
    let init_key = encode_local_sockaddr_key(
        chan_id,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40001),
    );
    let id_init = mgr
        .allocate(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &init_key, "init-addr")
        .unwrap();
    AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, id_init)
        .unwrap()
        .set(ChannelEndpointStatus::INITIALIZING);

    let closing_key = encode_local_sockaddr_key(
        chan_id,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40002),
    );
    let id_closing = mgr
        .allocate(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &closing_key, "closing-addr")
        .unwrap();
    AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, id_closing)
        .unwrap()
        .set(ChannelEndpointStatus::CLOSING);

    let err_key = encode_local_sockaddr_key(
        chan_id,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40003),
    );
    let id_err = mgr
        .allocate(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &err_key, "err-addr")
        .unwrap();
    AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, id_err)
        .unwrap()
        .set(ChannelEndpointStatus::ERRORED);

    let active_key = encode_local_sockaddr_key(
        chan_id,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40123),
    );
    let id_active = mgr
        .allocate(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &active_key, "active-addr")
        .unwrap();
    AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, id_active)
        .unwrap()
        .set(ChannelEndpointStatus::ACTIVE);

    let reader = mgr.reader();
    assert_eq!(
        find_local_sockaddr(&reader, chan_id).as_deref(),
        Some("127.0.0.1:40123")
    );
    assert_eq!(
        find_local_sockaddrs(&reader, chan_id),
        vec!["127.0.0.1:40123".to_string()]
    );

    // find_by_type_id_and_key hit & miss returning NULL_VALUE (-1)
    let matched = reader.find_by_type_id_and_key(DRIVER_LOCAL_SOCKADDR_TYPE_ID, |k| {
        k.get_i32_order(0, aeron_common::agrona::buffer::ByteOrder::LittleEndian) == chan_id
            && k.get_i32_order(4, aeron_common::agrona::buffer::ByteOrder::LittleEndian) > 0
    });
    assert_eq!(matched, id_init);
    assert_eq!(
        reader.find_by_type_id_and_key(DRIVER_LOCAL_SOCKADDR_TYPE_ID, |k| {
            k.get_i32_order(0, aeron_common::agrona::buffer::ByteOrder::LittleEndian) == 999
        }),
        aeron_common::NULL_VALUE
    );

    // ChannelUriStringBuilder::from_uri (plain and aeron-spy:) + clear + all new setters
    let uri = ChannelUriStringBuilder::new()
        .prefix("aeron-spy")
        .media("udp")
        .endpoint("127.0.0.1:40123")
        .socket_tos(46)
        .media_rcv_timestamp_offset("reserved")
        .channel_rcv_timestamp_offset("0")
        .channel_snd_timestamp_offset("8")
        .response_endpoint("127.0.0.1:40124")
        .response_correlation_id(77)
        .nak_delay(1_000_000)
        .untethered_window_limit_timeout(5_000_000)
        .untethered_linger_timeout(2_000_000)
        .untethered_resting_timeout(3_000_000)
        .stream_id(1001)
        .ats(true)
        .build()
        .unwrap();
    let parsed = ChannelUri::parse(&uri).unwrap();
    assert!(parsed.is_spy());
    let mut rebuilt = ChannelUriStringBuilder::from_uri(&parsed);
    let uri2 = rebuilt.clone().build().unwrap();
    let parsed2 = ChannelUri::parse(&uri2).unwrap();
    assert_eq!(parsed2.get("so-tos"), Some("46"));
    assert_eq!(parsed2.get("media-rcv-ts-offset"), Some("reserved"));
    assert_eq!(parsed2.get("channel-rcv-ts-offset"), Some("0"));
    assert_eq!(parsed2.get("channel-snd-ts-offset"), Some("8"));
    assert_eq!(parsed2.get("response-endpoint"), Some("127.0.0.1:40124"));
    assert_eq!(parsed2.get("response-correlation-id"), Some("77"));
    assert_eq!(parsed2.get("nak-delay"), Some("1000000"));
    assert_eq!(parsed2.get("untethered-window-limit-timeout"), Some("5000000"));
    assert_eq!(parsed2.get("untethered-linger-timeout"), Some("2000000"));
    assert_eq!(parsed2.get("untethered-resting-timeout"), Some("3000000"));
    assert_eq!(parsed2.get("stream-id"), Some("1001"));
    assert_eq!(parsed2.get("ats"), Some("true"));

    rebuilt.clear();
    let plain = ChannelUriStringBuilder::from_uri(
        &ChannelUri::parse("aeron:ipc").unwrap(),
    )
    .response_correlation_id_str("prototype")
    .build()
    .unwrap();
    assert!(plain.starts_with("aeron:ipc?"));
    assert_eq!(
        ChannelUri::parse(&plain)
            .unwrap()
            .get("response-correlation-id"),
        Some("prototype")
    );
}
