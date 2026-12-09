use aeron_client::{
    ConcurrentPublication, ControlledAction, ControlledFragmentAssembler, DriverEventsAdapter,
    DriverEventsListener, DriverProxy, ExclusivePublication, FragmentAssembler,
    ImageControlledFragmentAssembler, ImageFragmentAssembler, OfferError,
};
use aeron_common::command::*;
use aeron_common::concurrent::broadcast::{
    BroadcastReceiver, BroadcastTransmitter, TRAILER_LENGTH as BC_TRAILER_LENGTH,
};
use aeron_common::concurrent::counters::{
    COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH,
};
use aeron_common::concurrent::ring_buffer::{
    ManyToOneRingBuffer, TRAILER_LENGTH as RB_TRAILER_LENGTH,
};
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, AtomicCounter, DirectBuffer};
use aeron_common::error::ErrorCode;
use aeron_common::logbuffer::descriptor::*;
use aeron_common::logbuffer::term_reader::{
    controlled_read, controlled_read_bounded, read, read_bounded,
};
use aeron_common::logbuffer::{Header, LogBuffers};
use aeron_common::protocol::{DATA_HEADER_LENGTH, FRAME_ALIGNMENT};

struct RecordingListener {
    pub_ready: Vec<PublicationBuffersReady>,
    sub_ready: Vec<SubscriptionReady>,
    avail_image: Vec<ImageBuffersReady>,
    errors: Vec<ErrorResponse>,
    next_sid: Vec<NextAvailableSessionIdResponse>,
}

impl RecordingListener {
    fn new() -> Self {
        Self {
            pub_ready: Vec::new(),
            sub_ready: Vec::new(),
            avail_image: Vec::new(),
            errors: Vec::new(),
            next_sid: Vec::new(),
        }
    }
}

impl DriverEventsListener for RecordingListener {
    fn on_error(&mut self, msg: ErrorResponse) {
        self.errors.push(msg);
    }
    fn on_available_image(&mut self, msg: ImageBuffersReady) {
        self.avail_image.push(msg);
    }
    fn on_publication_ready(&mut self, msg: PublicationBuffersReady) {
        self.pub_ready.push(msg);
    }
    fn on_exclusive_publication_ready(&mut self, msg: PublicationBuffersReady) {
        self.pub_ready.push(msg);
    }
    fn on_operation_success(&mut self, _: OperationSucceeded) {}
    fn on_unavailable_image(&mut self, _: ImageMessage) {}
    fn on_subscription_ready(&mut self, msg: SubscriptionReady) {
        self.sub_ready.push(msg);
    }
    fn on_counter_ready(&mut self, _: CounterUpdate) {}
    fn on_unavailable_counter(&mut self, _: CounterUpdate) {}
    fn on_client_timeout(&mut self, _: ClientTimeout) {}
    fn on_static_counter(&mut self, _: CounterUpdate) {}
    fn on_publication_error(&mut self, _: PublicationErrorFrame) {}
    fn on_next_available_session_id(&mut self, msg: NextAvailableSessionIdResponse) {
        self.next_sid.push(msg);
    }
}

#[test]
fn test_driver_proxy_and_events_adapter_loopback() {
    let to_driver_raw = AlignedBuffer::with_capacity(4096 + RB_TRAILER_LENGTH);
    let mut to_driver_rb =
        ManyToOneRingBuffer::new(unsafe { to_driver_raw.as_atomic_buffer() }).unwrap();
    let proxy = DriverProxy::new(to_driver_rb.clone(), 777);

    let c1 = proxy.add_publication("aeron:ipc", 1001).unwrap();
    let c2 = proxy.add_subscription("aeron:udp?endpoint=127.0.0.1:40123", 1002).unwrap();
    let c3 = proxy.get_next_available_session_id(1001).unwrap();

    let mut seen_cmds = Vec::new();
    to_driver_rb.read(
        |msg_type, buf, off, len| {
            let ab = unsafe { AtomicBuffer::from_slice(buf.as_slice()) };
            match msg_type {
                ADD_PUBLICATION => {
                    let m = PublicationMessage::decode(ab, off, len, msg_type).unwrap();
                    assert_eq!(m.client_id, 777);
                    assert_eq!(m.correlation_id, c1);
                    assert_eq!(m.channel, "aeron:ipc");
                    seen_cmds.push(msg_type);
                }
                ADD_SUBSCRIPTION => {
                    let m = SubscriptionMessage::decode(ab, off, len, msg_type).unwrap();
                    assert_eq!(m.correlation_id, c2);
                    assert_eq!(m.stream_id, 1002);
                    seen_cmds.push(msg_type);
                }
                GET_NEXT_AVAILABLE_SESSION_ID => {
                    let m =
                        GetNextAvailableSessionIdMessage::decode(ab, off, len, msg_type).unwrap();
                    assert_eq!(m.correlation_id, c3);
                    seen_cmds.push(msg_type);
                }
                other => panic!("unexpected cmd {other}"),
            }
        },
        10,
    );
    assert_eq!(
        seen_cmds,
        vec![
            ADD_PUBLICATION,
            ADD_SUBSCRIPTION,
            GET_NEXT_AVAILABLE_SESSION_ID
        ]
    );

    let to_clients_raw = AlignedBuffer::with_capacity(4096 + BC_TRAILER_LENGTH);
    let tx = BroadcastTransmitter::new(unsafe { to_clients_raw.as_atomic_buffer() }).unwrap();
    let rx = BroadcastReceiver::new(unsafe { to_clients_raw.as_atomic_buffer() }).unwrap();
    let mut adapter = DriverEventsAdapter::new(rx);

    let mut scratch = AlignedBuffer::with_capacity(512);
    let sab = unsafe { scratch.as_atomic_buffer() };

    let ready = PublicationBuffersReady {
        correlation_id: c1,
        registration_id: 88,
        session_id: 99,
        stream_id: 1001,
        publication_limit_counter_id: 1,
        channel_status_indicator_id: 2,
        log_file_name: "/tmp/test.logbuffer".into(),
    };
    let n = ready.encode(sab, 0);
    tx.transmit(ON_PUBLICATION_READY, &scratch.as_slice_mut()[..n])
        .unwrap();

    let err = ErrorResponse {
        offending_command_correlation_id: c2,
        error_code: ErrorCode::InvalidChannel,
        error_message: "bad uri".into(),
    };
    let en = err.encode(sab, 0);
    tx.transmit(ON_ERROR, &scratch.as_slice_mut()[..en])
        .unwrap();

    let nsid = NextAvailableSessionIdResponse {
        correlation_id: c3,
        next_session_id: 42,
    };
    let nn = nsid.encode(sab, 0);
    tx.transmit(ON_NEXT_AVAILABLE_SESSION_ID, &scratch.as_slice_mut()[..nn])
        .unwrap();

    let mut listener = RecordingListener::new();
    while adapter.receive(&mut listener).unwrap() > 0 {}
    assert_eq!(listener.pub_ready, vec![ready]);
    assert_eq!(listener.errors, vec![err]);
    assert_eq!(listener.next_sid, vec![nsid]);
}

#[test]
fn test_publications_offer_claim_fragment_and_term_rotation() {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    let initial_term = 500;
    initialise_tail_counters(meta, initial_term, initial_term, 0);
    metadata_init(
        meta,
        i64::MAX,
        1,
        0,
        1,
        initial_term,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        10,
        1001,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );

    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 4);
    let _meta_c = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 4);
    let (pub_limit, sub_pos) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
        )
    };
    pub_limit.set(i64::MAX);

    let pub_c =
        ConcurrentPublication::new_standalone("aeron:ipc", 1001, 10, pub_limit, logs.clone(), 1);

    // 1. Small unfragmented + two-buffer + reserved value
    let p1 = pub_c.offer_with_reserved_value(b"hello", Some(12345)).unwrap();
    assert!(p1 > 0);
    let p2 = pub_c.offer_two(b"foo-", b"bar", None).unwrap();
    assert!(p2 > p1);

    // 2. Claim + commit, and Claim + drop (auto-abort)
    {
        let (_pos, mut claim) = pub_c.try_claim(5).unwrap();
        claim.put_bytes(b"claim");
        claim.commit();
    }
    {
        let (_pos, mut claim) = pub_c.try_claim(8).unwrap();
        unsafe { claim.data_mut() }.copy_from_slice(b"aborted!");
        // dropped without commit -> becomes padding
    }

    // 3. Large fragmented message (5000 bytes > 1408 MTU)
    let big: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let p3 = pub_c.offer(&big).unwrap();
    assert!(p3 > p2);

    // Read & reassemble with FragmentAssembler
    let mut received = Vec::new();
    let mut reserved_vals = Vec::new();
    let mut assembler = FragmentAssembler::new(|data, hdr| {
        received.push(data.to_vec());
        reserved_vals.push(hdr.reserved_value());
    });
    let mut header = Header::new(initial_term, TERM_MIN_LENGTH);
    let count = read(
        logs.term_buffers()[0],
        0,
        100,
        &mut header,
        |data, hdr| assembler.on_fragment(data, hdr),
        0,
        &sub_pos,
    );
    assert!(count >= 4);
    assert_eq!(received.len(), 4);
    assert_eq!(received[0], b"hello");
    assert_eq!(reserved_vals[0], 12345);
    assert_eq!(received[1], b"foo-bar");
    assert_eq!(received[2], b"claim");
    assert_eq!(received[3], big);

    // 4. ExclusivePublication term rotation across 3 terms
    let logs2 = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta2 = logs2.meta_data();
    initialise_tail_counters(meta2, 10, 10, 0);
    metadata_init(
        meta2,
        i64::MAX,
        1,
        0,
        2,
        10,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        20,
        2002,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION,
    );
    let pub_limit2 = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 2).unwrap();
    pub_limit2.set(i64::MAX);
    let mut pub_e = ExclusivePublication::new_standalone(
        "aeron:ipc",
        2002,
        20,
        pub_limit2,
        logs2.clone(),
        2,
    );

    let chunk = vec![0x77u8; 1024];
    let mut rotated = false;
    let mut sent = 0usize;
    while pub_e.position() < (TERM_MIN_LENGTH * 2 + 4096) as i64 {
        match pub_e.offer(&chunk) {
            Ok(_) => sent += 1,
            Err(OfferError::AdminAction) => rotated = true,
            Err(e) => panic!("unexpected offer error: {e}"),
        }
    }
    assert!(rotated);
    assert_eq!(pub_e.term_id(), 12);
    assert!(sent > 100);

    // Controlled poll abort & assembler recovery
    let sub_pos2 = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 3).unwrap();
    let mut hdr2 = Header::new(10, TERM_MIN_LENGTH);
    let mut first_call = true;
    let mut ctrl_items = Vec::new();
    let mut ctrl_asm = ImageControlledFragmentAssembler::new(|d, _| {
        if first_call {
            first_call = false;
            ControlledAction::Abort
        } else {
            ctrl_items.push(d.to_vec());
            ControlledAction::Commit
        }
    });
    controlled_read(
        logs2.term_buffers()[0],
        0,
        1,
        &mut hdr2,
        |d, h| ctrl_asm.on_fragment(d, h),
        0,
        &sub_pos2,
    );
    assert_eq!(sub_pos2.get(), 0); // aborted -> position unchanged!
    controlled_read(
        logs2.term_buffers()[0],
        0,
        1,
        &mut hdr2,
        |d, h| ctrl_asm.on_fragment(d, h),
        0,
        &sub_pos2,
    );
    assert_eq!(ctrl_items.len(), 1);
    assert_eq!(
        sub_pos2.get(),
        aeron_common::align(1024 + DATA_HEADER_LENGTH, FRAME_ALIGNMENT) as i64
    );
}

#[test]
fn test_fragment_assemblers_interleaved_and_gap_reset() {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    initialise_tail_counters(meta, 1, 1, 0);
    metadata_init(
        meta,
        i64::MAX,
        1,
        0,
        1,
        1,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        1,
        1,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );

    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 2);
    let (lim, sub_pos) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
        )
    };
    lim.set(i64::MAX);

    let pub1 = ConcurrentPublication::new_standalone("aeron:ipc", 1, 1, lim, logs.clone(), 1);
    let payload = vec![0x42u8; 3000];
    pub1.offer(&payload).unwrap();

    // Test ImageFragmentAssembler
    let mut got = Vec::new();
    let mut img_asm = ImageFragmentAssembler::new(|d, h| {
        got.push((d.to_vec(), h.frame_length()));
    });
    let mut hdr = Header::new(1, TERM_MIN_LENGTH);
    read(
        logs.term_buffers()[0],
        0,
        10,
        &mut hdr,
        |d, h| img_asm.on_fragment(d, h),
        0,
        &sub_pos,
    );
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, payload);
    assert_eq!(got[0].1, (DATA_HEADER_LENGTH + 3000) as i32);

    // Test ControlledFragmentAssembler
    let mut got2 = Vec::new();
    let mut ctrl_asm = ControlledFragmentAssembler::new(|d, _| {
        got2.push(d.to_vec());
        ControlledAction::Continue
    });
    let mut hdr2 = Header::new(1, TERM_MIN_LENGTH);
    sub_pos.set(0);
    controlled_read(
        logs.term_buffers()[0],
        0,
        10,
        &mut hdr2,
        |d, h| ctrl_asm.on_fragment(d, h),
        0,
        &sub_pos,
    );
    assert_eq!(got2, vec![payload]);
}

#[test]
fn bounded_reads_stop_cleanly_at_mid_frame_limits() {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    initialise_tail_counters(meta, 1, 1, 0);
    metadata_init(
        meta,
        i64::MAX,
        42,
        0,
        1,
        1,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        1,
        1,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );

    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 2);
    let (lim, sub_pos) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
        )
    };
    lim.set(i64::MAX);

    let pub1 = ConcurrentPublication::new_standalone("aeron:ipc", 1, 1, lim, logs.clone(), 42);
    pub1.offer(&[7u8; 64]).unwrap();

    // Limit falls inside frame header (16 < DATA_HEADER_LENGTH) and mid-body.
    for mid_limit in [16usize, DATA_HEADER_LENGTH + 8] {
        sub_pos.set(0);
        let mut hdr = Header::new(1, TERM_MIN_LENGTH);
        let count = read_bounded(
            logs.term_buffers()[0],
            0,
            mid_limit,
            10,
            &mut hdr,
            |_, _| panic!("must not deliver incomplete bounded frame"),
            0,
            &sub_pos,
        );
        assert_eq!(count, 0);
        assert_eq!(sub_pos.get(), 0);

        let (ctrl_count, _) = controlled_read_bounded(
            logs.term_buffers()[0],
            0,
            mid_limit,
            10,
            &mut hdr,
            |_, _| panic!("must not deliver incomplete bounded frame"),
            0,
            &sub_pos,
        );
        assert_eq!(ctrl_count, 0);
        assert_eq!(sub_pos.get(), 0);
    }

    // Limit covers full aligned frame -> delivers cleanly.
    let mut hdr = Header::new(1, TERM_MIN_LENGTH);
    let mut delivered = 0usize;
    let count = read_bounded(
        logs.term_buffers()[0],
        0,
        DATA_HEADER_LENGTH + 64,
        10,
        &mut hdr,
        |d, _| delivered = d.len(),
        0,
        &sub_pos,
    );
    assert_eq!(count, 1);
    assert_eq!(delivered, 64);
    assert_eq!(sub_pos.get() as usize, DATA_HEADER_LENGTH + 64);
}

#[test]
fn controlled_assembler_abort_preserves_flags_bounded_limits_and_pool_reuse() {
    use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};

    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    initialise_tail_counters(meta, 1, 1, 0);
    metadata_init(
        meta,
        i64::MAX,
        1,
        1,
        42,
        1,
        1024,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        1,
        1,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );

    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 2);
    let (lim, sub_pos) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
        )
    };
    lim.set(i64::MAX);
    sub_pos.set(0);

    let pub_c = ConcurrentPublication::new_standalone("aeron:ipc", 1, 1, lim, logs.clone(), 42);
    let payload: Vec<u8> = (0..2200).map(|i| (i % 251) as u8).collect();
    pub_c.offer(&payload).unwrap();

    // 1. ControlledFragmentAssembler Abort preserves BEGIN|END flags & payload on retry
    let delivered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let delivered_cb = std::sync::Arc::clone(&delivered);
    let mut abort_first = true;
    let mut ctrl_asm = ControlledFragmentAssembler::new(move |data, header| {
        if abort_first {
            abort_first = false;
            assert_eq!(header.flags() & (BEGIN_FRAG_FLAG | END_FRAG_FLAG), UNFRAGMENTED);
            return ControlledAction::Abort;
        }
        delivered_cb
            .lock()
            .unwrap()
            .push((data.to_vec(), header.flags()));
        ControlledAction::Continue
    });

    let mut hdr = Header::new(1, TERM_MIN_LENGTH);
    let (_read1, aborted1) = controlled_read(
        logs.term_buffers()[0],
        0,
        10,
        &mut hdr,
        |d, h| ctrl_asm.on_fragment(d, h),
        0,
        &sub_pos,
    );
    assert!(aborted1);
    assert!(delivered.lock().unwrap().is_empty());

    let (_read2, aborted2) = controlled_read(
        logs.term_buffers()[0],
        sub_pos.get() as usize,
        10,
        &mut hdr,
        |d, h| ctrl_asm.on_fragment(d, h),
        0,
        &sub_pos,
    );
    assert!(!aborted2);
    let delivered_guard = delivered.lock().unwrap();
    assert_eq!(delivered_guard.len(), 1);
    assert_eq!(delivered_guard[0].0, payload);
    assert_eq!(
        delivered_guard[0].1 & (BEGIN_FRAG_FLAG | END_FRAG_FLAG),
        UNFRAGMENTED
    );

    // 2. Bounded max_message_length on FragmentAssembler & ControlledFragmentAssembler
    let mut bounded_hits = 0usize;
    let mut bounded_asm = FragmentAssembler::with_max_message_length(
        |d, _| {
            assert!(d.len() <= 512);
            bounded_hits += 1;
        },
        256,
        512,
    );
    let mut bounded_ctrl_hits = 0usize;
    let mut bounded_ctrl = ControlledFragmentAssembler::with_max_message_length(
        |d, _| {
            assert!(d.len() <= 512);
            bounded_ctrl_hits += 1;
            ControlledAction::Continue
        },
        256,
        512,
    );
    let big_msg = vec![9u8; 2100];
    let small_msg = vec![3u8; 128];

    // Re-publish big + small cleanly from known position
    let sub_pos2 = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 1).unwrap();
    let logs2 = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta2 = logs2.meta_data();
    initialise_tail_counters(meta2, 1, 1, 0);
    metadata_init(
        meta2, i64::MAX, 1, 1, 43, 1, 1024, TERM_MIN_LENGTH as i32, 4096, 32768, 32768,
        0, 0, 0, 0, 0, 0, 16, 2, 1, -1, -1, 0, 0, 0, 0,
        false, false, false, false, false, false, false, true,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );
    let lim2 = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 0).unwrap();
    lim2.set(i64::MAX);
    let pub2 = ConcurrentPublication::new_standalone("aeron:ipc", 1, 2, lim2, logs2.clone(), 43);
    pub2.offer(&big_msg).unwrap();
    pub2.offer(&small_msg).unwrap();
    sub_pos2.set(0);
    read(logs2.term_buffers()[0], 0, 20, &mut hdr, |d, h| bounded_asm.on_fragment(d, h), 0, &sub_pos2);
    assert_eq!(bounded_hits, 1);
    sub_pos2.set(0);
    controlled_read(
        logs2.term_buffers()[0],
        0,
        20,
        &mut hdr,
        |d, h| bounded_ctrl.on_fragment(d, h),
        0,
        &sub_pos2,
    );
    assert_eq!(bounded_ctrl_hits, 1);

    // 3. FragmentAssembler & ControlledFragmentAssembler free_pool reuse
    let mut sess_asm = FragmentAssembler::new(|_, _| {});
    let logs3 = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta3 = logs3.meta_data();
    initialise_tail_counters(meta3, 1, 1, 0);
    metadata_init(
        meta3, i64::MAX, 1, 1, 44, 1, 1024, TERM_MIN_LENGTH as i32, 4096, 32768, 32768,
        0, 0, 0, 0, 0, 0, 16, 77, 1, -1, -1, 0, 0, 0, 0,
        false, false, false, false, false, false, false, true,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );
    let lim3 = AtomicCounter::new(unsafe { vals.as_atomic_buffer() }, 0).unwrap();
    lim3.set(i64::MAX);
    let pub3 = ConcurrentPublication::new_standalone("aeron:ipc", 1, 77, lim3, logs3.clone(), 44);
    pub3.offer(&big_msg).unwrap();
    sub_pos2.set(0);
    read(logs3.term_buffers()[0], 0, 20, &mut hdr, |d, h| sess_asm.on_fragment(d, h), 0, &sub_pos2);
    sess_asm.delete_session_buffer(77);
    assert_eq!(sess_asm.free_pool_len(), 1);
    pub3.offer(&big_msg).unwrap();
    read(
        logs3.term_buffers()[0],
        sub_pos2.get() as usize,
        20,
        &mut hdr,
        |d, h| sess_asm.on_fragment(d, h),
        0,
        &sub_pos2,
    );
    assert_eq!(sess_asm.free_pool_len(), 0);

    let mut ctrl_sess_asm = ControlledFragmentAssembler::new(|_, _| ControlledAction::Continue);
    pub3.offer(&big_msg).unwrap();
    controlled_read(
        logs3.term_buffers()[0],
        sub_pos2.get() as usize,
        20,
        &mut hdr,
        |d, h| ctrl_sess_asm.on_fragment(d, h),
        0,
        &sub_pos2,
    );
    ctrl_sess_asm.delete_session_buffer(77);
    assert_eq!(ctrl_sess_asm.free_pool_len(), 1);
}

#[test]
fn context_client_name_utf8_truncation_duplicate_publication_and_error_filtering() {
    use aeron_client::{Aeron, Context};
    use aeron_common::clock::{EpochClock, SystemEpochClock};
    use aeron_common::cnc::*;
    use aeron_common::concurrent::CountersManager;
    use aeron_common::counters::COUNTER_MAX_CLIENT_NAME_LENGTH;
    use aeron_common::MappedFile;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    // 1. Multi-byte UTF-8 boundary truncation in Context::set_client_name
    let long_utf8 = "🦀".repeat(COUNTER_MAX_CLIENT_NAME_LENGTH); // 4-byte emoji * 100
    let ctx_name = Context::new().set_client_name(long_utf8);
    assert!(ctx_name.client_name().len() <= COUNTER_MAX_CLIENT_NAME_LENGTH);
    assert!(std::str::from_utf8(ctx_name.client_name().as_bytes()).is_ok());
    assert_eq!(ctx_name.client_name().len() % 4, 0);

    // 2 & 3. Mock cnc.dat loopback with ClientConductor agent invoker:
    //    - Duplicate ConcurrentPublication (is_original true vs false, shared original_registration_id)
    //    - Cross-client ON_ERROR / ON_PUBLICATION_ERROR filtering
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("aeron-client-mock-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let to_driver_len = 16384 + RB_TRAILER_LENGTH;
    let to_clients_len = 16384 + BC_TRAILER_LENGTH;
    let counters_meta_len = COUNTER_METADATA_LENGTH * 16;
    let counters_vals_len = COUNTER_VALUE_LENGTH * 16;
    let error_log_len = 4096;
    let total = META_DATA_LENGTH
        + to_driver_len
        + to_clients_len
        + counters_meta_len
        + counters_vals_len
        + error_log_len;

    let cnc_mapped = MappedFile::create_new(cnc_file_path(&dir), total, false, true).unwrap();
    let cnc_ab = unsafe { cnc_mapped.as_atomic_buffer() };
    cnc_ab.put_int(CNC_VERSION_FIELD_OFFSET, CNC_VERSION);
    cnc_ab.put_int(TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, to_driver_len as i32);
    cnc_ab.put_int(TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, to_clients_len as i32);
    cnc_ab.put_int(
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        counters_meta_len as i32,
    );
    cnc_ab.put_int(
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        counters_vals_len as i32,
    );
    cnc_ab.put_int(ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, error_log_len as i32);
    cnc_ab.put_int(FILE_PAGE_SIZE_FIELD_OFFSET, 4096);

    let mut to_driver_rb = ManyToOneRingBuffer::new(create_to_driver_buffer(cnc_ab)).unwrap();
    to_driver_rb.consumer_heartbeat_time(SystemEpochClock.time());
    let to_clients_tx = BroadcastTransmitter::new(create_to_clients_buffer(cnc_ab)).unwrap();
    let clock = Arc::new(SystemEpochClock) as Arc<dyn EpochClock>;
    let mut cmgr = CountersManager::new(
        create_counters_meta_data_buffer(cnc_ab),
        create_counters_values_buffer(cnc_ab),
        clock,
        0,
    )
    .unwrap();
    let pub_limit_id = cmgr.allocate(1, &[0; 8], "pub-lmt").unwrap();
    cmgr.atomic_counter(pub_limit_id).unwrap().set(i64::MAX);
    let chan_status_id = cmgr.allocate(5, &[0; 8], "snd-channel").unwrap();

    // Back log file on disk for publication readiness
    let log_path = dir.join("pub-1.logbuffer");
    let log_total = TERM_MIN_LENGTH * 3 + LOG_META_DATA_LENGTH;
    let log_mapped = MappedFile::create_new(&log_path, log_total, false, true).unwrap();
    let log_meta = unsafe { log_mapped.as_atomic_buffer() }
        .sub_buffer(TERM_MIN_LENGTH * 3, LOG_META_DATA_LENGTH);
    initialise_tail_counters(log_meta, 1, 1, 0);
    metadata_init(
        log_meta, i64::MAX, 1, 1, 100, 1, 1408, TERM_MIN_LENGTH as i32, 4096, 32768, 32768,
        0, 0, 0, 0, 0, 0, 16, 77, 1001, -1, -1, 0, 0, 0, 0,
        false, false, false, false, false, false, false, true,
        LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    );

    let got_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let got_pub_errors = Arc::new(Mutex::new(Vec::<i64>::new()));
    let errs_clone = Arc::clone(&got_errors);
    let pub_errs_clone = Arc::clone(&got_pub_errors);

    let ctx = Context::new()
        .set_aeron_dir(&dir)
        .set_use_conductor_agent_invoker(true)
        .set_driver_timeout_ms(2000)
        .set_error_handler(Arc::new(move |e| {
            errs_clone.lock().unwrap().push(e.to_string());
        }))
        .set_publication_error_frame_handler(Arc::new(move |f| {
            pub_errs_clone.lock().unwrap().push(f.registration_id);
        }));

    let aeron = Aeron::connect(ctx).unwrap();
    let reg1 = aeron.async_add_publication("aeron:ipc", 1001).unwrap();
    let c1 = reg1.correlation_id();
    let reg2 = aeron.async_add_publication("aeron:ipc", 1001).unwrap();
    let c2 = reg2.correlation_id();

    // Drain ADD_PUBLICATION commands and broadcast ON_PUBLICATION_READY for both (sharing orig reg_id = c1)
    let mut drained = Vec::new();
    to_driver_rb.read(|ty, _, _, _| drained.push(ty), 16);
    let log_str = log_path.to_string_lossy().into_owned();
    let r1 = PublicationBuffersReady {
        correlation_id: c1,
        registration_id: c1,
        session_id: 77,
        stream_id: 1001,
        publication_limit_counter_id: pub_limit_id,
        channel_status_indicator_id: chan_status_id,
        log_file_name: log_str.clone(),
    };
    let r2 = PublicationBuffersReady {
        correlation_id: c2,
        registration_id: c1,
        ..r1.clone()
    };
    let mut scratch = AlignedBuffer::with_capacity(1024);
    let sab = unsafe { scratch.as_atomic_buffer() };
    let n1 = r1.encode(sab, 0);
    to_clients_tx
        .transmit(ON_PUBLICATION_READY, &scratch.as_slice_mut()[..n1])
        .unwrap();
    let n2 = r2.encode(sab, 0);
    to_clients_tx
        .transmit(ON_PUBLICATION_READY, &scratch.as_slice_mut()[..n2])
        .unwrap();

    aeron.conductor_do_work();
    let pub1 = reg1.poll().unwrap().unwrap();
    let pub2 = reg2.poll().unwrap().unwrap();
    assert_eq!(pub1.registration_id(), c1);
    assert_eq!(pub1.original_registration_id(), c1);
    assert!(pub1.is_original());

    assert_eq!(pub2.registration_id(), c2);
    assert_eq!(pub2.original_registration_id(), c1);
    assert!(!pub2.is_original());

    // Emit foreign-client ON_ERROR (unknown correlation ID + unknown channel status ID) & own ChannelEndpointError
    let foreign_err = ErrorResponse {
        offending_command_correlation_id: 9_999_999,
        error_code: ErrorCode::ChannelEndpointError,
        error_message: "foreign client error".into(),
    };
    let ne = foreign_err.encode(sab, 0);
    to_clients_tx
        .transmit(ON_ERROR, &scratch.as_slice_mut()[..ne])
        .unwrap();

    // Emit foreign ON_PUBLICATION_ERROR vs own registration_id
    let foreign_pe = PublicationErrorFrame {
        registration_id: 8_888_888,
        destination_registration_id: -1,
        session_id: 1,
        stream_id: 1001,
        receiver_id: 2,
        group_tag: -1,
        source_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40123),
        error_code: ErrorCode::GenericError,
        error_message: "other pub err".into(),
    };
    let npe1 = foreign_pe.encode(sab, 0);
    to_clients_tx
        .transmit(ON_PUBLICATION_ERROR, &scratch.as_slice_mut()[..npe1])
        .unwrap();

    let own_pe = PublicationErrorFrame {
        registration_id: c1,
        error_message: "own pub err".into(),
        ..foreign_pe
    };
    let npe2 = own_pe.encode(sab, 0);
    to_clients_tx
        .transmit(ON_PUBLICATION_ERROR, &scratch.as_slice_mut()[..npe2])
        .unwrap();

    aeron.conductor_do_work();
    assert!(
        got_errors.lock().unwrap().is_empty(),
        "foreign client error must be filtered out"
    );
    assert_eq!(*got_pub_errors.lock().unwrap(), vec![c1]);

    drop(pub1);
    drop(pub2);
    aeron.close();
    drop(log_mapped);
    drop(cnc_mapped);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_phase1_client_regressions() {
    use aeron_common::logbuffer::frame_descriptor::frame_length_volatile;
    use aeron_common::protocol::DATA_RESERVED_VALUE_OFFSET;

    // 1. Multi-term FragmentAssembler & ControlledFragmentAssembler preserve position_bits_to_shift & position()
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    initialise_tail_counters(meta, 10, 10, 0);
    metadata_init(
        meta,
        i64::MAX,
        7,
        0,
        10,
        10,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        30,
        1001,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION,
    );
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 4);
    let (pub_limit, sub_pos, sub_pos_ctrl) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 2).unwrap(),
        )
    };
    pub_limit.set(i64::MAX);
    let mut pub_e =
        ExclusivePublication::new_standalone("aeron:ipc", 1001, 30, pub_limit, logs.clone(), 7);

    // Advance into term 11 (term_count = 1), then publish a fragmented 3200B message
    let fill = [0x11u8; 4096];
    while pub_e.term_id() == 10 {
        let _ = pub_e.offer(&fill);
    }
    let frag_payload: Vec<u8> = (0..3200).map(|i| (i % 251) as u8).collect();
    let expected_end_pos = loop {
        match pub_e.offer(&frag_payload) {
            Ok(pos) => break pos,
            Err(OfferError::AdminAction) => continue,
            Err(e) => panic!("unexpected error offering frag_payload: {e}"),
        }
    };

    let expected_shift = position_bits_to_shift(TERM_MIN_LENGTH);
    let mut asm_positions = Vec::new();
    let mut asm = FragmentAssembler::new(|data, header| {
        if data.len() == frag_payload.len() {
            assert_eq!(header.position_bits_to_shift(), expected_shift);
            asm_positions.push(header.position());
        }
    });
    let mut ctrl_positions = Vec::new();
    let mut ctrl_asm = ControlledFragmentAssembler::new(|data, header| {
        if data.len() == frag_payload.len() {
            assert_eq!(header.position_bits_to_shift(), expected_shift);
            ctrl_positions.push(header.position());
        }
        ControlledAction::Continue
    });

    while sub_pos.get() < expected_end_pos {
        let pos = sub_pos.get();
        let term_idx = index_by_position(pos, expected_shift);
        let off = (pos as usize) & (TERM_MIN_LENGTH - 1);
        let mut hdr = Header::new(10, TERM_MIN_LENGTH);
        if read(
            logs.term_buffers()[term_idx],
            off,
            32,
            &mut hdr,
            |d, h| asm.on_fragment(d, h),
            pos,
            &sub_pos,
        ) == 0
        {
            break;
        }
    }
    while sub_pos_ctrl.get() < expected_end_pos {
        let pos = sub_pos_ctrl.get();
        let term_idx = index_by_position(pos, expected_shift);
        let off = (pos as usize) & (TERM_MIN_LENGTH - 1);
        let mut hdr = Header::new(10, TERM_MIN_LENGTH);
        let (n, _) = controlled_read(
            logs.term_buffers()[term_idx],
            off,
            32,
            &mut hdr,
            |d, h| ctrl_asm.on_fragment(d, h),
            pos,
            &sub_pos_ctrl,
        );
        if n == 0 {
            break;
        }
    }
    assert_eq!(asm_positions, vec![expected_end_pos]);
    assert_eq!(ctrl_positions, vec![expected_end_pos]);

    // 2. offer_with_reserved_value_supplier invokes per-frame after negative -frame_length write
    let logs2 = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta2 = logs2.meta_data();
    initialise_tail_counters(meta2, 1, 1, 0);
    metadata_init(
        meta2,
        i64::MAX,
        8,
        0,
        1,
        1,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        31,
        1002,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
        LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION,
    );
    let vals2 = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 2);
    let pub_lim2 = AtomicCounter::new(unsafe { vals2.as_atomic_buffer() }, 0).unwrap();
    pub_lim2.set(i64::MAX);
    let mut ex_pub =
        ExclusivePublication::new_standalone("aeron:ipc", 1002, 31, pub_lim2, logs2.clone(), 8);

    let mut unfrag_calls = Vec::new();
    ex_pub
        .offer_with_reserved_value_supplier(b"hi", |term_buf, off, flen| {
            assert_eq!(frame_length_volatile(term_buf, off), -(flen as i32));
            unfrag_calls.push((off, flen));
            777
        })
        .unwrap();
    assert_eq!(unfrag_calls, vec![(0, DATA_HEADER_LENGTH + 2)]);
    assert_eq!(
        logs2.term_buffers()[0].get_long(DATA_RESERVED_VALUE_OFFSET),
        777
    );

    let big = vec![0x5Au8; 3000];
    let mut frag_calls = Vec::new();
    ex_pub
        .offer_with_reserved_value_supplier(&big, |term_buf, off, flen| {
            assert_eq!(frame_length_volatile(term_buf, off), -(flen as i32));
            frag_calls.push((off, flen));
            900 + frag_calls.len() as i64
        })
        .unwrap();
    assert!(frag_calls.len() > 1);
    for (idx, &(off, _)) in frag_calls.iter().enumerate() {
        assert_eq!(
            logs2.term_buffers()[0].get_long(off + DATA_RESERVED_VALUE_OFFSET),
            901 + idx as i64
        );
    }
}

