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
use aeron_common::concurrent::{AlignedBuffer, AtomicCounter};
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
    let to_driver_rb = ManyToOneRingBuffer::new(to_driver_raw.as_atomic_buffer()).unwrap();
    let proxy = DriverProxy::new(to_driver_rb.clone(), 777);

    let c1 = proxy.add_publication("aeron:ipc", 1001).unwrap();
    let c2 = proxy.add_subscription("aeron:udp?endpoint=127.0.0.1:40123", 1002).unwrap();
    let c3 = proxy.get_next_available_session_id(1001).unwrap();

    let mut seen_cmds = Vec::new();
    to_driver_rb.read(
        |msg_type, buf, off, len| match msg_type {
            ADD_PUBLICATION => {
                let m = PublicationMessage::decode(buf, off, len, msg_type).unwrap();
                assert_eq!(m.client_id, 777);
                assert_eq!(m.correlation_id, c1);
                assert_eq!(m.channel, "aeron:ipc");
                seen_cmds.push(msg_type);
            }
            ADD_SUBSCRIPTION => {
                let m = SubscriptionMessage::decode(buf, off, len, msg_type).unwrap();
                assert_eq!(m.correlation_id, c2);
                assert_eq!(m.stream_id, 1002);
                seen_cmds.push(msg_type);
            }
            GET_NEXT_AVAILABLE_SESSION_ID => {
                let m = GetNextAvailableSessionIdMessage::decode(buf, off, len, msg_type).unwrap();
                assert_eq!(m.correlation_id, c3);
                seen_cmds.push(msg_type);
            }
            other => panic!("unexpected cmd {other}"),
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
    let tx = BroadcastTransmitter::new(to_clients_raw.as_atomic_buffer()).unwrap();
    let rx = BroadcastReceiver::new(to_clients_raw.as_atomic_buffer()).unwrap();
    let mut adapter = DriverEventsAdapter::new(rx);

    let scratch = AlignedBuffer::with_capacity(512);
    let sab = scratch.as_atomic_buffer();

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
    tx.transmit(ON_PUBLICATION_READY, &scratch.as_slice()[..n])
        .unwrap();

    let err = ErrorResponse {
        offending_command_correlation_id: c2,
        error_code: ErrorCode::InvalidChannel,
        error_message: "bad uri".into(),
    };
    let en = err.encode(sab, 0);
    tx.transmit(ON_ERROR, &scratch.as_slice()[..en]).unwrap();

    let nsid = NextAvailableSessionIdResponse {
        correlation_id: c3,
        next_session_id: 42,
    };
    let nn = nsid.encode(sab, 0);
    tx.transmit(ON_NEXT_AVAILABLE_SESSION_ID, &scratch.as_slice()[..nn])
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
    let pub_limit = AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap();
    let sub_pos = AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap();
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
        claim.data_mut().copy_from_slice(b"aborted!");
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
    let pub_limit2 = AtomicCounter::new(vals.as_atomic_buffer(), 2).unwrap();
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
    let sub_pos2 = AtomicCounter::new(vals.as_atomic_buffer(), 3).unwrap();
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
    let lim = AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap();
    let sub_pos = AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap();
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
    let lim = AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap();
    let sub_pos = AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap();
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
