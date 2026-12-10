use std::cell::RefCell;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aeron_archive::checksum::{Crc32, Crc32c};
use aeron_archive::codecs::{
    ArchiveIdRequest, AuthConnectRequest, BoundedReplayRequest, Challenge, ControlResponse,
    ControlResponseCode, RecordingSignal, ReplayRequest, ReplicateRequest, SbeMessageHeader,
    StartRecordingRequest, ARCHIVE_SCHEMA_ID, ARCHIVE_SCHEMA_VERSION, PROTOCOL_SEMANTIC_VERSION,
    SBE_MESSAGE_HEADER_LENGTH, TEMPLATE_CONTROL_RESPONSE,
};
use aeron_archive::{
    list_segment_files, segment_file_base_position, AeronArchive, AeronArchiveContext, Archive,
    ArchiveContext, ArchiveError, ArchiveErrorCode, ArchiveMarkFileReader, ArchiveThreadingMode,
    ArchivingMediaDriver, Catalog, ChallengeAuthenticator, RecordingEvent, RecordingEventsPoller,
    RecordingPos, ReplayMerge, ReplayParams, ReplicationParams, SourceLocation,
    StaticCredentialsSupplier, REPLAY_ALL_AND_FOLLOW, REPLAY_ALL_AND_STOP,
};
use aeron_client::{Aeron, Context as ClientContext, ExclusivePublication, FragmentAssembler};
use aeron_common::clock::SystemEpochClock;
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::protocol::{frame_type, FRAME_ALIGNMENT, HDR_TYPE_PAD};
use aeron_common::ChannelUri;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("aeron-archive-test-{name}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn sub(&self, child: &str) -> PathBuf {
        let p = self.path.join(child);
        std::fs::create_dir_all(&p).expect("create subdir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn alloc_udp_ports(n: usize) -> Vec<u16> {
    let mut sockets = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    for _ in 0..n {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
        ports.push(sock.local_addr().unwrap().port());
        sockets.push(sock);
    }
    drop(sockets);
    ports
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !pred() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(2));
    }
    true
}

fn offer_with_timeout(pub_: &mut ExclusivePublication, data: &[u8], timeout: Duration) -> i64 {
    let deadline = Instant::now() + timeout;
    loop {
        match pub_.offer(data) {
            Ok(pos) => return pos,
            Err(err) => {
                assert!(
                    Instant::now() < deadline,
                    "timed out offering {}B frame on streamId={}: {err}",
                    data.len(),
                    pub_.stream_id()
                );
                thread::yield_now();
            }
        }
    }
}

fn await_recording_id(client: &AeronArchive, session_id: i32) -> i64 {
    let reader = client.counters_reader();
    let mut rec_id = -1;
    assert!(
        wait_until(Duration::from_secs(5), || {
            let cid = RecordingPos::find_counter_id_by_session(
                &reader,
                session_id,
                client.archive_id(),
            );
            if cid >= 0 {
                rec_id = RecordingPos::get_recording_id(&reader, cid);
                rec_id >= 0
            } else {
                false
            }
        }),
        "timed out waiting for RecordingPos counter for session_id={session_id}"
    );
    rec_id
}

fn launch_test_amd(base: &TempDir, seg_len: usize, mode: ArchiveThreadingMode) -> ArchivingMediaDriver {
    let d_dir = base.sub("aeron");
    let a_dir = base.sub("archive");
    let d_ctx = DriverContext::new()
        .set_aeron_dir(&d_dir)
        .small_buffers()
        .set_threading_mode(ThreadingMode::Shared)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&a_dir)
        .segment_file_length(seg_len)
        .threading_mode(mode)
        .delete_archive_on_start(true);
    ArchivingMediaDriver::launch(d_ctx, a_ctx).expect("launch ArchivingMediaDriver")
}

#[test]
fn test_01_sbe_codecs_wire_parity_and_checksum_vectors() {
    use aeron_archive::Checksum;
    let crc32 = Crc32;
    let crc32c = Crc32c;
    assert_eq!(crc32.compute(b"123456789") as u32, 0xCBF4_3926);
    assert_eq!(crc32c.compute(b"123456789") as u32, 0xE306_9283);

    let mut buf = Vec::new();
    AuthConnectRequest {
        correlation_id: 11,
        response_stream_id: 20,
        version: PROTOCOL_SEMANTIC_VERSION,
        response_channel: "aeron:ipc".into(),
        encoded_credentials: b"secret".to_vec(),
        client_info: "test-client".into(),
    }
    .encode(&mut buf);
    let hdr = SbeMessageHeader::decode(&buf).unwrap();
    assert_eq!(hdr.schema_id, ARCHIVE_SCHEMA_ID);
    assert_eq!(hdr.version, ARCHIVE_SCHEMA_VERSION);
    assert_eq!(hdr.block_length, AuthConnectRequest::BLOCK_LENGTH);
    let decoded = AuthConnectRequest::decode(&buf).unwrap();
    assert_eq!(decoded.correlation_id, 11);
    assert_eq!(decoded.encoded_credentials, b"secret");
    assert_eq!(decoded.client_info, "test-client");

    ControlResponse {
        control_session_id: 1,
        correlation_id: 2,
        relevant_id: 3,
        code: ControlResponseCode::Ok,
        version: PROTOCOL_SEMANTIC_VERSION,
        error_message: "ok".into(),
    }
    .encode(&mut buf);
    let hdr = SbeMessageHeader::decode(&buf).unwrap();
    assert_eq!(hdr.template_id, TEMPLATE_CONTROL_RESPONSE);
    assert_eq!(hdr.block_length, ControlResponse::BLOCK_LENGTH);
    assert_eq!(SBE_MESSAGE_HEADER_LENGTH, 8);
    let cr = ControlResponse::decode(&buf).unwrap();
    assert_eq!(cr.relevant_id, 3);
    assert_eq!(cr.code, ControlResponseCode::Ok);

    Challenge {
        control_session_id: 5,
        correlation_id: 6,
        version: PROTOCOL_SEMANTIC_VERSION,
        encoded_challenge: b"nonce".to_vec(),
    }
    .encode(&mut buf);
    assert_eq!(Challenge::decode(&buf).unwrap().encoded_challenge, b"nonce");

    StartRecordingRequest {
        control_session_id: 1,
        correlation_id: 2,
        stream_id: 1001,
        source_location: SourceLocation::Local,
        auto_stop: true,
        channel: "aeron:ipc".into(),
    }
    .encode_v2(&mut buf);
    let sr = StartRecordingRequest::decode_v2(&buf).unwrap();
    assert!(sr.auto_stop);
    assert_eq!(sr.stream_id, 1001);

    ReplayRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 9,
        position: 0,
        length: REPLAY_ALL_AND_FOLLOW,
        replay_stream_id: 1002,
        file_io_max_length: 4096,
        replay_token: 77,
        replay_channel: "aeron:ipc".into(),
    }
    .encode(&mut buf);
    let rr = ReplayRequest::decode(&buf).unwrap();
    assert_eq!(rr.replay_token, 77);
    assert_eq!(rr.length, REPLAY_ALL_AND_FOLLOW);

    BoundedReplayRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 3,
        position: 64,
        length: 128,
        limit_counter_id: 42,
        replay_stream_id: 55,
        file_io_max_length: 8192,
        replay_token: -1,
        replay_channel: "aeron:ipc".into(),
    }
    .encode(&mut buf);
    assert_eq!(BoundedReplayRequest::decode(&buf).unwrap().limit_counter_id, 42);

    ReplicateRequest {
        control_session_id: 1,
        correlation_id: 2,
        src_recording_id: 3,
        dst_recording_id: 4,
        stop_position: 1024,
        channel_tag_id: 5,
        subscription_tag_id: 6,
        src_control_stream_id: 10,
        file_io_max_length: 4096,
        replication_session_id: 88,
        src_control_channel: "aeron:udp?endpoint=localhost:8010".into(),
        live_destination: "".into(),
        replication_channel: "aeron:udp?endpoint=localhost:0".into(),
        encoded_credentials: b"cred".to_vec(),
        src_response_channel: "aeron:udp?endpoint=localhost:8020".into(),
    }
    .encode_v2(&mut buf);
    let repl = ReplicateRequest::decode_v2(&buf).unwrap();
    assert_eq!(repl.src_response_channel, "aeron:udp?endpoint=localhost:8020");

    ArchiveIdRequest {
        control_session_id: 9,
        correlation_id: 10,
    }
    .encode(&mut buf);
    assert_eq!(ArchiveIdRequest::decode(&buf).unwrap().control_session_id, 9);
}

#[test]
fn test_02_exclusive_publication_offer_block_and_append_padding() {
    let dir = TempDir::new("offer-block");
    let d_dir = dir.sub("aeron");
    let mut driver = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
    )
    .unwrap();

    {
        let client = Aeron::connect(ClientContext::new().set_aeron_dir(&d_dir)).unwrap();
        let sub_src = client.add_subscription("aeron:ipc", 2001).unwrap();
        let mut src_pub = client.add_exclusive_publication("aeron:ipc", 2001).unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            src_pub.is_connected() && sub_src.is_connected()
        }));

        let img = sub_src.image_at_index(0).unwrap();
        let start_term = img.initial_term_id();
        let term_len = img.term_buffer_length();

        let mut raw_blocks: Vec<Vec<u8>> = Vec::new();
        let mut expected_msgs = Vec::new();
        let payload = vec![0xABu8; 1024];
        let offer_deadline = Instant::now() + Duration::from_secs(5);
        for i in 0..80u32 {
            let mut msg = payload.clone();
            msg[0..4].copy_from_slice(&i.to_le_bytes());
            loop {
                match src_pub.offer(&msg) {
                    Ok(_) => break,
                    Err(_) => {
                        img.block_poll(
                            |blk, _tid, _toff| raw_blocks.push(blk.to_vec()),
                            16 * 1024,
                        );
                        assert!(
                            Instant::now() < offer_deadline,
                            "timed out offering message {i} in test_02"
                        );
                        thread::yield_now();
                    }
                }
            }
            expected_msgs.push(msg);
        }

        assert!(wait_until(Duration::from_secs(5), || {
            img.block_poll(
                |blk, _tid, _toff| {
                    raw_blocks.push(blk.to_vec());
                },
                16 * 1024,
            );
            img.position() >= src_pub.position()
        }));

        let replay_sub = client.add_subscription("aeron:ipc", 2002).unwrap();
        let mut replay_pub = client
            .add_exclusive_publication(
                &format!(
                    "aeron:ipc?init-term-id={start_term}|term-id={start_term}|term-offset=0|term-length={term_len}"
                ),
                2002,
            )
            .unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            replay_pub.is_connected() && replay_sub.is_connected()
        }));

        let got = RefCell::new(Vec::new());
        let mut asm = FragmentAssembler::new(|data, _| got.borrow_mut().push(data.to_vec()));
        let replay_deadline = Instant::now() + Duration::from_secs(5);

        for blk in &raw_blocks {
            let ab = unsafe { aeron_common::concurrent::AtomicBuffer::from_slice(blk) };
            if frame_type(ab, 0) == HDR_TYPE_PAD {
                let plen = frame_length(ab, 0) as usize;
                while replay_pub.append_padding(plen - 32).is_err() {
                    replay_sub.poll(|d, h| asm.on_fragment(d, h), 16);
                    assert!(
                        Instant::now() < replay_deadline,
                        "timed out appending padding in test_02"
                    );
                    thread::yield_now();
                }
            } else {
                let mut patched = blk.clone();
                let mut off = 0usize;
                let mut pad_len = 0usize;
                while off + 32 <= patched.len() {
                    let pab = unsafe { aeron_common::concurrent::AtomicBuffer::from_slice(&patched) };
                    let fl = frame_length(pab, off) as usize;
                    let aligned = aeron_common::bitutil::align(fl, FRAME_ALIGNMENT);
                    if frame_type(pab, off) == HDR_TYPE_PAD {
                        pad_len = fl;
                        break;
                    }
                    patched[off + 12..off + 16]
                        .copy_from_slice(&replay_pub.session_id().to_le_bytes());
                    patched[off + 16..off + 20]
                        .copy_from_slice(&replay_pub.stream_id().to_le_bytes());
                    off += aligned;
                }
                if off > 0 {
                    replay_pub.validate_block(&patched[..off]).unwrap();
                    while replay_pub.offer_block(&patched[..off]).is_err() {
                        replay_sub.poll(|d, h| asm.on_fragment(d, h), 16);
                        assert!(
                            Instant::now() < replay_deadline,
                            "timed out offering block in test_02"
                        );
                        thread::yield_now();
                    }
                }
                if pad_len >= 32 {
                    while replay_pub.append_padding(pad_len - 32).is_err() {
                        replay_sub.poll(|d, h| asm.on_fragment(d, h), 16);
                        assert!(
                            Instant::now() < replay_deadline,
                            "timed out appending trailing padding in test_02"
                        );
                        thread::yield_now();
                    }
                }
            }
        }

        assert!(wait_until(Duration::from_secs(5), || {
            replay_sub.poll(|d, h| asm.on_fragment(d, h), 16);
            got.borrow().len() == expected_msgs.len()
        }));
        assert_eq!(*got.borrow(), expected_msgs);
        drop(sub_src);
        drop(replay_sub);
        drop(src_pub);
        drop(replay_pub);
    }
    driver.close();
}

#[test]
fn test_03_ipc_record_query_and_replay_multi_segment() {
    let dir = TempDir::new("ipc-multi-seg");
    let mut amd = launch_test_amd(&dir, 128 * 1024, ArchiveThreadingMode::Dedicated);
    let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let channel = "aeron:ipc";
        let stream_id = 3001;
        let sub_id = client
            .start_recording(channel, stream_id, SourceLocation::Local)
            .unwrap();
        assert!(sub_id > 0);

        let mut pub_ = client
            .aeron()
            .add_exclusive_publication(channel, stream_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(3), || pub_.is_connected()));
        let rec_id = await_recording_id(&client, pub_.session_id());

        let mut sent = Vec::new();
        let chunk = vec![0x5Au8; 4096];
        for i in 0..80u32 {
            let mut payload = chunk.clone();
            payload[0..4].copy_from_slice(&i.to_le_bytes());
            offer_with_timeout(&mut pub_, &payload, Duration::from_secs(5));
            sent.push(payload);
        }
        let target_pos = pub_.position();
        assert!(target_pos > 256 * 1024, "must span >= 2 128KB segments");

        assert_eq!(
            client
                .find_last_matching_recording(0, "aeron:ipc", stream_id, pub_.session_id())
                .unwrap(),
            rec_id
        );

        assert!(wait_until(Duration::from_secs(5), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= target_pos
        }));

        drop(pub_);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) == target_pos
        }));
        client.stop_recording_subscription(sub_id).unwrap();

        let segs = list_segment_files(amd.archive().context().get_archive_dir(), rec_id).unwrap();
        assert!(
            segs.len() >= 2,
            "expected multi-segment files, got {}",
            segs.len()
        );

        let desc = client.list_recording(rec_id).unwrap().unwrap();
        assert_eq!(desc.stop_position, target_pos);
        assert_eq!(client.list_recordings(0, 10).unwrap().len(), 1);
        assert_eq!(
            client
                .list_recordings_for_uri(0, 10, "aeron:ipc", stream_id)
                .unwrap()
                .len(),
            1
        );

        let (_replay_id, rsub) = client
            .replay(rec_id, 0, target_pos, "aeron:ipc", 3002)
            .unwrap();
        let received = RefCell::new(Vec::new());
        let mut asm = FragmentAssembler::new(|data, _| received.borrow_mut().push(data.to_vec()));
        assert!(wait_until(Duration::from_secs(5), || {
            rsub.poll(|d, h| asm.on_fragment(d, h), 16);
            received.borrow().len() == sent.len()
        }));
        assert_eq!(*received.borrow(), sent);
        drop(rsub);
    }
    amd.close();
}

#[test]
fn test_04_udp_local_spy_and_remote_record_replay() {
    let ports = alloc_udp_ports(5);
    let ctrl_req_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let ctrl_resp_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    let data_ch_local = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[2]);
    let data_ch_remote = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[3]);
    let replay_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[4]);

    let dir = TempDir::new("udp-spy-remote");
    let d_dir = dir.sub("aeron");
    let a_dir = dir.sub("archive");
    let mut amd = ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        ArchiveContext::new()
            .small_buffers()
            .archive_dir(&a_dir)
            .segment_file_length(128 * 1024)
            .control_channel(&ctrl_req_ch)
            .delete_archive_on_start(true),
    )
    .unwrap();
    let aeron_dir = d_dir.to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_udp(&aeron_dir, &ctrl_req_ch, &ctrl_resp_ch).unwrap();

        let mut pub_local = client
            .aeron()
            .add_exclusive_publication(&data_ch_local, 4001)
            .unwrap();
        let sub_live = client
            .aeron()
            .add_subscription(&data_ch_local, 4001)
            .unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            pub_local.is_connected() && sub_live.is_connected()
        }));

        let spy_sub_id = client
            .start_recording2(&data_ch_local, 4001, SourceLocation::Local, true)
            .unwrap();
        let local_rec_id = await_recording_id(&client, pub_local.session_id());

        for i in 0..10u32 {
            offer_with_timeout(&mut pub_local, format!("spy-{i}").as_bytes(), Duration::from_secs(3));
        }
        let local_end = pub_local.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_max_recorded_position(local_rec_id).unwrap_or(-1) >= local_end
        }));
        client.stop_recording_subscription(spy_sub_id).unwrap();
        drop(sub_live);
        drop(pub_local);

        let rem_sub_id = client
            .start_recording2(&data_ch_remote, 4002, SourceLocation::Remote, false)
            .unwrap();
        let mut pub_rem = client
            .aeron()
            .add_exclusive_publication(&data_ch_remote, 4002)
            .unwrap();
        assert!(wait_until(Duration::from_secs(3), || pub_rem.is_connected()));
        let rem_rec_id = await_recording_id(&client, pub_rem.session_id());
        for i in 0..8u32 {
            offer_with_timeout(&mut pub_rem, format!("remote-{i}").as_bytes(), Duration::from_secs(3));
        }
        let rem_end = pub_rem.position();
        drop(pub_rem);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rem_rec_id).unwrap_or(-1) >= rem_end
        }));
        client.stop_recording_subscription(rem_sub_id).unwrap();

        let (_rsid, rsub) = client
            .replay(rem_rec_id, 0, REPLAY_ALL_AND_STOP, &replay_ch, 4003)
            .unwrap();
        let msgs = RefCell::new(Vec::new());
        let mut asm = FragmentAssembler::new(|d, _| {
            msgs.borrow_mut().push(String::from_utf8(d.to_vec()).unwrap());
        });
        assert!(wait_until(Duration::from_secs(5), || {
            rsub.poll(|d, h| asm.on_fragment(d, h), 16);
            msgs.borrow().len() == 8
        }));
        assert_eq!(msgs.borrow()[0], "remote-0");
        assert_eq!(msgs.borrow()[7], "remote-7");
        drop(rsub);
    }
    amd.close();
}

#[test]
fn test_05_live_following_snapshot_and_bounded_replay() {
    let dir = TempDir::new("live-bounded");
    let mut amd = launch_test_amd(&dir, 128 * 1024, ArchiveThreadingMode::Dedicated);
    let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let channel = "aeron:ipc";
        let mut pub_ = client
            .add_recorded_exclusive_publication(channel, 5001)
            .unwrap();
        let rec_id = await_recording_id(&client, pub_.session_id());

        for i in 0..5u32 {
            offer_with_timeout(&mut pub_, format!("msg-{i}").as_bytes(), Duration::from_secs(3));
        }
        let mid_pos = pub_.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= mid_pos
        }));

        let (_snap_id, snap_sub) = client
            .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 5002)
            .unwrap();
        let snap_msgs = RefCell::new(Vec::new());
        let mut snap_asm = FragmentAssembler::new(|d, _| {
            snap_msgs
                .borrow_mut()
                .push(String::from_utf8(d.to_vec()).unwrap());
        });

        let (_live_id, live_sub) = client
            .replay(rec_id, 0, REPLAY_ALL_AND_FOLLOW, "aeron:ipc", 5003)
            .unwrap();
        let live_msgs = RefCell::new(Vec::new());
        let mut live_asm = FragmentAssembler::new(|d, _| {
            live_msgs
                .borrow_mut()
                .push(String::from_utf8(d.to_vec()).unwrap());
        });

        let bound_counter = client.aeron().add_counter(999, b"bound", "replay-bound").unwrap();
        bound_counter.set(mid_pos);
        let b_params = ReplayParams::new()
            .position(0)
            .length(i64::MAX)
            .bounding_limit_counter_id(bound_counter.id());
        let b_rsid = client
            .start_replay_with_params(rec_id, "aeron:ipc", 5004, &b_params)
            .unwrap();
        let b_sub = client
            .aeron()
            .add_subscription(
                &ChannelUri::add_session_id("aeron:ipc", b_rsid as i32).unwrap(),
                5004,
            )
            .unwrap();
        let bound_msgs = RefCell::new(Vec::new());
        let mut bound_asm = FragmentAssembler::new(|d, _| {
            bound_msgs
                .borrow_mut()
                .push(String::from_utf8(d.to_vec()).unwrap());
        });

        assert!(
            wait_until(Duration::from_secs(5), || {
                snap_sub.poll(|d, h| snap_asm.on_fragment(d, h), 16);
                live_sub.poll(|d, h| live_asm.on_fragment(d, h), 16);
                b_sub.poll(|d, h| bound_asm.on_fragment(d, h), 16);
                snap_msgs.borrow().len() == 5
                    && live_msgs.borrow().len() == 5
                    && bound_msgs.borrow().len() == 5
            }),
            "initial replay mismatch: snap={} live={} bound={} err={:?}",
            snap_msgs.borrow().len(),
            live_msgs.borrow().len(),
            bound_msgs.borrow().len(),
            client.check_for_error_response().ok().flatten()
        );

        for i in 5..10u32 {
            offer_with_timeout(&mut pub_, format!("msg-{i}").as_bytes(), Duration::from_secs(3));
        }
        let end_pos = pub_.position();

        assert!(
            wait_until(Duration::from_secs(5), || {
                snap_sub.poll(|d, h| snap_asm.on_fragment(d, h), 16);
                live_sub.poll(|d, h| live_asm.on_fragment(d, h), 16);
                b_sub.poll(|d, h| bound_asm.on_fragment(d, h), 16);
                live_msgs.borrow().len() == 10
            }),
            "live replay stalled at len={}",
            live_msgs.borrow().len()
        );
        assert_eq!(snap_msgs.borrow().len(), 5);
        assert_eq!(bound_msgs.borrow().len(), 5);

        bound_counter.set(end_pos);
        assert!(wait_until(Duration::from_secs(5), || {
            b_sub.poll(|d, h| bound_asm.on_fragment(d, h), 16);
            bound_msgs.borrow().len() == 10
        }));

        drop(pub_);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        drop(snap_sub);
        drop(live_sub);
        drop(b_sub);
        drop(bound_counter);
    }
    amd.close();
}

#[test]
fn test_06_extend_recording_auto_stop_and_stop_by_identity() {
    let dir = TempDir::new("extend-auto-stop");
    let mut amd = launch_test_amd(&dir, 128 * 1024, ArchiveThreadingMode::Dedicated);
    let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let channel = "aeron:ipc";

        let mut pub1 = client
            .aeron()
            .add_exclusive_publication(channel, 6001)
            .unwrap();
        let sub1 = client
            .start_recording2(channel, 6001, SourceLocation::Local, false)
            .unwrap();
        let rec_id = await_recording_id(&client, pub1.session_id());
        assert!(wait_until(Duration::from_secs(3), || {
            !client
                .list_recording_subscriptions(0, 10, "aeron:ipc", 6001, true)
                .unwrap()
                .is_empty()
        }));

        for i in 0..4u32 {
            offer_with_timeout(&mut pub1, format!("part1-{i}").as_bytes(), Duration::from_secs(3));
        }
        let pos1 = pub1.position();
        let init_term = pub1.initial_term_id();
        let term_len = pub1.term_buffer_length();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= pos1
        }));
        assert!(client.stop_recording_by_identity(rec_id).unwrap());
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_stop_position(rec_id).unwrap_or(-1) == pos1
        }));
        assert!(!client.stop_recording_by_identity(rec_id).unwrap());
        client.stop_recording_subscription(sub1).unwrap();
        drop(pub1);

        let mut ext_uri = ChannelUri::parse(channel).unwrap();
        ext_uri.initial_position(pos1, init_term, term_len).unwrap();
        let ext_ch = ext_uri.to_string();

        let _ext_sub_id = client
            .extend_recording2(rec_id, &ext_ch, 6001, SourceLocation::Local, true)
            .unwrap();
        let mut pub2 = client
            .aeron()
            .add_exclusive_publication(&ext_ch, 6001)
            .unwrap();
        assert!(wait_until(Duration::from_secs(3), || pub2.is_connected()));
        assert_eq!(await_recording_id(&client, pub2.session_id()), rec_id);

        for i in 0..4u32 {
            offer_with_timeout(&mut pub2, format!("part2-{i}").as_bytes(), Duration::from_secs(3));
        }
        let pos2 = pub2.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= pos2
        }));
        drop(pub2);

        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) == pos2
                && client
                    .list_recording_subscriptions(0, 10, "aeron:ipc", 6001, true)
                    .unwrap()
                    .is_empty()
        }));

        let (_rsid, rsub) = client
            .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 6002)
            .unwrap();
        let msgs = RefCell::new(Vec::new());
        let mut asm = FragmentAssembler::new(|d, _| {
            msgs.borrow_mut().push(String::from_utf8(d.to_vec()).unwrap());
        });
        assert!(wait_until(Duration::from_secs(5), || {
            rsub.poll(|d, h| asm.on_fragment(d, h), 16);
            msgs.borrow().len() == 8
        }));
        assert_eq!(msgs.borrow()[0], "part1-0");
        assert_eq!(msgs.borrow()[4], "part2-0");
        assert_eq!(msgs.borrow()[7], "part2-3");
        drop(rsub);
    }
    amd.close();
}

#[test]
fn test_07_truncate_and_purge_recording() {
    let dir = TempDir::new("truncate-purge");
    let mut amd = launch_test_amd(&dir, 128 * 1024, ArchiveThreadingMode::Shared);
    let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let mut pub_ = client
            .add_recorded_exclusive_publication("aeron:ipc", 7001)
            .unwrap();
        let rec_id = await_recording_id(&client, pub_.session_id());

        for i in 0..3u32 {
            offer_with_timeout(&mut pub_, format!("keep-{i}").as_bytes(), Duration::from_secs(3));
        }
        let truncate_pos = pub_.position();
        for i in 0..3u32 {
            offer_with_timeout(&mut pub_, format!("drop-{i}").as_bytes(), Duration::from_secs(3));
        }
        let end_pos = pub_.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        drop(pub_);

        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
        }));

        client.truncate_recording(rec_id, truncate_pos).unwrap();
        assert_eq!(client.get_stop_position(rec_id).unwrap(), truncate_pos);

        let (_rsid, rsub) = client
            .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 7002)
            .unwrap();
        let msgs = RefCell::new(Vec::new());
        let mut asm = FragmentAssembler::new(|d, _| {
            msgs.borrow_mut().push(String::from_utf8(d.to_vec()).unwrap());
        });
        assert!(wait_until(Duration::from_secs(5), || {
            rsub.poll(|d, h| asm.on_fragment(d, h), 16);
            msgs.borrow().len() == 3
        }));
        assert_eq!(*msgs.borrow(), vec!["keep-0", "keep-1", "keep-2"]);
        drop(rsub);

        client.purge_recording(rec_id).unwrap();
        assert!(client.list_recording(rec_id).unwrap().is_none());
        assert!(
            list_segment_files(amd.archive().context().get_archive_dir(), rec_id)
                .unwrap()
                .is_empty()
        );
    }
    amd.close();
}

#[test]
fn test_08_segment_lifecycle_and_update_channel() {
    let dir = TempDir::new("segments-update-ch");
    let mut amd = launch_test_amd(&dir, 128 * 1024, ArchiveThreadingMode::Dedicated);
    let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

    {
        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let mut pub_ = client
            .add_recorded_exclusive_publication("aeron:ipc", 8001)
            .unwrap();
        let rec_id = await_recording_id(&client, pub_.session_id());

        let payload = vec![0x33u8; 4096];
        for _ in 0..80 {
            offer_with_timeout(&mut pub_, &payload, Duration::from_secs(5));
        }
        let end_pos = pub_.position();
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        drop(pub_);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
        }));

        let seg_len = 128 * 1024i64;
        client.detach_segments(rec_id, seg_len).unwrap();
        assert_eq!(client.get_start_position(rec_id).unwrap(), seg_len);
        assert_eq!(client.attach_segments(rec_id).unwrap(), 1);
        assert_eq!(client.get_start_position(rec_id).unwrap(), 0);

        assert_eq!(client.purge_segments(rec_id, seg_len).unwrap(), 1);
        assert_eq!(client.get_start_position(rec_id).unwrap(), seg_len);
        let segs_after =
            list_segment_files(amd.archive().context().get_archive_dir(), rec_id).unwrap();
        assert!(segs_after.iter().all(|(base, _)| *base >= seg_len));

        let mut pub2 = client
            .add_recorded_exclusive_publication("aeron:ipc", 8002)
            .unwrap();
        let rec2_id = await_recording_id(&client, pub2.session_id());
        offer_with_timeout(&mut pub2, b"rec2", Duration::from_secs(3));
        let rec2_end = pub2.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec2_id).unwrap_or(-1) >= rec2_end
        }));
        drop(pub2);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec2_id).unwrap_or(-1) >= rec2_end
        }));

        let longer_ch = "aeron:ipc?alias=updated-very-long-channel-name-to-shift-catalog-entries";
        client.update_channel(rec_id, longer_ch).unwrap();
        let d1 = client.list_recording(rec_id).unwrap().unwrap();
        let d2 = client.list_recording(rec2_id).unwrap().unwrap();
        assert_eq!(d1.stripped_channel, "aeron:ipc");
        assert_eq!(d1.original_channel, longer_ch);
        assert_eq!(d2.recording_id, rec2_id);

        assert_eq!(
            segment_file_base_position(0, seg_len, 64 * 1024, 128 * 1024),
            seg_len
        );
    }
    amd.close();
}

#[test]
fn test_09_crc32_and_crc32c_record_replay_corruption_detection() {
    for cs_name in ["CRC-32", "CRC-32C"] {
        let dir = TempDir::new(cs_name);
        let d_dir = dir.sub("aeron");
        let a_dir = dir.sub("archive");
        let mut amd = ArchivingMediaDriver::launch(
            DriverContext::new()
                .set_aeron_dir(&d_dir)
                .small_buffers()
                .set_threading_mode(ThreadingMode::Shared)
                .set_dir_delete_on_start(true)
                .set_dir_delete_on_shutdown(true),
            ArchiveContext::new()
                .small_buffers()
                .archive_dir(&a_dir)
                .segment_file_length(128 * 1024)
                .record_checksum_name(cs_name)
                .unwrap()
                .replay_checksum_name(cs_name)
                .unwrap()
                .delete_archive_on_start(true),
        )
        .unwrap();
        let aeron_dir = d_dir.to_string_lossy().into_owned();

        {
            let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
            let mut pub_ = client
                .add_recorded_exclusive_publication("aeron:ipc", 9001)
                .unwrap();
            let rec_id = await_recording_id(&client, pub_.session_id());
            offer_with_timeout(&mut pub_, b"checksum-protected-payload", Duration::from_secs(3));
            let end_pos = pub_.position();
            assert!(wait_until(Duration::from_secs(3), || {
                client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
            }));
            drop(pub_);
            assert!(wait_until(Duration::from_secs(5), || {
                client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
            }));

            let (_rsid, rsub) = client
                .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 9002)
                .unwrap();
            let got = RefCell::new(Vec::new());
            let mut asm = FragmentAssembler::new(|d, _| got.borrow_mut().push(d.to_vec()));
            assert!(wait_until(Duration::from_secs(3), || {
                rsub.poll(|d, h| asm.on_fragment(d, h), 8);
                got.borrow().len() == 1
            }));
            assert_eq!(got.borrow()[0], b"checksum-protected-payload");
            drop(rsub);

            let segs = list_segment_files(&a_dir, rec_id).unwrap();
            let seg_path = &segs[0].1;
            {
                use std::io::{Read, Seek, SeekFrom, Write};
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(seg_path)
                    .unwrap();
                f.seek(SeekFrom::Start(36)).unwrap();
                let mut byte = [0u8; 1];
                f.read_exact(&mut byte).unwrap();
                byte[0] ^= 0xFF;
                f.seek(SeekFrom::Start(36)).unwrap();
                f.write_all(&byte).unwrap();
                f.sync_all().unwrap();
            }

            let (_bad_rsid, bad_sub) = client
                .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 9003)
                .unwrap();
            let mut corrupted_msgs = 0usize;
            let mut err_seen = None;
            assert!(wait_until(Duration::from_secs(5), || {
                corrupted_msgs += bad_sub.poll(|_, _| {}, 8);
                if let Ok(Some(err)) = client.check_for_error_response() {
                    err_seen = Some(err);
                    return true;
                }
                false
            }));
            assert_eq!(corrupted_msgs, 0);
            assert!(err_seen
                .unwrap()
                .error_message
                .contains("checksum mismatch"));
            drop(bad_sub);
        }
        amd.close();
    }
}

#[test]
fn test_10_catalog_persistence_recovery_and_mark_file_guard() {
    let dir = TempDir::new("catalog-mark");
    let d_dir = dir.sub("aeron");
    let a_dir = dir.sub("archive");
    let mut driver = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
    )
    .unwrap();
    let aeron_dir = d_dir.to_string_lossy().into_owned();

    let rec_id;
    let end_pos;
    {
        let archive1 = Archive::launch(
            ArchiveContext::new()
                .small_buffers()
                .aeron_directory_name(&d_dir)
                .archive_dir(&a_dir)
                .archive_id(4242)
                .segment_file_length(128 * 1024)
                .delete_archive_on_start(true),
        )
        .unwrap();

        let dup = Archive::launch(
            ArchiveContext::new()
                .small_buffers()
                .aeron_directory_name(&d_dir)
                .archive_dir(&a_dir),
        );
        assert!(dup.is_err());

        let reader = ArchiveMarkFileReader::open(&a_dir).unwrap();
        assert_eq!(reader.header().archive_id, 4242);

        let mut client = AeronArchive::connect_local(&aeron_dir).unwrap();
        let mut pub_ = client
            .add_recorded_exclusive_publication("aeron:ipc", 10001)
            .unwrap();
        rec_id = await_recording_id(&client, pub_.session_id());
        offer_with_timeout(&mut pub_, b"persisted-frame", Duration::from_secs(3));
        end_pos = pub_.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        drop(pub_);
        assert!(wait_until(Duration::from_secs(5), || {
            client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        client.close();
        archive1.close();
    }

    {
        let mut cat = Catalog::open(&a_dir, 64 * 1024, 0, None, Arc::new(SystemEpochClock)).unwrap();
        cat.update_stop_position(rec_id, -1).unwrap();
    }

    let archive2 = Archive::launch(
        ArchiveContext::new()
            .small_buffers()
            .aeron_directory_name(&d_dir)
            .archive_dir(&a_dir)
            .archive_id(4242)
            .segment_file_length(128 * 1024),
    )
    .unwrap();
    {
        let mut client2 = AeronArchive::connect_local(&aeron_dir).unwrap();
        let desc = client2.list_recording(rec_id).unwrap().unwrap();
        assert_eq!(desc.stop_position, end_pos);
        client2.close();
    }
    archive2.close();
    driver.close();
}

#[test]
fn test_11_auth_challenge_response_signals_and_recording_events() {
    let ports = alloc_udp_ports(1);
    let events_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);

    let dir = TempDir::new("auth-signals-events");
    let d_dir = dir.sub("aeron");
    let a_dir = dir.sub("archive");

    let auth = Arc::new(ChallengeAuthenticator::new(
        b"init-token".to_vec(),
        b"server-nonce".to_vec(),
        b"challenge-answer".to_vec(),
    ));

    let mut amd = ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        ArchiveContext::new()
            .small_buffers()
            .archive_dir(&a_dir)
            .authenticator(auth)
            .recording_events_channel(&events_ch)
            .segment_file_length(128 * 1024)
            .delete_archive_on_start(true),
    )
    .unwrap();
    let aeron_dir = d_dir.to_string_lossy().into_owned();

    {
        let bad_ctx = AeronArchiveContext::new()
            .aeron_directory_name(&aeron_dir)
            .credentials_supplier(Arc::new(StaticCredentialsSupplier::new(
                b"wrong".to_vec(),
                b"bad".to_vec(),
            )));
        match AeronArchive::connect(bad_ctx) {
            Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::AuthenticationRejected,
                ..
            }) => {}
            Err(e) => panic!("expected AuthenticationRejected, got Err({e})"),
            Ok(_) => panic!("expected AuthenticationRejected, got Ok"),
        }

        let bad_resp_ctx = AeronArchiveContext::new()
            .aeron_directory_name(&aeron_dir)
            .credentials_supplier(Arc::new(StaticCredentialsSupplier::new(
                b"init-token".to_vec(),
                b"wrong-answer".to_vec(),
            )));
        match AeronArchive::connect(bad_resp_ctx) {
            Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::AuthenticationRejected,
                ..
            }) => {}
            Err(e) => panic!("expected AuthenticationRejected, got Err({e})"),
            Ok(_) => panic!("expected AuthenticationRejected, got Ok"),
        }

        let ok_ctx = AeronArchiveContext::new()
            .aeron_directory_name(&aeron_dir)
            .credentials_supplier(Arc::new(StaticCredentialsSupplier::new(
                b"init-token".to_vec(),
                b"challenge-answer".to_vec(),
            )));
        let mut client = AeronArchive::connect(ok_ctx).unwrap();

        let ev_sub = client.aeron().add_subscription(&events_ch, 30).unwrap();
        assert!(wait_until(Duration::from_secs(3), || ev_sub.is_connected()));
        let mut ev_poller = RecordingEventsPoller::new(ev_sub);

        let mut pub_ = client
            .add_recorded_exclusive_publication("aeron:ipc", 11001)
            .unwrap();
        let rec_id = await_recording_id(&client, pub_.session_id());
        offer_with_timeout(&mut pub_, b"auth-recorded", Duration::from_secs(3));
        let end_pos = pub_.position();
        assert!(wait_until(Duration::from_secs(3), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
        }));
        drop(pub_);

        let mut sigs = Vec::new();
        let mut got_started = false;
        let mut got_stopped = false;
        assert!(wait_until(Duration::from_secs(5), || {
            sigs.extend(client.poll_for_recording_signals());
            ev_poller.poll();
            while let Some(ev) = ev_poller.pop_event() {
                match ev {
                    RecordingEvent::Started(s) if s.recording_id == rec_id => got_started = true,
                    RecordingEvent::Stopped(s)
                        if s.recording_id == rec_id && s.stop_position >= end_pos =>
                    {
                        got_stopped = true
                    }
                    _ => {}
                }
            }
            sigs.iter().any(|s| s.signal == RecordingSignal::Start)
                && sigs.iter().any(|s| s.signal == RecordingSignal::Stop)
                && got_started
                && got_stopped
        }));

        let token = client.get_replay_token(rec_id).unwrap();
        let rsid = client
            .start_replay_with_params(
                rec_id,
                "aeron:ipc",
                11002,
                &ReplayParams::new()
                    .position(0)
                    .length(REPLAY_ALL_AND_STOP)
                    .replay_token(token),
            )
            .unwrap();
        assert!(rsid > 0);
        client.stop_replay(rsid).unwrap();
        drop(ev_poller);
    }
    amd.close();
}

#[test]
fn test_12_cross_archive_replication_and_replay_merge() {
    let ports = alloc_udp_ports(7);
    let src_ctrl = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let src_resp = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    let repl_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[2]);
    let dst_ctrl_req = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[3]);
    let dst_ctrl_resp = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[4]);
    let merge_live_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[5]);
    let merge_replay_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[6]);

    let dir = TempDir::new("repl-and-merge");
    let src_d_dir = dir.sub("src-aeron");
    let src_a_dir = dir.sub("src-archive");
    let dst_d_dir = dir.sub("dst-aeron");
    let dst_a_dir = dir.sub("dst-archive");

    let mut src_amd = ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&src_d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        ArchiveContext::new()
            .small_buffers()
            .archive_dir(&src_a_dir)
            .archive_id(1)
            .control_channel(&src_ctrl)
            .segment_file_length(128 * 1024)
            .delete_archive_on_start(true),
    )
    .unwrap();

    let mut dst_amd = ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dst_d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        ArchiveContext::new()
            .small_buffers()
            .archive_dir(&dst_a_dir)
            .archive_id(2)
            .control_channel(&dst_ctrl_req)
            .replication_channel(&repl_ch)
            .segment_file_length(128 * 1024)
            .delete_archive_on_start(true),
    )
    .unwrap();

    {
        let mut src_client = AeronArchive::connect_local(&src_d_dir.to_string_lossy()).unwrap();
        let mut dst_client = AeronArchive::connect_udp(
            &dst_d_dir.to_string_lossy(),
            &dst_ctrl_req,
            &dst_ctrl_resp,
        )
        .unwrap();

        let mut pub_src = src_client
            .add_recorded_exclusive_publication("aeron:ipc", 12001)
            .unwrap();
        let src_rec_id = await_recording_id(&src_client, pub_src.session_id());
        for i in 0..12u32 {
            offer_with_timeout(&mut pub_src, format!("repl-{i}").as_bytes(), Duration::from_secs(3));
        }
        let src_end = pub_src.position();
        assert!(wait_until(Duration::from_secs(3), || {
            src_client.get_recording_position(src_rec_id).unwrap_or(-1) >= src_end
        }));
        drop(pub_src);
        assert!(wait_until(Duration::from_secs(5), || {
            src_client.get_stop_position(src_rec_id).unwrap_or(-1) >= src_end
        }));

        let repl_id = dst_client
            .replicate(
                src_rec_id,
                10,
                &src_ctrl,
                &ReplicationParams::new()
                    .replication_channel(&repl_ch)
                    .src_response_channel(&src_resp),
            )
            .unwrap();

        let mut saw_start = false;
        let mut saw_stop = false;
        let mut saw_sync = false;
        let mut repl_end_signal = false;
        assert!(wait_until(Duration::from_secs(8), || {
            for s in dst_client.poll_for_recording_signals() {
                if s.correlation_id == repl_id {
                    match s.signal {
                        RecordingSignal::Start => saw_start = true,
                        RecordingSignal::Stop => saw_stop = true,
                        RecordingSignal::Sync => saw_sync = true,
                        RecordingSignal::ReplicateEnd => repl_end_signal = true,
                        _ => {}
                    }
                }
            }
            saw_start && saw_stop && saw_sync && repl_end_signal
        }));

        let dst_rec_id = dst_client
            .find_last_matching_recording(0, "", 12001, -1)
            .unwrap();
        assert!(dst_rec_id >= 0);
        assert_eq!(dst_client.get_stop_position(dst_rec_id).unwrap(), src_end);

        let (_r_id, rsub) = dst_client
            .replay(dst_rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 12002)
            .unwrap();
        let repl_msgs = RefCell::new(Vec::new());
        let mut rasm = FragmentAssembler::new(|d, _| {
            repl_msgs
                .borrow_mut()
                .push(String::from_utf8(d.to_vec()).unwrap());
        });
        assert!(wait_until(Duration::from_secs(5), || {
            rsub.poll(|d, h| rasm.on_fragment(d, h), 16);
            repl_msgs.borrow().len() == 12
        }));
        assert_eq!(repl_msgs.borrow()[0], "repl-0");
        assert_eq!(repl_msgs.borrow()[11], "repl-11");
        drop(rsub);

        let merge_pub_ch = format!("{merge_live_ch}|ssc=true");
        let mut merge_pub = src_client
            .aeron()
            .add_exclusive_publication(&merge_pub_ch, 12003)
            .unwrap();
        let merge_rec_sub = src_client
            .start_recording2(&merge_live_ch, 12003, SourceLocation::Local, true)
            .unwrap();
        let live_rec_id = await_recording_id(&src_client, merge_pub.session_id());
        assert!(wait_until(Duration::from_secs(3), || merge_pub.is_connected()));

        for i in 0..20u32 {
            offer_with_timeout(&mut merge_pub, format!("m-{i}").as_bytes(), Duration::from_secs(3));
        }
        let initial_recorded = merge_pub.position();
        assert!(wait_until(Duration::from_secs(3), || {
            src_client.get_recording_position(live_rec_id).unwrap_or(-1) >= initial_recorded
        }));

        let manual_sub = src_client
            .aeron()
            .add_subscription("aeron:udp?control-mode=manual", 12003)
            .unwrap();
        let mut merge = ReplayMerge::new(
            &manual_sub,
            &mut src_client,
            &merge_replay_ch,
            12003,
            &merge_live_ch,
            live_rec_id,
            0,
        )
        .unwrap();

        let merged_msgs = RefCell::new(Vec::new());
        let mut next_seq = 20u32;
        let mut asm = FragmentAssembler::new(|d, _| {
            merged_msgs
                .borrow_mut()
                .push(String::from_utf8(d.to_vec()).unwrap());
        });

        assert!(wait_until(Duration::from_secs(8), || {
            merge.do_work().unwrap();
            merge.poll(|d, h| asm.on_fragment(d, h), 16);
            if next_seq < 40
                && merge.is_live_added()
                && merge_pub.offer(format!("m-{next_seq}").as_bytes()).is_ok()
            {
                next_seq += 1;
            }
            merge.is_merged()
        }));

        while next_seq < 40 {
            if merge_pub.offer(format!("m-{next_seq}").as_bytes()).is_ok() {
                next_seq += 1;
            }
            merge.poll(|d, h| asm.on_fragment(d, h), 16);
            thread::sleep(Duration::from_micros(200));
        }
        assert!(wait_until(Duration::from_secs(5), || {
            merge.poll(|d, h| asm.on_fragment(d, h), 16);
            merged_msgs.borrow().len() == 40
        }));

        for (i, m) in merged_msgs.borrow().iter().enumerate() {
            assert_eq!(m, &format!("m-{i}"));
        }

        drop(merge);
        drop(manual_sub);
        let _ = src_client.stop_recording_subscription(merge_rec_sub);
        drop(merge_pub);
    }
    dst_amd.close();
    src_amd.close();
}

#[test]
fn test_13_archive_threading_modes() {
    for mode in [
        ArchiveThreadingMode::Dedicated,
        ArchiveThreadingMode::Shared,
        ArchiveThreadingMode::Invoker,
    ] {
        let dir = TempDir::new("threading-mode");
        let mut amd = launch_test_amd(&dir, 128 * 1024, mode);
        let aeron_dir = amd.driver().context().aeron_dir().to_string_lossy().into_owned();

        let run_client = |a_dir: String| {
            let mut client = AeronArchive::connect_local(&a_dir).unwrap();
            let mut pub_ = client
                .add_recorded_exclusive_publication("aeron:ipc", 13001)
                .unwrap();
            let rec_id = await_recording_id(&client, pub_.session_id());
            offer_with_timeout(&mut pub_, b"mode-ok", Duration::from_secs(3));
            let end_pos = pub_.position();
            assert!(wait_until(Duration::from_secs(3), || {
                client.get_recording_position(rec_id).unwrap_or(-1) >= end_pos
            }));
            drop(pub_);
            assert!(wait_until(Duration::from_secs(5), || {
                client.get_stop_position(rec_id).unwrap_or(-1) >= end_pos
            }));

            let (_rsid, rsub) = client
                .replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 13002)
                .unwrap();
            let got = RefCell::new(Vec::new());
            let mut asm = FragmentAssembler::new(|d, _| got.borrow_mut().push(d.to_vec()));
            assert!(wait_until(Duration::from_secs(5), || {
                rsub.poll(|d, h| asm.on_fragment(d, h), 8);
                got.borrow().len() == 1
            }));
            assert_eq!(got.borrow()[0], b"mode-ok");
            drop(rsub);
        };

        if mode == ArchiveThreadingMode::Invoker {
            let done = Arc::new(AtomicBool::new(false));
            let done_c = Arc::clone(&done);
            let h = thread::spawn(move || {
                run_client(aeron_dir);
                done_c.store(true, Ordering::Release);
            });
            while !done.load(Ordering::Acquire) {
                if amd.archive().do_work() == 0 {
                    thread::sleep(Duration::from_micros(100));
                }
            }
            h.join().unwrap();
        } else {
            run_client(aeron_dir);
        }

        amd.close();
    }
}
