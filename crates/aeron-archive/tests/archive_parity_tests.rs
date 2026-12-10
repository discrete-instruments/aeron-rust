use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::codecs::{
    AuthConnectRequest, BoundedReplayRequest, CatalogHeader, ControlResponse, ControlResponseCode,
    MarkFileHeader, RecordingIdRequest, RecordingState, ReplayRequest, ReplicateRequest,
    ARCHIVE_SCHEMA_ID, CONTROL_STREAM_ID_DEFAULT, MARK_SCHEMA_ID, SBE_MESSAGE_HEADER_LENGTH,
    TEMPLATE_CONTROL_RESPONSE, TEMPLATE_LIST_RECORDING_REQUEST, TEMPLATE_MARK_FILE_HEADER,
    TEMPLATE_PURGE_RECORDING_REQUEST, TEMPLATE_REPLAY_REQUEST, TEMPLATE_TRUNCATE_RECORDING_REQUEST,
};
use aeron_archive::mark_file::ArchiveMarkFile;
use aeron_archive::retention::policies::{
    RetainEnoughDataForRecoveryPolicy, RetainLengthPolicy,
};
use aeron_archive::retention::regulator::{ArchiveRetentionClient, LiveArchiveRetentionClient};
use aeron_archive::retention::{
    DataRetentionPolicy, EvalContext, RecordingExtentInstruction, RecordingMetadata,
    SegmentFileBoundary,
};
use aeron_archive::{
    segment_file_name, AeronArchive, AeronArchiveContext, ArchiveContext, ArchivingMediaDriver,
    Catalog, ControlEvent, ControlResponsePoller, SourceLocation, NULL_POSITION,
};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::bitutil::{align, NULL_VALUE, NULL_VALUE_I64};
use aeron_common::clock::{EpochClock, SystemEpochClock};
use aeron_common::logbuffer::frame_descriptor::UNFRAGMENTED;
use aeron_common::protocol::{FRAME_ALIGNMENT, HDR_TYPE_DATA};
use aeron_common::MappedFile;
use aeron_driver::Context as DriverContext;

fn unique_dir(name: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("aeron-rust-arch-parity-{name}-{pid}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.local_addr().unwrap().port()
}

fn write_fake_segment(dir: &Path, rec_id: i64, seg_base: i64, seg_len: usize, frame_count: usize) {
    let path = dir.join(segment_file_name(rec_id, seg_base));
    let mut data = vec![0u8; seg_len];
    let mut off = 0usize;
    for _ in 0..frame_count {
        let flen = 64i32;
        data[off..off + 4].copy_from_slice(&flen.to_le_bytes());
        data[off + 5] = UNFRAGMENTED;
        data[off + 6..off + 8].copy_from_slice(&HDR_TYPE_DATA.to_le_bytes());
        off += align(flen as usize, FRAME_ALIGNMENT);
    }
    std::fs::write(path, &data).unwrap();
}

fn patch_sbe_header(buf: &mut [u8], block_length: u16, version: u16) {
    buf[0..2].copy_from_slice(&block_length.to_le_bytes());
    buf[6..8].copy_from_slice(&version.to_le_bytes());
}

#[test]
fn sbe_decode_rejects_short_block_length() {
    let mut buf = Vec::new();

    // ControlResponse: min block_length = 28 (v0..3); reject 27, accept 28 at v0.
    ControlResponse {
        control_session_id: 1,
        correlation_id: 2,
        relevant_id: 3,
        code: ControlResponseCode::Ok,
        version: 1,
        error_message: String::new(),
    }
    .encode(&mut buf);
    patch_sbe_header(&mut buf, 27, 4);
    assert!(ControlResponse::decode(&buf).is_err());

    let mut v0_cr = vec![0u8; SBE_MESSAGE_HEADER_LENGTH + 28 + 4];
    v0_cr[0..2].copy_from_slice(&28u16.to_le_bytes());
    v0_cr[2..4].copy_from_slice(&TEMPLATE_CONTROL_RESPONSE.to_le_bytes());
    v0_cr[4..6].copy_from_slice(&ARCHIVE_SCHEMA_ID.to_le_bytes());
    v0_cr[6..8].copy_from_slice(&0u16.to_le_bytes());
    v0_cr[8..16].copy_from_slice(&9i64.to_le_bytes());
    v0_cr[16..24].copy_from_slice(&10i64.to_le_bytes());
    v0_cr[24..32].copy_from_slice(&11i64.to_le_bytes());
    let decoded_v0 = ControlResponse::decode(&v0_cr).unwrap();
    assert_eq!(decoded_v0.control_session_id, 9);
    assert_eq!(decoded_v0.version, 0);

    // ReplayRequest: min block_length = 44 (v6); reject 43, accept 44 at v6.
    ReplayRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 3,
        position: 0,
        length: 128,
        replay_stream_id: 100,
        file_io_max_length: 4096,
        replay_token: 77,
        replay_channel: "aeron:ipc".into(),
    }
    .encode(&mut buf);
    patch_sbe_header(&mut buf, 43, 6);
    assert!(ReplayRequest::decode(&buf).is_err());

    let mut v6_replay = vec![0u8; SBE_MESSAGE_HEADER_LENGTH + 44 + 4 + 9];
    v6_replay[0..2].copy_from_slice(&44u16.to_le_bytes());
    v6_replay[2..4].copy_from_slice(&TEMPLATE_REPLAY_REQUEST.to_le_bytes());
    v6_replay[4..6].copy_from_slice(&ARCHIVE_SCHEMA_ID.to_le_bytes());
    v6_replay[6..8].copy_from_slice(&6u16.to_le_bytes());
    v6_replay[SBE_MESSAGE_HEADER_LENGTH + 44..SBE_MESSAGE_HEADER_LENGTH + 48]
        .copy_from_slice(&9u32.to_le_bytes());
    v6_replay[SBE_MESSAGE_HEADER_LENGTH + 48..].copy_from_slice(b"aeron:ipc");
    let dec_r = ReplayRequest::decode(&v6_replay).unwrap();
    assert_eq!(dec_r.replay_channel, "aeron:ipc");
    assert_eq!(dec_r.file_io_max_length, NULL_VALUE);
    assert_eq!(dec_r.replay_token, NULL_VALUE_I64);

    // BoundedReplayRequest: reject < 48.
    BoundedReplayRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 3,
        position: 0,
        length: 64,
        limit_counter_id: 5,
        replay_stream_id: 100,
        file_io_max_length: 4096,
        replay_token: 0,
        replay_channel: "aeron:ipc".into(),
    }
    .encode(&mut buf);
    patch_sbe_header(&mut buf, 47, 7);
    assert!(BoundedReplayRequest::decode(&buf).is_err());

    // ReplicateRequest v2: reject < 60.
    ReplicateRequest {
        control_session_id: 1,
        correlation_id: 2,
        src_recording_id: 3,
        dst_recording_id: 4,
        stop_position: -1,
        channel_tag_id: -1,
        subscription_tag_id: -1,
        src_control_stream_id: 10,
        file_io_max_length: -1,
        replication_session_id: -1,
        src_control_channel: "aeron:ipc".into(),
        live_destination: String::new(),
        replication_channel: String::new(),
        encoded_credentials: Vec::new(),
        src_response_channel: String::new(),
    }
    .encode_v2(&mut buf);
    patch_sbe_header(&mut buf, 59, 6);
    assert!(ReplicateRequest::decode_v2(&buf).is_err());

    // AuthConnectRequest: reject < 16.
    AuthConnectRequest {
        correlation_id: 1,
        response_stream_id: 20,
        version: 1,
        response_channel: "aeron:ipc".into(),
        encoded_credentials: Vec::new(),
        client_info: String::new(),
    }
    .encode(&mut buf);
    patch_sbe_header(&mut buf, 12, 12);
    assert!(AuthConnectRequest::decode(&buf).is_err());

    // RecordingIdRequest: reject < 24.
    RecordingIdRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 3,
    }
    .encode(TEMPLATE_LIST_RECORDING_REQUEST, &mut buf);
    patch_sbe_header(&mut buf, 16, 14);
    assert!(RecordingIdRequest::decode(TEMPLATE_LIST_RECORDING_REQUEST, &buf).is_err());

    // MarkFileHeader: min 44.
    let mut mf = vec![0u8; SBE_MESSAGE_HEADER_LENGTH + 40];
    mf[0..2].copy_from_slice(&40u16.to_le_bytes());
    mf[2..4].copy_from_slice(&TEMPLATE_MARK_FILE_HEADER.to_le_bytes());
    mf[4..6].copy_from_slice(&MARK_SCHEMA_ID.to_le_bytes());
    assert!(MarkFileHeader::decode(&mf).is_err());
}

#[test]
fn catalog_update_channel_append_crash_recovery_and_compact() {
    let dir = unique_dir("catalog-compact");
    let _g = DirGuard(dir.clone());
    let clock: Arc<dyn EpochClock> = Arc::new(SystemEpochClock);

    let seg_len = 65_536;
    let term_len = 65_536;
    {
        let mut cat = Catalog::open(&dir, 64 * 1024, 1, None, Arc::clone(&clock)).unwrap();
        let id0 = cat
            .add_new_recording(
                0,
                128,
                1000,
                2000,
                1,
                seg_len as i32,
                term_len,
                1408,
                10,
                100,
                "aeron:ipc",
                "aeron:ipc",
                "src0",
            )
            .unwrap();
        let id1 = cat
            .add_new_recording(
                0,
                64,
                1000,
                2000,
                1,
                seg_len as i32,
                term_len,
                1408,
                11,
                101,
                "aeron:ipc",
                "aeron:ipc",
                "src1",
            )
            .unwrap();
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        write_fake_segment(&dir, 0, 0, seg_len, 2);
        write_fake_segment(&dir, 1, 0, seg_len, 1);

        // Grow id0's channel beyond original slot stride; id1 must remain intact.
        let long_ch = "aeron:udp?endpoint=127.0.0.1:40123|interface=127.0.0.1|mtu=1408|term-length=64k";
        cat.update_channel(0, long_ch, long_ch).unwrap();
        assert_eq!(cat.entry_count(), 2);
        assert_eq!(cat.count(), 2);

        let d0 = cat.recording_descriptor(0).unwrap().unwrap();
        let d1 = cat.recording_descriptor(1).unwrap().unwrap();
        assert_eq!(d0.stripped_channel, long_ch);
        assert_eq!(d1.stream_id, 101);
        assert_eq!(d1.session_id, 11);

        // Simulate crash between appending new slot and marking slot 0 Deleted by flipping
        // slot 0 header state back to Valid in raw catalog file.
        let path = dir.join("archive.catalog");
        drop(cat);
        let mapped = MappedFile::map_existing(&path, false).unwrap();
        unsafe { mapped.as_atomic_buffer() }
            .put_int_release(CatalogHeader::BLOCK_LENGTH + 4, RecordingState::Valid as i32);
    }

    // Reopen recovers deduplicating recording_id=0 (latest wins, older slot marked Deleted).
    let mut cat = Catalog::open(&dir, 64 * 1024, 1, None, Arc::clone(&clock)).unwrap();
    assert_eq!(cat.entry_count(), 2);
    assert_eq!(cat.count(), 2);
    let d0 = cat.recording_descriptor(0).unwrap().unwrap();
    assert!(d0.stripped_channel.contains("40123"));

    let reclaimed = cat.compact().unwrap();
    assert_eq!(reclaimed, 1);
    assert_eq!(cat.entry_count(), 2);
    let report = cat.verify(None).unwrap();
    assert!(report.errors.is_empty(), "verify errors: {:?}", report.errors);
}

#[test]
fn catalog_offline_truncate_and_migrate() {
    let dir = unique_dir("catalog-offline");
    let _g = DirGuard(dir.clone());
    let clock: Arc<dyn EpochClock> = Arc::new(SystemEpochClock);
    let seg_len = 65_536;

    let mut cat = Catalog::open(&dir, 64 * 1024, 1, None, clock).unwrap();
    let src_id = cat
        .add_new_recording(
            0,
            seg_len as i64 * 2,
            1000,
            2000,
            1,
            seg_len as i32,
            seg_len as i32,
            1408,
            1,
            10,
            "aeron:ipc",
            "aeron:ipc",
            "local",
        )
        .unwrap();
    let dst_id = cat
        .add_new_recording(
            seg_len as i64 * 2,
            seg_len as i64 * 3,
            3000,
            4000,
            1,
            seg_len as i32,
            seg_len as i32,
            1408,
            2,
            10,
            "aeron:ipc",
            "aeron:ipc",
            "local",
        )
        .unwrap();

    write_fake_segment(&dir, src_id, 0, seg_len, 2);
    write_fake_segment(&dir, src_id, seg_len as i64, seg_len, 2);
    write_fake_segment(&dir, dst_id, seg_len as i64 * 2, seg_len, 2);

    // Migrate segment 0..2*seg_len? First truncate src_id down to 1 segment (65_536) and check count.
    let del = cat.truncate_recording_offline(src_id, 64).unwrap();
    assert_eq!(del, 1);
    assert_eq!(cat.recording_descriptor(src_id).unwrap().unwrap().stop_position, 64);

    // Check tail zeroed past offset 64.
    let seg0 = std::fs::read(dir.join(segment_file_name(src_id, 0))).unwrap();
    assert!(seg0[64..].iter().all(|&b| b == 0));

    // Align dst start_position with truncated src stop (64? segment must align: restore to seg_len for migrate).
    cat.update_stop_position(src_id, seg_len as i64).unwrap();
    cat.update_start_position(dst_id, seg_len as i64).unwrap();
    let moved = cat.migrate_segments_offline(src_id, dst_id).unwrap();
    assert_eq!(moved, 1);
    assert_eq!(cat.recording_descriptor(dst_id).unwrap().unwrap().start_position, 0);
    assert_eq!(cat.recording_descriptor(src_id).unwrap().unwrap().start_position, seg_len as i64);
}

#[test]
fn retention_max_with_purge_and_active_length_and_term_base() {
    let dir = unique_dir("ret-bugs");
    let _g = DirGuard(dir.clone());

    // 1) RecordingExtentInstruction::max(&purge, &detach) returns detach (never coerces to keep_all).
    let seg = SegmentFileBoundary::new(1, 65_536, 65_536, 1_000, true);
    let mut del = BTreeSet::new();
    del.insert(SegmentFileBoundary::new(1, 0, 65_536, 1_000, true));
    let purge = RecordingExtentInstruction::purge_recording();
    let detach = RecordingExtentInstruction::detach_and_delete(Some(seg), del);
    assert_eq!(RecordingExtentInstruction::max(&purge, &detach), detach);
    assert_eq!(RecordingExtentInstruction::max(&detach, &purge), detach);
    assert_eq!(RecordingExtentInstruction::max(&purge, &purge), purge);

    // 2) RetainLengthPolicy on active recording without cnc.dat does not overshoot last segment base.
    let active_meta = RecordingMetadata {
        recording_id: 1,
        start_timestamp: 1000,
        stop_timestamp: -1,
        start_position: 0,
        max_recorded_position: NULL_POSITION,
        initial_term_id: 1,
        segment_file_length: 65_536,
        term_buffer_length: 65_536,
        mtu_length: 1408,
        session_id: 1,
        stream_id: 1,
        stripped_channel: "aeron:ipc".into(),
        original_channel: "aeron:ipc".into(),
        source_identity: "local".into(),
        segments: vec![
            SegmentFileBoundary::new(1, 0, 65_536, 1_000, true),
            SegmentFileBoundary::new(1, 65_536, 65_536, 2_000, false),
        ],
        detached_segments: Vec::new(),
    };
    let eval = EvalContext::new(&dir);
    let len_pol = RetainLengthPolicy::new(65_536);
    let instr = len_pol.evaluate(&eval, &active_meta).unwrap().unwrap();
    assert!(
        instr.delete_segments.is_empty(),
        "conservative active tail must not delete segment 0: {:?}",
        instr
    );

    // 3) RetainEnoughDataForRecoveryPolicy handles non-zero term_base_log_position.
    let cluster_dir = dir.join("cluster");
    std::fs::create_dir_all(&cluster_dir).unwrap();
    let rec_log = cluster_dir.join("recording.log");
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&rec_log)
        .unwrap();
    let write_row = |off: u64,
                     rec_id: i64,
                     term_id: i64,
                     term_base: i64,
                     log_pos: i64,
                     entry_type: i32| {
        let mut buf = [0u8; 64];
        buf[0..8].copy_from_slice(&rec_id.to_le_bytes());
        buf[8..16].copy_from_slice(&term_id.to_le_bytes());
        buf[16..24].copy_from_slice(&term_base.to_le_bytes());
        buf[24..32].copy_from_slice(&log_pos.to_le_bytes());
        buf[32..40].copy_from_slice(&1_000i64.to_le_bytes());
        buf[40..44].copy_from_slice(&(-1i32).to_le_bytes());
        buf[44..48].copy_from_slice(&entry_type.to_le_bytes());
        aeron_common::mapped_file::write_all_at(&f, &buf, off).unwrap();
    };
    // Old stopped term 0 (log_pos 500_000), current term 1 starting at term_base 1_048_576,
    // snapshot in term 1 at log_pos = 1_048_576 + 131_072 = 1_179_648.
    write_row(0, 10, 0, 0, 500_000, 0);
    write_row(64, 11, 1, 1_048_576, -1, 0);
    write_row(128, 12, 1, 1_048_576, 1_179_648, 1);

    let pol = RetainEnoughDataForRecoveryPolicy::new(1).cluster_dir(&cluster_dir);
    let old_term_meta = RecordingMetadata {
        recording_id: 10,
        max_recorded_position: 500_000,
        segments: vec![SegmentFileBoundary::new(10, 0, 65_536, 1_000, true)],
        ..active_meta.clone()
    };
    assert_eq!(
        pol.evaluate(&eval, &old_term_meta).unwrap(),
        Some(RecordingExtentInstruction::purge_recording())
    );

    let curr_term_meta = RecordingMetadata {
        recording_id: 11,
        max_recorded_position: 262_144,
        segments: vec![
            SegmentFileBoundary::new(11, 0, 65_536, 1_000, true),
            SegmentFileBoundary::new(11, 65_536, 65_536, 1_000, true),
            SegmentFileBoundary::new(11, 131_072, 65_536, 1_000, true),
        ],
        ..active_meta
    };
    let curr_instr = pol.evaluate(&eval, &curr_term_meta).unwrap().unwrap();
    assert_eq!(
        curr_instr.new_start_segment.as_ref().map(|s| s.segment_base_position),
        Some(131_072)
    );
    assert_eq!(curr_instr.delete_segments.len(), 2);
}

#[test]
fn live_client_session_isolation_wildcard_port_and_replay_tokens() {
    let dir = unique_dir("live-parity");
    let _g = DirGuard(dir.clone());
    let aeron_dir = dir.join("driver");
    let archive_dir = dir.join("archive");
    let ctrl_port = free_udp_port();
    let ctrl_ch = format!("aeron:udp?endpoint=127.0.0.1:{ctrl_port}");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);

    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&archive_dir)
        .control_channel(&ctrl_ch)
        .control_stream_id(CONTROL_STREAM_ID_DEFAULT)
        .recording_events_enabled(false)
        .segment_file_length(65_536)
        .control_session_timeout_ms(250)
        .replay_token_timeout_ms(80)
        .delete_archive_on_start(true);

    let amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();
    let expected_archive_id = amd.archive().archive_id();

    // 1) UDP connect using wildcard :0 response port!
    let udp_ctx = AeronArchiveContext::new()
        .aeron_directory_name(aeron_dir.to_string_lossy().as_ref())
        .control_request_channel(&ctrl_ch)
        .control_request_stream_id(CONTROL_STREAM_ID_DEFAULT)
        .control_response_channel("aeron:udp?endpoint=127.0.0.1:0")
        .control_response_stream_id(20241001);
    let mut udp_client = AeronArchive::connect(udp_ctx).unwrap();
    assert_eq!(udp_client.archive_id(), expected_archive_id);
    assert_eq!(udp_client.get_archive_id().unwrap(), expected_archive_id);

    // Record enough data to span 2 segments so truncate/purge delete non-zero segments.
    let ch = "aeron:ipc?term-length=64k";
    udp_client
        .start_recording(ch, 7001, SourceLocation::Local)
        .unwrap();
    let mut pub_ = udp_client.aeron().add_exclusive_publication(ch, 7001).unwrap();
    let dl = Instant::now() + Duration::from_secs(3);
    while !pub_.is_connected() && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    let payload = vec![0x55u8; 4096];
    let write_dl = Instant::now() + Duration::from_secs(5);
    while pub_.position() < 80_000 {
        assert!(Instant::now() < write_dl, "timed out writing 80KB");
        if pub_.offer(&payload).is_err() {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let final_pos = pub_.position();
    let rec_dl = Instant::now() + Duration::from_secs(5);
    let rec_id = loop {
        let recs = udp_client.list_recordings_for_uri(0, 10, "aeron:ipc", 7001).unwrap();
        if let Some(r) = recs.first() {
            if udp_client.get_recording_position(r.recording_id).unwrap_or(0) >= final_pos {
                break r.recording_id;
            }
        }
        assert!(Instant::now() < rec_dl, "timed out waiting for recording pos");
        std::thread::sleep(Duration::from_millis(5));
    };
    drop(pub_);
    udp_client.stop_recording(ch, 7001).unwrap();
    let stop_dl = Instant::now() + Duration::from_secs(5);
    while udp_client
        .list_recording(rec_id)
        .unwrap()
        .map(|d| d.stop_position)
        .unwrap_or(NULL_POSITION)
        == NULL_POSITION
    {
        assert!(Instant::now() < stop_dl, "timed out waiting for stop_position");
        std::thread::sleep(Duration::from_millis(5));
    }

    // 2) Unpredictable & expiring replay tokens.
    let tok1 = udp_client.get_replay_token(rec_id).unwrap();
    let tok2 = udp_client.get_replay_token(rec_id).unwrap();
    assert!(tok1 > 0 && tok2 > 0);
    assert_ne!(tok2, tok1 + 1, "replay tokens should not be trivially sequential");
    std::thread::sleep(Duration::from_millis(120));
    let expired_params = aeron_archive::ReplayParams {
        position: 0,
        length: 64,
        replay_token: tok1,
        ..Default::default()
    };
    assert!(
        udp_client
            .start_replay_with_params(rec_id, "aeron:ipc", 7099, &expired_params)
            .is_err(),
        "expired replay token must be rejected"
    );

    // 3) Cross-image CloseSession spoofing must NOT terminate client A's session,
    // and raw ControlResponse on truncate/purge carries exact deleted segment count.
    let shared_aeron = Arc::new(
        Aeron::connect(
            ClientContext::new()
                .set_aeron_dir(&aeron_dir)
                .set_client_name("shared-isolation"),
        )
        .unwrap(),
    );
    let client_a_ctx = AeronArchiveContext::new()
        .aeron(Arc::clone(&shared_aeron))
        .aeron_directory_name(aeron_dir.to_string_lossy().as_ref())
        .control_response_channel("aeron:ipc")
        .control_response_stream_id(20241002);
    let mut client_a = AeronArchive::connect(client_a_ctx).unwrap();

    // Another publication tries to send CloseSessionRequest for client_a's control_session_id.
    let mut spoof_pub = shared_aeron
        .add_exclusive_publication(
            "aeron:ipc",
            aeron_archive::codecs::LOCAL_CONTROL_STREAM_ID_DEFAULT,
        )
        .unwrap();
    let spoof_dl = Instant::now() + Duration::from_secs(5);
    while !spoof_pub.is_connected() {
        assert!(Instant::now() < spoof_dl, "timed out waiting for spoof_pub connect");
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut raw_close = Vec::new();
    aeron_archive::codecs::CloseSessionRequest {
        control_session_id: client_a.control_session_id(),
    }
    .encode(&mut raw_close);
    spoof_pub.offer(&raw_close).unwrap();

    // client_a stays alive because spoof_pub is a different session image.
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(client_a.get_archive_id().unwrap(), expected_archive_id);

    // Raw truncate/purge ControlResponse.relevant_id carries deleted segment count.
    let raw_resp_sub = shared_aeron.add_subscription("aeron:ipc", 20241003).unwrap();
    let mut raw_poller = ControlResponsePoller::new(raw_resp_sub);
    let mut raw_proxy = aeron_archive::ArchiveProxy::new(spoof_pub, 2_000_000_000);
    let c_conn = shared_aeron.next_correlation_id();
    raw_proxy.connect(c_conn, "aeron:ipc", 20241003, &[]).unwrap();
    let raw_conn_dl = Instant::now() + Duration::from_secs(5);
    let raw_cs_id = loop {
        raw_poller.poll();
        if let Some(ControlEvent::Response(r)) = raw_poller.pop_event() {
            if r.correlation_id == c_conn {
                assert_eq!(r.code, ControlResponseCode::Ok);
                break r.control_session_id;
            }
        }
        assert!(Instant::now() < raw_conn_dl, "timed out waiting for raw connect");
        std::thread::sleep(Duration::from_millis(2));
    };

    let c_trunc = shared_aeron.next_correlation_id();
    raw_proxy
        .send_recording_position_request(
            TEMPLATE_TRUNCATE_RECORDING_REQUEST,
            rec_id,
            0,
            c_trunc,
            raw_cs_id,
        )
        .unwrap();
    let trunc_dl = Instant::now() + Duration::from_secs(5);
    let trunc_deleted = loop {
        raw_poller.poll();
        if let Some(ControlEvent::Response(r)) = raw_poller.pop_event() {
            if r.correlation_id == c_trunc {
                assert_eq!(r.code, ControlResponseCode::Ok);
                break r.relevant_id;
            }
        }
        assert!(Instant::now() < trunc_dl, "timed out waiting for truncate response");
        std::thread::sleep(Duration::from_millis(2));
    };
    assert!(trunc_deleted >= 2, "expected >=2 segments truncated, got {trunc_deleted}");

    // Check purge returns 0 remaining deleted segments BEFORE sleeping past control_session_timeout_ms.
    let c_purge = shared_aeron.next_correlation_id();
    raw_proxy
        .send_recording_id_request(TEMPLATE_PURGE_RECORDING_REQUEST, rec_id, c_purge, raw_cs_id)
        .unwrap();
    let purge_dl = Instant::now() + Duration::from_secs(5);
    let purge_deleted = loop {
        raw_poller.poll();
        if let Some(ControlEvent::Response(r)) = raw_poller.pop_event() {
            if r.correlation_id == c_purge {
                assert_eq!(r.code, ControlResponseCode::Ok);
                break r.relevant_id;
            }
        }
        assert!(Instant::now() < purge_dl, "timed out waiting for purge response");
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(purge_deleted, 0);

    // 4) LiveArchiveRetentionClient::ensure_connected reconnects after control_session_timeout_ms.
    let mut ret_client = LiveArchiveRetentionClient::connect(
        AeronArchiveContext::new()
            .aeron_directory_name(aeron_dir.to_string_lossy().as_ref())
            .control_request_channel(&ctrl_ch)
            .control_request_stream_id(CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel("aeron:udp?endpoint=127.0.0.1:0")
            .control_response_stream_id(20241004)
            .message_timeout_ns(500_000_000),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(350));
    ret_client.ensure_connected().unwrap();

    client_a.close();
    udp_client.close();
}

#[test]
fn archive_tool_cli_subcommands() {
    let dir = unique_dir("tool-cli");
    let _g = DirGuard(dir.clone());
    let seg_len = 65_536;
    let clock: Arc<dyn EpochClock> = Arc::new(SystemEpochClock);

    // Populate catalog & mark file (stopped mark file -> activity timestamp NULL).
    let mut mf = ArchiveMarkFile::create(
        &dir,
        42,
        64 * 1024,
        10_000,
        Arc::clone(&clock),
        "aeron:udp?endpoint=localhost:8010",
        10,
        "aeron:ipc",
        10,
        "",
        30,
        "/tmp/aeron-none",
    )
    .unwrap();
    mf.signal_ready(clock.time());
    mf.close();
    drop(mf);

    {
        let mut cat = Catalog::open(&dir, 64 * 1024, 1, None, Arc::clone(&clock)).unwrap();
        let id0 = cat
            .add_new_recording(
                0,
                seg_len as i64 * 2,
                1000,
                2000,
                1,
                seg_len as i32,
                seg_len as i32,
                1408,
                10,
                100,
                "aeron:ipc",
                "aeron:ipc",
                "src0",
            )
            .unwrap();
        let id1 = cat
            .add_new_recording(
                seg_len as i64 * 2,
                seg_len as i64 * 3,
                3000,
                4000,
                1,
                seg_len as i32,
                seg_len as i32,
                1408,
                11,
                100,
                "aeron:ipc",
                "aeron:ipc",
                "src1",
            )
            .unwrap();
        write_fake_segment(&dir, id0, 0, seg_len, 2);
        write_fake_segment(&dir, id0, seg_len as i64, seg_len, 2);
        write_fake_segment(&dir, id1, seg_len as i64 * 2, seg_len, 2);
    }

    let bin = env!("CARGO_BIN_EXE_aeron-archive-tool");
    let run_tool = |args: &[&str]| -> String {
        let mut cmd = Command::new(bin);
        cmd.arg(&dir);
        cmd.args(args);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "tool {:?} failed: status={:?} stderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    assert!(run_tool(&["describe-all"]).contains("recordingId=0"));
    assert_eq!(run_tool(&["count-entries"]).trim(), "2");
    assert!(run_tool(&["max-entries"]).trim().parse::<usize>().unwrap() > 0);
    assert_eq!(
        run_tool(&["pid"]).trim().parse::<i64>().unwrap(),
        std::process::id() as i64
    );
    assert!(run_tool(&["errors"]).contains("totalErrors=0"));
    assert!(run_tool(&["verify"]).contains("errors=0"));
    assert!(run_tool(&["dump", "4"]).contains("framesScanned="));

    let upd = run_tool(&["update-channel", "0", "aeron:udp?endpoint=127.0.0.1:40123|alias=x"]);
    assert!(upd.contains("updatedChannel recordingId=0"));
    assert!(run_tool(&["compact"]).contains("compacted reclaimedSlots="));

    let mig = run_tool(&["migrate", "0", "1"]);
    assert!(mig.contains("segments=2"));
    assert!(run_tool(&["truncate", "1", "65536"]).contains("deletedSegments="));
}
