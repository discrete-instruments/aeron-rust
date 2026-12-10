use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_archive::retention::policies::{
    CascadePolicy, DeleteRecordingsAfterPeriodPolicy, DeleteSegmentsAfterPeriodPolicy,
    MatchingRecordingLogPolicy, MatchingStreamsPolicy, RetainEnoughDataForRecoveryPolicy,
    RetainLengthPolicy, RetainMaxOfPolicy, RetainMinOfPolicy, RetentionMode, RetentionTimeUnit,
};
use aeron_archive::retention::recording_log_reader::{
    read_recording_log, resolve_active_recording_log_dir_with_transition_dir,
};
use aeron_archive::retention::regulator::{ArchiveRetentionClient, RecordingDryRunListener};
use aeron_archive::retention::{
    parse_policies_from_args, parse_policies_from_args_with_strategies,
    parse_policies_from_properties_with_strategies, BackupOutcome, BackingUpStrategyRegistry,
    DataRetentionPolicy, DataRetentionRegulator, DataRetentionRegulatorContext, DryRunActionKind,
    EvalContext, RecordingExtentInstruction, RecordingMetadata, SegmentFileBackingUpStrategy,
    SegmentFileBoundary, DEFAULT_CONTROL_RESPONSE_STREAM_ID,
};
use aeron_archive::{
    AeronArchive, AeronArchiveContext, ArchiveContext, ArchivingMediaDriver, SourceLocation,
    NULL_POSITION, NULL_TIMESTAMP,
};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::clock::{cached_epoch_clock_with_initial, CachedEpochClock};
use aeron_common::properties::PropertyStore;
use aeron_driver::Context as DriverContext;

fn unique_dir(name: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("aeron-rust-ret-{name}-{pid}-{n}"));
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

type TestLogRow<'a> = (i64, i64, i64, i64, i64, i32, i32, &'a str);

fn write_test_recording_log(dir: &Path, entries: &[TestLogRow<'_>]) {
    let path = dir.join("recording.log");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    let mut off = 0u64;
    for &(rec_id, term_id, term_base, log_pos, ts, svc_id, entry_type, ep) in entries {
        let ep_bytes = ep.as_bytes();
        let rec_len = ((52 + ep_bytes.len()) + 63) & !63;
        let mut buf = vec![0u8; rec_len];
        buf[0..8].copy_from_slice(&rec_id.to_le_bytes());
        buf[8..16].copy_from_slice(&term_id.to_le_bytes());
        buf[16..24].copy_from_slice(&term_base.to_le_bytes());
        buf[24..32].copy_from_slice(&log_pos.to_le_bytes());
        buf[32..40].copy_from_slice(&ts.to_le_bytes());
        buf[40..44].copy_from_slice(&svc_id.to_le_bytes());
        buf[44..48].copy_from_slice(&entry_type.to_le_bytes());
        buf[48..52].copy_from_slice(&(ep_bytes.len() as i32).to_le_bytes());
        buf[52..52 + ep_bytes.len()].copy_from_slice(ep_bytes);
        aeron_common::mapped_file::write_all_at(&file, &buf, off).unwrap();
        off += rec_len as u64;
    }
}

#[allow(clippy::too_many_arguments)]
fn make_meta(
    rec_id: i64,
    stream_id: i32,
    original_channel: &str,
    start_pos: i64,
    stop_pos: i64,
    start_ts: i64,
    stop_ts: i64,
    seg_times_complete: &[(i64, i64, bool)],
) -> RecordingMetadata {
    let seg_len = 65_536usize;
    let segments = seg_times_complete
        .iter()
        .map(|&(base, mtime, complete)| {
            SegmentFileBoundary::new(rec_id, base, seg_len, mtime, complete)
        })
        .collect();
    RecordingMetadata {
        recording_id: rec_id,
        start_timestamp: start_ts,
        stop_timestamp: stop_ts,
        start_position: start_pos,
        max_recorded_position: stop_pos,
        initial_term_id: 1,
        segment_file_length: seg_len,
        term_buffer_length: seg_len,
        mtu_length: 1408,
        session_id: 42,
        stream_id,
        stripped_channel: original_channel.to_string(),
        original_channel: original_channel.to_string(),
        source_identity: "local".into(),
        segments,
        detached_segments: Vec::new(),
    }
}

#[derive(Default)]
struct MockState {
    recordings: Vec<RecordingMetadata>,
    detached: Vec<(i64, i64)>,
    deleted: Vec<i64>,
    purged: Vec<i64>,
    connected: bool,
    reconnects: usize,
}

struct MockClient {
    state: Arc<Mutex<MockState>>,
    fail_delete_once: AtomicBool,
    simulate_disconnect: Arc<AtomicBool>,
}

impl ArchiveRetentionClient for MockClient {
    fn list_all_metadata(&mut self, _archive_dir: &Path) -> aeron_archive::retention::Result<Vec<RecordingMetadata>> {
        Ok(self.state.lock().unwrap().recordings.clone())
    }

    fn detach_segments(&mut self, recording_id: i64, new_start_position: i64) -> aeron_archive::retention::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.detached.push((recording_id, new_start_position));
        if let Some(m) = st.recordings.iter_mut().find(|r| r.recording_id == recording_id) {
            m.start_position = new_start_position;
            let mut remaining = Vec::with_capacity(m.segments.len());
            for seg in m.segments.drain(..) {
                if seg.segment_base_position < new_start_position {
                    m.detached_segments.push(seg);
                } else {
                    remaining.push(seg);
                }
            }
            m.segments = remaining;
        }
        Ok(())
    }

    fn delete_detached_segments(&mut self, recording_id: i64) -> aeron_archive::retention::Result<i64> {
        if self.fail_delete_once.swap(false, Ordering::AcqRel) {
            return Err(aeron_archive::retention::RetentionError::Archive(
                aeron_archive::ArchiveError::Disconnected,
            ));
        }
        let mut st = self.state.lock().unwrap();
        let count = st
            .recordings
            .iter_mut()
            .find(|r| r.recording_id == recording_id)
            .map(|m| {
                let c = m.detached_segments.len() as i64;
                m.detached_segments.clear();
                c
            })
            .unwrap_or(0);
        st.deleted.push(recording_id);
        Ok(count.max(1))
    }

    fn purge_recording(&mut self, recording_id: i64) -> aeron_archive::retention::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.purged.push(recording_id);
        st.recordings.retain(|r| r.recording_id != recording_id);
        Ok(())
    }

    fn ensure_connected(&mut self) -> aeron_archive::retention::Result<()> {
        let mut st = self.state.lock().unwrap();
        if self.simulate_disconnect.swap(false, Ordering::AcqRel) || !st.connected {
            st.connected = true;
            st.reconnects += 1;
        }
        Ok(())
    }
}

struct ToggleBackupStrategy {
    outcome: Arc<Mutex<BackupOutcome>>,
    disconnect_after: Option<Arc<AtomicBool>>,
    calls: AtomicUsize,
}

impl SegmentFileBackingUpStrategy for ToggleBackupStrategy {
    fn backup_segment(&self, _recording_id: i64, _segment_path: &Path) -> aeron_archive::retention::Result<BackupOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Some(flag) = &self.disconnect_after {
            flag.store(true, Ordering::Release);
        }
        Ok(*self.outcome.lock().unwrap())
    }
}

#[test]
fn retention_01_min_instruction_and_unreadable_recording_log_and_context_propagation() {
    // Spec §10: min keeps `a`'s newStartSegment when `b`'s is None.
    let s1 = SegmentFileBoundary::new(1, 65_536, 65_536, 1_000, true);
    let a = RecordingExtentInstruction::detach_and_delete(Some(s1.clone()), BTreeSet::new());
    let b = RecordingExtentInstruction::detach_and_delete(None, BTreeSet::new());
    let combined = RecordingExtentInstruction::min(&a, &b);
    assert_eq!(combined.new_start_segment, Some(s1));

    // Spec §10: unreadable recording.log claims all data (RetainEnough & MatchingRecordingLog).
    let dir = unique_dir("missing-log");
    let _g = DirGuard(dir.clone());
    let meta = make_meta(
        10,
        100,
        "aeron:ipc",
        0,
        262_144,
        1_000,
        2_000,
        &[(0, 1_000, true), (65_536, 1_500, true)],
    );
    let clock: Arc<CachedEpochClock> = Arc::new(cached_epoch_clock_with_initial(10_000));
    let eval = EvalContext::new(&dir).epoch_clock(clock.clone());

    let recover_pol = RetainEnoughDataForRecoveryPolicy::new(1).cluster_dir(&dir);
    let instr = recover_pol.evaluate(&eval, &meta).unwrap().unwrap();
    assert_eq!(instr, RecordingExtentInstruction::keep_all());

    // Write valid recording.log so MatchingRecordingLogPolicy matches rec_id=10 & propagates EvalContext clock.
    write_test_recording_log(&dir, &[(10, 1, 0, 262_144, 1_000, -1, 0, "")]);
    let inner = Arc::new(DeleteSegmentsAfterPeriodPolicy::new(
        5,
        RetentionTimeUnit::Seconds,
        RetentionMode::NoRetention,
    ));
    let log_pol = MatchingRecordingLogPolicy::new(inner).cluster_dir(&dir);
    // clock is 10_000ms; segments modified at 1_000ms and 1_500ms -> age 9_000ms >= 5_000ms.
    let instr2 = log_pol.evaluate(&eval, &meta).unwrap().unwrap();
    assert_eq!(instr2.delete_segments.len(), 2);

    // Control stream id default matches spec §5.2.
    assert_eq!(DEFAULT_CONTROL_RESPONSE_STREAM_ID, 20240712);
}

#[test]
fn retention_02_policies_modes_cascade_max_partial_segments_and_stop_timestamp() {
    let dir = unique_dir("policies");
    let _g = DirGuard(dir.clone());
    let clock: Arc<CachedEpochClock> = Arc::new(cached_epoch_clock_with_initial(20_000));
    let eval = EvalContext::new(&dir).epoch_clock(clock.clone());

    // Active recording must NOT be purged by DeleteRecordingsAfterPeriodPolicy even if start_ts is old.
    let active_meta = make_meta(
        1,
        1,
        "aeron:ipc?alias=foo",
        0,
        NULL_POSITION,
        1_000,
        NULL_TIMESTAMP,
        &[(0, 1_000, true), (65_536, 1_000, false)], // segment 1 is incomplete (partial)!
    );
    assert_eq!(active_meta.max_recorded_position, NULL_POSITION);

    let del_rec = DeleteRecordingsAfterPeriodPolicy::new(5, RetentionTimeUnit::Seconds);
    assert_eq!(del_rec.evaluate(&eval, &active_meta).unwrap(), None);

    // DeleteSegmentsAfterPeriodPolicy: partial expired segment is NOT deleted.
    let del_seg_no = DeleteSegmentsAfterPeriodPolicy::new(
        5,
        RetentionTimeUnit::Seconds,
        RetentionMode::NoRetention,
    );
    let instr_no = del_seg_no.evaluate(&eval, &active_meta).unwrap().unwrap();
    assert_eq!(instr_no.delete_segments.len(), 1);
    assert_eq!(
        instr_no.delete_segments.iter().next().unwrap().segment_base_position,
        0
    );

    // RetentionMode::RetentionUntilDeletion covers recording even when NO segments are expired.
    let fresh_meta = make_meta(
        2,
        1,
        "aeron:ipc",
        0,
        131_072,
        18_000,
        19_000,
        &[(0, 19_000, true), (65_536, 19_000, true)],
    );
    assert!(del_seg_no.evaluate(&eval, &fresh_meta).unwrap().is_none());
    let del_seg_ret = DeleteSegmentsAfterPeriodPolicy::new(
        5,
        RetentionTimeUnit::Seconds,
        RetentionMode::RetentionUntilDeletion,
    );
    let instr_ret = del_seg_ret.evaluate(&eval, &fresh_meta).unwrap().unwrap();
    assert!(instr_ret.delete_segments.is_empty());

    // RetainMaxOfPolicy keeps the union (keeps earlier segment when sibling retains more).
    let stopped_meta = make_meta(
        3,
        1,
        "aeron:ipc",
        0,
        262_144,
        1_000,
        10_000,
        &[
            (0, 1_000, true),
            (65_536, 2_000, true),
            (131_072, 19_000, true),
            (196_608, 19_500, true),
        ],
    );
    let max_pol = RetainMaxOfPolicy::new(vec![
        Arc::new(RetainLengthPolicy::new(65_536)),  // keeps >= 196_608
        Arc::new(RetainLengthPolicy::new(196_608)), // keeps >= 65_536
    ]);
    let max_instr = max_pol.evaluate(&eval, &stopped_meta).unwrap().unwrap();
    assert_eq!(
        max_instr.new_start_segment.as_ref().map(|s| s.segment_base_position),
        Some(65_536)
    );
    assert_eq!(max_instr.delete_segments.len(), 1);

    let min_pol = RetainMinOfPolicy::new(vec![
        Arc::new(RetainLengthPolicy::new(65_536)),
        Arc::new(RetainLengthPolicy::new(196_608)),
    ]);
    let min_instr = min_pol.evaluate(&eval, &stopped_meta).unwrap().unwrap();
    assert_eq!(
        min_instr.new_start_segment.as_ref().map(|s| s.segment_base_position),
        Some(196_608)
    );

    // CascadePolicy picks first covering child (DeleteRecordingsAfterPeriod applies for old stopped recording).
    let cascade = CascadePolicy::new(vec![
        Arc::new(DeleteRecordingsAfterPeriodPolicy::new(5, RetentionTimeUnit::Seconds)),
        Arc::new(RetainLengthPolicy::new(65_536)),
    ]);
    let cas_instr = cascade.evaluate(&eval, &stopped_meta).unwrap().unwrap();
    assert!(cas_instr.purge);
    // And for fresh recording where DeleteRecordingsAfterPeriod returns None, Cascade falls through to RetainLength.
    let cas_fresh = cascade.evaluate(&eval, &fresh_meta).unwrap().unwrap();
    assert!(!cas_fresh.purge);

    // MatchingStreamsPolicy returns None on non-matching channel.
    let match_pol =
        MatchingStreamsPolicy::new(Some(r"alias=foo(\||$)"), Some(1), Arc::new(RetainLengthPolicy::new(65_536))).unwrap();
    assert!(match_pol.evaluate(&eval, &active_meta).unwrap().is_some());
    assert!(match_pol.evaluate(&eval, &fresh_meta).unwrap().is_none());
}

#[test]
fn retention_03_backup_blocking_long_backup_reconnect_dry_run_and_retry() {
    let dir = unique_dir("regulator");
    let _g = DirGuard(dir.clone());

    let meta = make_meta(
        1,
        1,
        "aeron:ipc",
        0,
        131_072,
        1_000,
        2_000,
        &[(0, 1_000, true), (65_536, 19_000, true)],
    );
    let state = Arc::new(Mutex::new(MockState {
        recordings: vec![meta],
        connected: true,
        ..Default::default()
    }));
    let outcome = Arc::new(Mutex::new(BackupOutcome::Pending));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let strategy = Arc::new(ToggleBackupStrategy {
        outcome: outcome.clone(),
        disconnect_after: Some(disconnect_flag.clone()),
        calls: AtomicUsize::new(0),
    });

    let root = Arc::new(RetainLengthPolicy::new(65_536));
    let mut ctx = DataRetentionRegulatorContext::new(&dir, root.clone())
        .backing_up_strategy(strategy.clone())
        .dry_run(true);

    // Dry-run mutates nothing and records action.
    let client_dry = Box::new(MockClient {
        state: state.clone(),
        fail_delete_once: AtomicBool::new(false),
        simulate_disconnect: disconnect_flag.clone(),
    });
    let mut reg_dry = DataRetentionRegulator::with_client(ctx.clone(), client_dry);
    let mut dry_listener = RecordingDryRunListener::default();
    assert!(reg_dry.execute_dry_run(&mut dry_listener).unwrap());
    assert!(!dry_listener.actions.is_empty());
    assert!(state.lock().unwrap().detached.is_empty());
    assert!(state.lock().unwrap().deleted.is_empty());

    // Real execution with Pending backup: blocks deletion, returns false.
    ctx.dry_run = false;
    let client_real = Box::new(MockClient {
        state: state.clone(),
        fail_delete_once: AtomicBool::new(false),
        simulate_disconnect: disconnect_flag.clone(),
    });
    let mut reg = DataRetentionRegulator::with_client(ctx, client_real);
    assert!(!reg.execute().unwrap());
    assert!(state.lock().unwrap().deleted.is_empty());
    assert!(strategy.calls.load(Ordering::Relaxed) >= 1);

    // Flip backup outcome to Done (still triggers >8min disconnect simulation during backup) ->
    // ensure_connected reconnects cleanly and deletes detached segments on retry!
    *outcome.lock().unwrap() = BackupOutcome::Done;
    assert!(reg.execute().unwrap());
    {
        let st = state.lock().unwrap();
        assert!(st.reconnects >= 1);
        assert_eq!(st.detached, vec![(1, 65_536)]);
        assert_eq!(st.deleted, vec![1]);
    }
}

#[test]
fn retention_04_cli_properties_precedence_retry_and_transition_dir_selection() {
    let dir = unique_dir("cli-props");
    let _g = DirGuard(dir.clone());
    let f1 = dir.join("a.properties");
    let f2 = dir.join("b.properties");

    std::fs::write(
        &f1,
        "aeron.archive.dir=/tmp/first\n\
         aeron.data.retention.root.policy=root\n\
         aeron.data.retention.execute.timeout=50ms\n\
         aeron.data.retention.execute.retry.period=10ms\n\
         aeron.data.retention.policies.root.class=MatchingStreamsPolicy\n\
         aeron.data.retention.policies.root.original.channel.fragment=alias\\=foo(\\\\||$)\n\
         aeron.data.retention.policies.root.stream.id=7\n\
         aeron.data.retention.policies.root.inner.policy=len\n\
         aeron.data.retention.policies.len.class=RetainLengthPolicy\n\
         aeron.data.retention.policies.len.length=1m\n",
    )
    .unwrap();
    std::fs::write(&f2, "aeron.archive.dir=/tmp/second\n").unwrap();

    let cfg = parse_policies_from_args([
        "-Daeron.archive.dir=/tmp/sysprop",
        f1.to_str().unwrap(),
        f2.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(cfg.archive_dir, PathBuf::from("/tmp/sysprop"));
    assert_eq!(cfg.execute_timeout_ns, 50_000_000);
    assert_eq!(cfg.execute_retry_period_ns, 10_000_000);

    // Verify later file beats earlier file when -D absent.
    let mut store = PropertyStore::new();
    store.load_file(&f1).unwrap();
    store.load_file(&f2).unwrap();
    assert_eq!(
        store.get("aeron.archive.dir").as_deref(),
        Some("/tmp/second")
    );

    // Verify retry timer honors execute.timeout & retry.period and succeeds once mock failure clears.
    let state = Arc::new(Mutex::new(MockState {
        recordings: vec![make_meta(
            1,
            7,
            "aeron:udp?endpoint=localhost:40123|alias=foo",
            0,
            2 * 1024 * 1024,
            1_000,
            2_000,
            &[(0, 1_000, true), (1024 * 1024, 2_000, true)],
        )],
        connected: true,
        ..Default::default()
    }));
    let client = Box::new(MockClient {
        state: state.clone(),
        fail_delete_once: AtomicBool::new(true),
        simulate_disconnect: Arc::new(AtomicBool::new(false)),
    });
    let mut reg = DataRetentionRegulator::with_client(cfg.context, client);
    assert!(reg.execute_with_retry().unwrap());
    assert_eq!(state.lock().unwrap().deleted, vec![1]);

    // Verify TransitionModule state selection (STANDBY vs CONSENSUS) & bare ClusterStandby.
    let cons_dir = dir.join("consensus");
    let stby_dir = dir.join("standby");
    std::fs::create_dir_all(&cons_dir).unwrap();
    std::fs::create_dir_all(&stby_dir).unwrap();
    std::fs::write(stby_dir.join("transition-state"), "STANDBY").unwrap();
    write_test_recording_log(&cons_dir, &[(100, 1, 0, 1000, 10, 0, 1, "")]);
    write_test_recording_log(&stby_dir, &[(200, 1, 0, 2000, 20, -1, 1, "")]);

    let pol = RetainEnoughDataForRecoveryPolicy::new(1)
        .cluster_dir(&cons_dir)
        .standby_dir(&stby_dir)
        .cluster_id(0);
    let eval = EvalContext::new(&dir);
    let rec200 = make_meta(200, 1, "aeron:ipc", 0, 2000, 10, 20, &[]);
    // In STANDBY mode, standby dir (recording 200) is active snapshot, so kept.
    assert_eq!(
        pol.evaluate(&eval, &rec200).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );
    // Flip to CONSENSUS -> consensus dir recording 100 is active snapshot, 200 is not in consensus log.
    std::fs::write(stby_dir.join("transition-state"), "CONSENSUS").unwrap();
    let rec100 = make_meta(100, 1, "aeron:ipc", 0, 1000, 10, 20, &[]);
    assert_eq!(
        pol.evaluate(&eval, &rec100).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );

    // Bare ClusterStandby with cluster.dir set to standby dir.
    let bare_pol = RetainEnoughDataForRecoveryPolicy::new(1).cluster_dir(&stby_dir);
    assert_eq!(
        bare_pol.evaluate(&eval, &rec200).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );
}

#[test]
fn retention_05_live_archive_detach_delete_multi_segment() {
    let dir = unique_dir("live");
    let _g = DirGuard(dir.clone());
    let aeron_dir = dir.join("driver");
    let archive_dir = dir.join("archive");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);

    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&archive_dir)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .delete_archive_on_start(true)
        .segment_file_length(65_536);

    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir)).unwrap();
    let mut archive = AeronArchive::connect(
        AeronArchiveContext::new()
            .aeron_directory_name(aeron_dir.to_string_lossy().as_ref())
            .control_request_channel("aeron:ipc")
            .control_request_stream_id(aeron_archive::codecs::LOCAL_CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel("aeron:ipc")
            .control_response_stream_id(20240710),
    )
    .unwrap();

    let ch = "aeron:ipc?term-length=64k";
    archive
        .start_recording(ch, 5001, SourceLocation::Local)
        .unwrap();
    let mut pub_ = aeron.add_exclusive_publication(ch, 5001).unwrap();
    let dl = Instant::now() + Duration::from_secs(3);
    while !pub_.is_connected() && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }

    let payload = vec![0xABu8; 4096];
    let mut sent = 0usize;
    while sent < 38 || pub_.position() < 150_000 {
        if pub_.offer(&payload).is_ok() {
            sent += 1;
        } else {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let final_pos = pub_.position();

    let rec_dl = Instant::now() + Duration::from_secs(5);
    let rec_id = loop {
        let recs = archive
            .list_recordings_for_uri(0, 10, "aeron:ipc", 5001)
            .unwrap();
        if let Some(r) = recs.first() {
            if archive.get_recording_position(r.recording_id).unwrap_or(0) >= final_pos {
                break r.recording_id;
            }
        }
        assert!(Instant::now() < rec_dl, "timed out waiting for recording");
        std::thread::sleep(Duration::from_millis(5));
    };
    drop(pub_);
    archive.stop_recording(ch, 5001).unwrap();
    let stop_dl = Instant::now() + Duration::from_secs(5);
    while archive
        .list_recordings(rec_id, 1)
        .unwrap()
        .first()
        .map(|d| d.stop_position)
        .unwrap_or(NULL_POSITION)
        == NULL_POSITION
    {
        assert!(Instant::now() < stop_dl, "timed out waiting for stop_position");
        std::thread::sleep(Duration::from_millis(5));
    }
    archive.close();

    // Run DataRetentionRegulator using archive-mark.dat discovery + DEFAULT_CONTROL_RESPONSE_STREAM_ID (20240712)!
    let segs_before = aeron_archive::list_segment_files(&archive_dir, rec_id).unwrap();
    assert!(segs_before.len() >= 3, "expected >=3 segments, got {}", segs_before.len());

    let ctx = DataRetentionRegulatorContext::new(
        &archive_dir,
        Arc::new(RetainLengthPolicy::new(65_536)),
    );
    let mut reg = DataRetentionRegulator::new(ctx).unwrap();
    assert!(reg.execute().unwrap());

    let segs_after = aeron_archive::list_segment_files(&archive_dir, rec_id).unwrap();
    assert!(
        segs_after.len() < segs_before.len(),
        "expected regulator to delete early segments: before={} after={}",
        segs_before.len(),
        segs_after.len()
    );

    // Check max_recorded_position and timestamps from Catalog directly.
    let cat = aeron_archive::Catalog::open_read_only(&archive_dir).unwrap();
    let desc = cat.recording_descriptor(rec_id).unwrap().unwrap();
    let md = RecordingMetadata::from_descriptor(&desc, &archive_dir).unwrap();
    assert_eq!(md.max_recorded_position, desc.stop_position);
    assert!(md.start_timestamp > 0);
    assert!(md.stop_timestamp >= md.start_timestamp);
}

#[test]
fn retention_06_hardening_regressions() {
    let dir = unique_dir("retention-hardening");
    let _g = DirGuard(dir.clone());

    // Pre-detached segments are backed up and deleted even when active segments need no further detach.
    let mut pre_detached = make_meta(
        10,
        1,
        "aeron:ipc",
        65_536,
        131_072,
        1_000,
        2_000,
        &[(65_536, 2_000, true)],
    );
    pre_detached
        .detached_segments
        .push(SegmentFileBoundary::new(10, 0, 65_536, 1_000, true));

    let backed_up = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
    struct RecordingBackup(Arc<Mutex<Vec<PathBuf>>>);
    impl SegmentFileBackingUpStrategy for RecordingBackup {
        fn backup_segment(
            &self,
            _recording_id: i64,
            segment_path: &Path,
        ) -> aeron_archive::retention::Result<BackupOutcome> {
            self.0.lock().unwrap().push(segment_path.to_path_buf());
            Ok(BackupOutcome::Done)
        }
    }
    let state = Arc::new(Mutex::new(MockState {
        recordings: vec![pre_detached],
        connected: true,
        ..Default::default()
    }));
    let client = Box::new(MockClient {
        state: state.clone(),
        fail_delete_once: AtomicBool::new(true),
        simulate_disconnect: Arc::new(AtomicBool::new(false)),
    });
    let ctx = DataRetentionRegulatorContext::new(&dir, Arc::new(RetainLengthPolicy::new(65_536)))
        .backing_up_strategy(Arc::new(RecordingBackup(backed_up.clone())));
    let mut reg = DataRetentionRegulator::with_client(ctx, client);
    assert!(!reg.execute().unwrap());
    assert_eq!(reg.last_failures().len(), 1);
    assert_eq!(reg.last_failures()[0].operation, "delete_detached_segments");
    assert!(!backed_up.lock().unwrap().is_empty());
    assert!(reg.execute().unwrap());
    assert_eq!(state.lock().unwrap().deleted, vec![10]);
    assert!(state.lock().unwrap().recordings[0].detached_segments.is_empty());

    // Remote standby snapshot ID collision avoidance, pooled snapshot_count, empty endpoint rejection.
    let rec_log_dir = dir.join("cluster-standby");
    std::fs::create_dir_all(&rec_log_dir).unwrap();
    write_test_recording_log(
        &rec_log_dir,
        &[
            // Local snapshot rec_id=50 (term 1, pos 1000)
            (50, 1, 0, 1000, 100, -1, 1, ""),
            // Remote standby snapshot colliding on rec_id=77 (superseded) & rec_id=51 (newer)
            (77, 0, 0, 500, 50, -1, 2, "remote-node:8010"),
            (51, 2, 0, 2000, 200, -1, 2, "remote-node:8010"),
            // Partially invalidated local snapshot at (term 3, pos 3000): service 0 is invalid!
            (88, 3, 0, 3000, 300, 0, 1 | (1i32 << 31), ""),
            (89, 3, 0, 3000, 300, -1, 1, ""),
            // Latest valid TERM (rec_id=77, happens to collide numerically with superseded remote standby!)
            (77, 1, 0, 1500, 150, -1, 0, ""),
        ],
    );
    let rec_pol = RetainEnoughDataForRecoveryPolicy::new(1)
        .include_standby_snapshots(true)
        .cluster_dir(&rec_log_dir);
    let eval_c2 = EvalContext::new(&dir).local_archive_endpoint("local-node:8010");
    // Remote standby rec_id=77 must NOT purge unrelated local recording 77 (which is latest TERM)!
    let m77 = make_meta(77, 1, "aeron:ipc", 0, 1500, 100, 150, &[]);
    assert_eq!(
        rec_pol.evaluate(&eval_c2, &m77).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );
    // Pooled snapshot_count=1 + latest local snapshot protection still keeps rec 50!
    let m50 = make_meta(50, 1, "aeron:ipc", 0, 1000, 100, 150, &[]);
    assert_eq!(
        rec_pol.evaluate(&eval_c2, &m50).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );
    // Partially invalidated rec 89 is kept rather than falsely displacing earlier complete snapshots.
    let m89 = make_meta(89, 1, "aeron:ipc", 0, 1000, 100, 150, &[]);
    assert_eq!(
        rec_pol.evaluate(&eval_c2, &m89).unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );

    let bad_ep_dir = dir.join("bad-ep");
    std::fs::create_dir_all(&bad_ep_dir).unwrap();
    write_test_recording_log(&bad_ep_dir, &[(1, 0, 0, 100, 10, -1, 2, "   ")]);
    assert!(read_recording_log(&bad_ep_dir).is_err());

    // DeleteSegmentsAfterPeriodPolicy(NoRetention) with all complete segments expired inside RetainMaxOfPolicy.
    let expired_meta = make_meta(
        20,
        1,
        "aeron:ipc",
        0,
        131_072,
        1_000,
        2_000,
        &[(0, 1_000, true), (65_536, 1_500, true)],
    );
    let clock = Arc::new(cached_epoch_clock_with_initial(50_000));
    let eval_c3 = EvalContext::new(&dir).epoch_clock(clock);
    let max_no_veto = RetainMaxOfPolicy::new(vec![
        Arc::new(DeleteSegmentsAfterPeriodPolicy::new(
            5,
            RetentionTimeUnit::Seconds,
            RetentionMode::NoRetention,
        )),
        Arc::new(RetainLengthPolicy::new(65_536)),
    ]);
    let combined = max_no_veto.evaluate(&eval_c3, &expired_meta).unwrap().unwrap();
    assert_eq!(
        combined.new_start_segment.as_ref().map(|s| s.segment_base_position),
        Some(65_536)
    );
    assert_eq!(combined.delete_segments.len(), 1);

    // Configured dry_run_listener invoked by execute() when dry_run = true.
    let shared_listener = Arc::new(Mutex::new(RecordingDryRunListener::default()));
    let dry_state = Arc::new(Mutex::new(MockState {
        recordings: vec![make_meta(
            30,
            1,
            "aeron:ipc",
            0,
            131_072,
            1_000,
            2_000,
            &[(0, 1_000, true), (65_536, 2_000, true)],
        )],
        connected: false,
        ..Default::default()
    }));
    let dry_client = Box::new(MockClient {
        state: dry_state.clone(),
        fail_delete_once: AtomicBool::new(false),
        simulate_disconnect: Arc::new(AtomicBool::new(false)),
    });
    let dry_ctx = DataRetentionRegulatorContext::new(&dir, Arc::new(RetainLengthPolicy::new(65_536)))
        .dry_run(true)
        .dry_run_listener(shared_listener.clone());
    let mut dry_reg = DataRetentionRegulator::with_client(dry_ctx, dry_client);
    assert!(dry_reg.execute().unwrap());
    assert!(shared_listener
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|a| a.kind == DryRunActionKind::DetachSegments && a.recording_id == 30));
    // Active recording purge inside dry_run_listener records failure and skips PurgeRecording.
    dry_state.lock().unwrap().recordings = vec![make_meta(
        31,
        1,
        "aeron:ipc",
        0,
        NULL_POSITION,
        1_000,
        NULL_TIMESTAMP,
        &[(0, 1_000, false)],
    )];
    struct AlwaysPurge;
    impl DataRetentionPolicy for AlwaysPurge {
        fn evaluate(
            &self,
            _ctx: &EvalContext,
            _meta: &RecordingMetadata,
        ) -> aeron_archive::retention::Result<Option<RecordingExtentInstruction>> {
            Ok(Some(RecordingExtentInstruction::purge_recording()))
        }
    }
    let listener2 = Arc::new(Mutex::new(RecordingDryRunListener::default()));
    let dry_ctx2 = DataRetentionRegulatorContext::new(&dir, Arc::new(AlwaysPurge))
        .dry_run(true)
        .dry_run_listener(listener2.clone());
    let mut dry_reg2 = DataRetentionRegulator::with_client(
        dry_ctx2,
        Box::new(MockClient {
            state: dry_state,
            fail_delete_once: AtomicBool::new(false),
            simulate_disconnect: Arc::new(AtomicBool::new(false)),
        }),
    );
    assert!(!dry_reg2.execute().unwrap());
    assert!(listener2.lock().unwrap().actions.is_empty());
    assert_eq!(dry_reg2.last_failures()[0].operation, "purge_recording");

    // Fail closed on INIT, CLOSED, unknown marker, and NULL cluster_id.
    let cdir = dir.join("cdir");
    let sdir = dir.join("sdir");
    let tdir = dir.join("tdir");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::create_dir_all(&sdir).unwrap();
    std::fs::create_dir_all(&tdir).unwrap();
    assert_eq!(
        resolve_active_recording_log_dir_with_transition_dir(
            Some(&cdir),
            Some(&sdir),
            Some(&tdir),
            None,
            aeron_common::NULL_VALUE
        ),
        None
    );
    for st in ["INIT", "CLOSED", "GARBAGE"] {
        std::fs::write(tdir.join("transition-state"), st).unwrap();
        assert_eq!(
            resolve_active_recording_log_dir_with_transition_dir(
                Some(&cdir),
                Some(&sdir),
                Some(&tdir),
                None,
                0
            ),
            None,
            "state {st} must fail closed"
        );
    }

    // Registry, CLI non-.properties & unknown flag, SegmentFileBoundary Eq, sub-ms ceiling, min(purge),
    // empty MatchingStreamsPolicy, negative period, and readable 0-byte recording.log.
    let empty_log = dir.join("empty-log");
    std::fs::create_dir_all(&empty_log).unwrap();
    std::fs::write(empty_log.join("recording.log"), b"").unwrap();
    assert_eq!(
        RetainEnoughDataForRecoveryPolicy::new(1)
            .cluster_dir(&empty_log)
            .evaluate(&EvalContext::new(&dir), &m77)
            .unwrap(),
        Some(RecordingExtentInstruction::keep_all())
    );

    let cfg_file = dir.join("custom.cfg");
    std::fs::write(
        &cfg_file,
        "aeron.archive.dir=/tmp/arch\n\
         aeron.data.retention.root.policy=len\n\
         aeron.data.retention.backing.up.strategy=com.acme.CustomBackup\n\
         aeron.cluster.backup.interval=2s\n\
         aeron.data.retention.policies.len.class=RetainLengthPolicy\n\
         aeron.data.retention.policies.len.length=64k\n",
    )
    .unwrap();
    let mut reg_map = BackingUpStrategyRegistry::new();
    reg_map.register(
        "com.acme.CustomBackup",
        Arc::new(|| Ok(Arc::new(aeron_archive::retention::NoOpBackingUpStrategy))),
    );
    let configured =
        parse_policies_from_args_with_strategies([cfg_file.to_str().unwrap()], &reg_map).unwrap();
    assert!(configured.backing_up_strategy.is_some());
    assert_eq!(configured.backup_interval_ns, 2_000_000_000);
    assert!(parse_policies_from_args(["--bogus-flag", cfg_file.to_str().unwrap()]).is_err());

    let mut bad_cid = PropertyStore::new();
    bad_cid.set_override("aeron.archive.dir", "/tmp/arch");
    bad_cid.set_override("aeron.data.retention.root.policy", "rec");
    bad_cid.set_override(
        "aeron.data.retention.policies.rec.class",
        "RetainEnoughDataForRecoveryPolicy",
    );
    bad_cid.set_override("aeron.cluster.id", "not-an-int");
    assert!(parse_policies_from_properties_with_strategies(&bad_cid, &reg_map).is_err());

    assert!(MatchingStreamsPolicy::new(None, None, Arc::new(RetainLengthPolicy::new(64))).is_err());
    assert!(RetainLengthPolicy::try_new(-1).is_err());
    assert_eq!(RetentionTimeUnit::Nanoseconds.to_millis(1), 1);
    assert_eq!(RetentionTimeUnit::Microseconds.to_millis(1), 1);
    assert_eq!(
        RecordingExtentInstruction::min(
            &RecordingExtentInstruction::keep_all(),
            &RecordingExtentInstruction::purge_recording(),
        ),
        RecordingExtentInstruction::purge_recording()
    );
    assert_eq!(
        SegmentFileBoundary::new(1, 0, 65_536, 100, true),
        SegmentFileBoundary::new(1, 0, 131_072, 999, false)
    );
}
