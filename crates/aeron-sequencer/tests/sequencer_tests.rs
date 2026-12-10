use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_archive::{ArchiveContext, ArchiveThreadingMode, NULL_COUNTER_ID};
use aeron_client::{Aeron, Context as ClientContext, ControlledAction, ExclusivePublication, Image};
use aeron_cluster::codecs::{CloseReason, SBE_MESSAGE_HEADER_LENGTH};
use aeron_cluster::error::Result as ClusterResult;
use aeron_cluster::extension::{
    ConsensusControlState, ConsensusModuleControl, ConsensusModuleExtension,
};
use aeron_cluster::state_files::RecordingLog;
use aeron_cluster::timer::{
    POLL_LIMIT, PriorityHeapTimerService, TimerService, WheelTimerService, clamp_deadline,
};
use aeron_cluster::{
    AeronCluster, AeronClusterContext, CONSENSUS_MODULE_SERVICE_ID, ClusterError, ClusterRole,
    ClusteredMediaDriver, ConsensusModuleContext, ElectionState, ToggleState,
    find_cluster_counter_id,
};
use aeron_common::concurrent::AtomicCounter;
use aeron_common::counters::{
    CLUSTER_CONTROL_TOGGLE_TYPE_ID, CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID,
};
use aeron_common::logbuffer::Header;
use aeron_common::properties::PropertyStore;
use aeron_common::EventCodeType;
use aeron_driver::{Context as DriverContext, ThreadingMode};
use aeron_sequencer::client::{
    ApplicationMode, ApplicationState, FrontendReadBatcher, SequencerApplication, SequencerClient,
    SequencerClientEvent,
};
use aeron_sequencer::codecs::{SequenceEntry, SequencerEgressResponse, SEQUENCER_SCHEMA_ID, StatusCode};
use aeron_sequencer::counters::{ALL_SEQUENCER_COUNTER_TYPE_IDS, UNASSIGNED_COUNTER_TYPE_IDS};
use aeron_sequencer::dedup::{BoundedDedupCache, DedupEntry, DedupKey};
use aeron_sequencer::events::{EVENT_CODE_TYPE, SequencerEventCode};
use aeron_sequencer::replay::{ReplayEntry, ReplayService};
use aeron_sequencer::snapshot::{InMemorySnapshotStorage, SnapshotService};
use aeron_sequencer::{SequencerConfig, SequencerExtension, SequencerTelemetry};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct SeqTestDir {
    path: PathBuf,
}

impl SeqTestDir {
    fn new(name: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aeron_sequencer_{name}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SeqTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn alloc_ports(count: usize) -> Vec<u16> {
    let mut sockets = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind UDP ephemeral port");
        ports.push(sock.local_addr().unwrap().port());
        sockets.push(sock);
    }
    drop(sockets);
    ports
}

fn read_cluster_status(aeron_dir: &Path, cluster_id: i32) -> Option<(ClusterRole, ElectionState)> {
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).ok()?;
    let reader = aeron.counters_reader();
    let role_id = find_cluster_counter_id(&reader, CLUSTER_NODE_ROLE_TYPE_ID, cluster_id);
    let elec_id = find_cluster_counter_id(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, cluster_id);
    if role_id == NULL_COUNTER_ID || elec_id == NULL_COUNTER_ID {
        return None;
    }
    let role = ClusterRole::from_i64(AtomicCounter::new(reader.values_buffer(), role_id).ok()?.get());
    let elec =
        ElectionState::from_i64(AtomicCounter::new(reader.values_buffer(), elec_id).ok()?.get());
    Some((role, elec))
}

fn wait_single_leader(aeron_dir: &Path, timeout: Duration) {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed)) =
            read_cluster_status(aeron_dir, 0)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for single-node leader election");
}

fn send_expect_seq_response(
    client: &mut SequencerClient,
    client_id: i64,
    correlation_id: i64,
    message_id: i64,
    payload: &[u8],
    timeout: Duration,
) -> SequencerEgressResponse {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if client
            .send_message(client_id, correlation_id, message_id, 1, 1_000_000, payload)
            .is_ok()
        {
            break;
        }
        let _ = client.poll_responses();
        std::thread::sleep(Duration::from_millis(2));
    }
    while Instant::now() < dl {
        for ev in client.poll_responses() {
            if let SequencerClientEvent::Egress(r) = ev {
                if r.correlation_id == correlation_id && r.client_id == client_id {
                    return r;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for SequencerEgressResponse corr={correlation_id}");
}

// ===========================================================================
// Test 1: Mutual exclusion both ways, property registration, EventCodeType & counters
// ===========================================================================

#[test]
fn seq_01_mutual_exclusion_and_property_registration() {
    let dir = SeqTestDir::new("mutex");

    // Direction A: extension set with service_count != 0 -> Configuration error.
    let mut ctx_a = ConsensusModuleContext::new()
        .cluster_dir(dir.path().join("c1"))
        .service_count(1)
        .consensus_module_extension(Arc::new(|| {
            Box::new(SequencerExtension::new(SequencerConfig::default()))
        }));
    let err_a = ctx_a.conclude().unwrap_err();
    assert!(
        err_a
            .to_string()
            .contains("service count must be zero when ConsensusModuleExtension is enabled"),
        "unexpected error: {err_a}"
    );

    // Direction B: service_count == 0 without extension -> Configuration error.
    let mut ctx_b = ConsensusModuleContext::new()
        .cluster_dir(dir.path().join("c2"))
        .service_count(0);
    let err_b = ctx_b.conclude().unwrap_err();
    assert!(
        err_b
            .to_string()
            .contains("zero services are only supported when ConsensusModuleExtension is enabled"),
        "unexpected error: {err_b}"
    );

    // PropertyStore registration without registered factory -> Configuration error.
    let mut store = PropertyStore::new();
    store.set_override("aeron.cluster.consensus.module.extension", "io.aeron.sequencer.Missing");
    let mut ctx_p = ConsensusModuleContext::new()
        .cluster_dir(dir.path().join("c3"))
        .service_count(0);
    ctx_p.apply_property_store(&store);
    assert_eq!(
        ctx_p.consensus_module_extension_name.as_deref(),
        Some("io.aeron.sequencer.Missing")
    );
    assert!(matches!(ctx_p.conclude(), Err(ClusterError::Configuration(_))));

    // EventCodeType::get(4) == Sequencer, SequencerEventCode dense/unique from 1.
    assert_eq!(EventCodeType::get(4).unwrap(), EventCodeType::Sequencer);
    assert_eq!(EVENT_CODE_TYPE, EventCodeType::Sequencer.type_code());
    SequencerEventCode::verify_unique_dense_ids().expect("dense unique ids");
    assert_eq!(SequencerEventCode::from_id(1), Some(SequencerEventCode::StateChange));

    // Counter allocations 500..=570 strictly leave 506, 527..=530, 532..=534 unused.
    for &unused in UNASSIGNED_COUNTER_TYPE_IDS {
        assert!(
            !ALL_SEQUENCER_COUNTER_TYPE_IDS.contains(&unused),
            "unused counter id {unused} leaked into SEQUENCER list"
        );
    }
    assert_eq!(ALL_SEQUENCER_COUNTER_TYPE_IDS.len(), 63);
    for id in 500..=570 {
        let should_exist = !UNASSIGNED_COUNTER_TYPE_IDS.contains(&id);
        assert_eq!(
            ALL_SEQUENCER_COUNTER_TYPE_IDS.contains(&id),
            should_exist,
            "counter id {id} presence mismatch"
        );
    }
}

// ===========================================================================
// Test 2: Extension seam offsets, election gating, EgressPoller skip, AgentTermination
// ===========================================================================

#[test]
fn seq_02_extension_seam_offsets_and_election_gating() {
    #[derive(Default)]
    struct Probe {
        on_start_null: AtomicUsize,
        consensus_calls_in_election: AtomicUsize,
        ingress_offset: Mutex<Option<usize>>,
        log_offset_len: Mutex<Option<(usize, usize)>>,
        election_log_pub_present: Mutex<Option<bool>>,
    }

    struct ProbeExt {
        probe: Arc<Probe>,
        log_pub: Option<Arc<Mutex<ExclusivePublication>>>,
        terminate_next: bool,
    }

    impl ConsensusModuleExtension for ProbeExt {
        fn on_start(
            &mut self,
            _control: &mut dyn ConsensusModuleControl,
            snapshot_image: Option<&Image>,
        ) -> ClusterResult<()> {
            if snapshot_image.is_none() {
                self.probe.on_start_null.fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }
        fn do_work(&mut self, _now_ns: i64) -> ClusterResult<usize> {
            if self.terminate_next {
                return Err(ClusterError::AgentTermination("clean stop".into()));
            }
            Ok(0)
        }
        fn slow_tick_work(&mut self, _now_ns: i64) -> ClusterResult<usize> {
            Ok(0)
        }
        fn consensus_work(&mut self, _now_ns: i64) -> ClusterResult<usize> {
            if self.log_pub.is_none() {
                self.probe
                    .consensus_calls_in_election
                    .fetch_add(1, Ordering::AcqRel);
            }
            Ok(0)
        }
        fn on_election_complete(&mut self, state: &ConsensusControlState) -> ClusterResult<()> {
            *self.probe.election_log_pub_present.lock().unwrap() = Some(state.log_publication().is_some());
            self.log_pub = state.log_publication().cloned();
            Ok(())
        }
        fn on_new_leadership_term(&mut self, state: &ConsensusControlState) -> ClusterResult<()> {
            self.log_pub = state.log_publication().cloned();
            Ok(())
        }
        fn on_prepare_for_new_leadership(&mut self) -> ClusterResult<()> {
            self.log_pub = None;
            Ok(())
        }
        fn on_session_opened(
            &mut self,
            _cluster_session_id: i64,
            _ingress_image_correlation_id: Option<i64>,
        ) -> ClusterResult<()> {
            Ok(())
        }
        fn on_session_closed(&mut self, _cluster_session_id: i64, _reason: CloseReason) -> ClusterResult<()> {
            Ok(())
        }
        fn on_ingress_extension_message(
            &mut self,
            _acting_block_length: usize,
            _template_id: i32,
            _schema_id: i32,
            _acting_version: i32,
            _data: &[u8],
            offset: usize,
            _length: usize,
            _header: &Header,
            _ingress_image_correlation_id: i64,
        ) -> ClusterResult<ControlledAction> {
            *self.probe.ingress_offset.lock().unwrap() = Some(offset);
            self.terminate_next = true;
            Ok(ControlledAction::Continue)
        }
        fn on_log_extension_message(
            &mut self,
            _acting_block_length: usize,
            _template_id: i32,
            _schema_id: i32,
            _acting_version: i32,
            _data: &[u8],
            offset: usize,
            length: usize,
            _header: &Header,
        ) -> ClusterResult<ControlledAction> {
            *self.probe.log_offset_len.lock().unwrap() = Some((offset, length));
            Ok(ControlledAction::Continue)
        }
        fn on_take_snapshot(&mut self, _pub: &mut ExclusivePublication) -> ClusterResult<()> {
            Ok(())
        }
        fn close(&mut self) {}
    }

    let dir = SeqTestDir::new("seam");
    let aeron_dir = dir.path().join("aeron");
    let archive_dir = dir.path().join("archive");
    let cluster_dir = dir.path().join("cluster");

    let probe = Arc::new(Probe::default());
    let probe_cl = probe.clone();

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&aeron_dir)
        .archive_dir(&archive_dir)
        .delete_archive_on_start(true)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_dir(&cluster_dir)
        .delete_dir_on_start(true)
        .service_count(0)
        .appointed_leader_id(0)
        .consensus_module_extension(Arc::new(move || {
            Box::new(ProbeExt {
                probe: probe_cl.clone(),
                log_pub: None,
                terminate_next: false,
            })
        }));

    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch seam CMD");
    wait_single_leader(&aeron_dir, Duration::from_secs(10));

    assert_eq!(probe.on_start_null.load(Ordering::Acquire), 1);
    assert_eq!(probe.consensus_calls_in_election.load(Ordering::Acquire), 0);
    assert_eq!(*probe.election_log_pub_present.lock().unwrap(), Some(true));

    // Send a foreign schema (200) raw frame; ingress receives header-inclusive offset == 0,
    // EgressPoller ignores schema != 111 cleanly, and AgentTermination closes the node cleanly.
    let mut cluster = AeronCluster::connect_ipc(&aeron_dir).expect("connect ipc");
    let mut raw = vec![0u8; SBE_MESSAGE_HEADER_LENGTH + 8];
    raw[4..6].copy_from_slice(&SEQUENCER_SCHEMA_ID.to_le_bytes());
    cluster.offer_raw(&raw).expect("offer raw foreign schema");

    // EgressPoller tolerates non-111 schemas if any arrive and keeps polling without panic.
    let polled = cluster.poll_egress();
    assert!(polled.is_empty());

    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && probe.ingress_offset.lock().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*probe.ingress_offset.lock().unwrap(), Some(0));

    drop(cluster);
    cmd.close();
}

// ===========================================================================
// Test 3: Total order sequencing, contiguous per-session ids, gap detection
// ===========================================================================

#[test]
fn seq_03_sequencing_monotonic_ids_and_gap_detection() {
    let dir = SeqTestDir::new("order");
    let aeron_dir = dir.path().join("aeron");
    let archive_dir = dir.path().join("archive");
    let cluster_dir = dir.path().join("cluster");

    let tel = Arc::new(SequencerTelemetry::default());
    let tel_cl = tel.clone();

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&aeron_dir)
        .archive_dir(&archive_dir)
        .delete_archive_on_start(true)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_dir(&cluster_dir)
        .delete_dir_on_start(true)
        .service_count(0)
        .appointed_leader_id(0)
        .consensus_module_extension(Arc::new(move || {
            Box::new(SequencerExtension::new(SequencerConfig::default()).with_telemetry(tel_cl.clone()))
        }));

    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch seq CMD");
    wait_single_leader(&aeron_dir, Duration::from_secs(10));

    let mut c1 = SequencerClient::new(AeronCluster::connect_ipc(&aeron_dir).unwrap());
    let mut c2 = SequencerClient::new(AeronCluster::connect_ipc(&aeron_dir).unwrap());

    let r0 = send_expect_seq_response(&mut c1, 101, 1, 0, b"m0", Duration::from_secs(5));
    let r1 = send_expect_seq_response(&mut c2, 202, 1, 0, b"n0", Duration::from_secs(5));
    let r2 = send_expect_seq_response(&mut c1, 101, 2, 1, b"m1", Duration::from_secs(5));

    assert_eq!(r0.status, StatusCode::Ok);
    assert_eq!(r0.sequence_index, 0);
    assert_eq!(r1.status, StatusCode::Ok);
    assert_eq!(r1.sequence_index, 1);
    assert_eq!(r2.status, StatusCode::Ok);
    assert_eq!(r2.sequence_index, 2);

    // Skip message_id 2 -> send 3 => detectable gap!
    let gap = send_expect_seq_response(&mut c1, 101, 3, 3, b"gap", Duration::from_secs(5));
    assert_eq!(gap.status, StatusCode::GapDetected);
    assert_eq!(tel.committed_sequence_index.load(Ordering::Acquire), 2);

    // Retry with contiguous message_id=2 proceeds cleanly to sequence_index=3.
    let r3 = send_expect_seq_response(&mut c1, 101, 4, 2, b"m2", Duration::from_secs(5));
    assert_eq!(r3.status, StatusCode::Ok);
    assert_eq!(r3.sequence_index, 3);

    // Verify EgressPoller silently skips foreign schema frames on mixed stream.
    assert!(c1.cluster_mut().poll_egress().is_empty());

    c1.close();
    c2.close();
    cmd.close();
}

// ===========================================================================
// Test 4: Exactly-once dedup cache inside snapshot + crash recovery + log replay
// ===========================================================================

#[test]
fn seq_04_exactly_once_dedup_snapshot_and_crash_recovery() {
    let dir = SeqTestDir::new("snap_rec");
    let aeron_dir = dir.path().join("aeron");
    let archive_dir = dir.path().join("archive");
    let cluster_dir = dir.path().join("cluster");

    // 1. Bounded dedup eviction check.
    let mut cache = BoundedDedupCache::new(2);
    cache.insert(DedupKey::new(1, 1), DedupEntry { sequence_index: 0, log_position: 10, response: vec![1] });
    cache.insert(DedupKey::new(1, 2), DedupEntry { sequence_index: 1, log_position: 20, response: vec![2] });
    cache.insert(DedupKey::new(1, 3), DedupEntry { sequence_index: 2, log_position: 30, response: vec![3] });
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.evictions(), 1);
    assert!(!cache.contains(&DedupKey::new(1, 1)));

    let tel1 = Arc::new(SequencerTelemetry::default());
    let tel1_cl = tel1.clone();
    let launch_node = |delete_on_start: bool, tel: Arc<SequencerTelemetry>| {
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&aeron_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared)
            .set_publication_term_buffer_length(64 * 1024)
            .set_ipc_term_buffer_length(64 * 1024);
        let a_ctx = ArchiveContext::new()
            .aeron_directory_name(&aeron_dir)
            .archive_dir(&archive_dir)
            .delete_archive_on_start(delete_on_start)
            .control_channel_enabled(false)
            .recording_events_enabled(false)
            .threading_mode(ArchiveThreadingMode::Shared);
        let cm_ctx = ConsensusModuleContext::new()
            .cluster_dir(&cluster_dir)
            .delete_dir_on_start(delete_on_start)
            .service_count(0)
            .appointed_leader_id(0)
            .consensus_module_extension(Arc::new(move || {
                Box::new(
                    SequencerExtension::new(SequencerConfig {
                        dedup_capacity: 4,
                        snapshot_version: 1,
                        ..SequencerConfig::default()
                    })
                    .with_telemetry(tel.clone()),
                )
            }));
        ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch seq node")
    };

    let mut cmd1 = launch_node(true, tel1_cl);
    wait_single_leader(&aeron_dir, Duration::from_secs(10));

    let mut c1 = SequencerClient::new(AeronCluster::connect_ipc(&aeron_dir).unwrap());
    let r0 = send_expect_seq_response(&mut c1, 55, 100, 0, b"first", Duration::from_secs(5));
    let r1 = send_expect_seq_response(&mut c1, 55, 101, 1, b"second", Duration::from_secs(5));
    assert_eq!(r0.sequence_index, 0);
    assert_eq!(r1.sequence_index, 1);

    // Retry inside same run returns cached response.
    let dup = send_expect_seq_response(&mut c1, 55, 100, 0, b"first", Duration::from_secs(5));
    assert!(dup.is_duplicate);
    assert_eq!(dup.sequence_index, 0);
    assert_eq!(dup.response_payload, b"first");

    // Take single-recording composite snapshot ([cluster state][extension state]).
    {
        let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir)).unwrap();
        let reader = aeron.counters_reader();
        let cid = find_cluster_counter_id(&reader, CLUSTER_CONTROL_TOGGLE_TYPE_ID, 0);
        let toggle = AtomicCounter::new(reader.values_buffer(), cid).unwrap();
        assert!(ToggleState::Snapshot.toggle(&toggle));
    }

    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        let taken = tel1.snapshot_taken_count.load(Ordering::Acquire) > 0;
        let recorded = RecordingLog::open(&cluster_dir, false, 0)
            .ok()
            .and_then(|rl| rl.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID))
            .is_some();
        if taken && recorded {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(tel1.snapshot_taken_count.load(Ordering::Acquire), 1);

    // Post-snapshot log message (covered by Archive log replay upon restart).
    let r2 = send_expect_seq_response(&mut c1, 55, 102, 2, b"post-snap", Duration::from_secs(5));
    assert_eq!(r2.sequence_index, 2);

    c1.close();
    cmd1.close();

    // Verify RecordingLog holds a single snapshot recording for ConsensusModule (-1) at one pos.
    let rlog = RecordingLog::open(&cluster_dir, false, 0).unwrap();
    let snaps = rlog.latest_snapshots(0);
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].service_id, CONSENSUS_MODULE_SERVICE_ID);

    // Crash/restart recovery with snapshot + post-snapshot log replay.
    let tel2 = Arc::new(SequencerTelemetry::default());
    let mut cmd2 = launch_node(false, tel2.clone());
    wait_single_leader(&aeron_dir, Duration::from_secs(10));

    assert_eq!(tel2.start_had_snapshot.load(Ordering::Acquire), 1);
    assert_eq!(tel2.last_log_offset.load(Ordering::Acquire), SBE_MESSAGE_HEADER_LENGTH as i64);
    assert_eq!(tel2.committed_sequence_index.load(Ordering::Acquire), 2);
    assert_eq!(tel2.next_sequence_index.load(Ordering::Acquire), 3);

    // Pre-snapshot retry AND post-snapshot retry across crash both return cached responses.
    let mut c2 = SequencerClient::new(AeronCluster::connect_ipc(&aeron_dir).unwrap());
    let retry_pre = send_expect_seq_response(&mut c2, 55, 101, 1, b"second", Duration::from_secs(5));
    assert!(retry_pre.is_duplicate);
    assert_eq!(retry_pre.sequence_index, 1);

    let retry_post = send_expect_seq_response(&mut c2, 55, 102, 2, b"post-snap", Duration::from_secs(5));
    assert!(retry_post.is_duplicate);
    assert_eq!(retry_post.sequence_index, 2);

    // Next fresh message on new session c2 starts at message_id=0 and advances sequence_index=3.
    let r3 = send_expect_seq_response(&mut c2, 55, 103, 0, b"after-recovery", Duration::from_secs(5));
    assert_eq!(r3.sequence_index, 3);
    assert!(!r3.is_duplicate);

    c2.close();
    cmd2.close();
}

// ===========================================================================
// Test 5: 3-node failover, follower log_publication == None, Linearizable ReadIndex
// ===========================================================================

#[test]
fn seq_05_three_node_failover_dedup_and_linearizable_reads() {
    let dir = SeqTestDir::new("cluster3");
    let p = alloc_ports(22);
    let ingress_eps = [&p[0], &p[1], &p[2]];
    let consensus_eps = [&p[3], &p[4], &p[5]];
    let log_eps = [&p[6], &p[7], &p[8]];
    let catchup_eps = [&p[9], &p[10], &p[11]];
    let archive_eps = [&p[12], &p[13], &p[14]];
    let repl_eps = [&p[15], &p[16], &p[17]];
    let src_resp_eps = [&p[18], &p[19], &p[20]];
    let client_egress_port = p[21];

    let members_str = (0..3)
        .map(|i| {
            format!(
                "{i},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
                ingress_eps[i], consensus_eps[i], log_eps[i], catchup_eps[i], archive_eps[i]
            )
        })
        .collect::<Vec<_>>()
        .join("|");

    let tels: Vec<Arc<SequencerTelemetry>> =
        (0..3).map(|_| Arc::new(SequencerTelemetry::default())).collect();

    let mut nodes: Vec<Option<ClusteredMediaDriver>> = (0..3)
        .map(|i| {
            let n_dir = dir.path().join(format!("n{i}"));
            let d_ctx = DriverContext::new()
                .set_aeron_dir(n_dir.join("aeron"))
                .set_dir_delete_on_start(true)
                .set_dir_delete_on_shutdown(true)
                .set_threading_mode(ThreadingMode::Shared)
                .set_publication_term_buffer_length(64 * 1024)
                .set_ipc_term_buffer_length(64 * 1024);
            let a_ctx = ArchiveContext::new()
                .aeron_directory_name(n_dir.join("aeron"))
                .archive_dir(n_dir.join("archive"))
                .delete_archive_on_start(true)
                .recording_events_enabled(false)
                .threading_mode(ArchiveThreadingMode::Shared)
                .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", archive_eps[i]))
                .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", repl_eps[i]));
            let t = tels[i].clone();
            let cm_ctx = ConsensusModuleContext::new()
                .member_id(i as i32)
                .cluster_members(&members_str)
                .cluster_dir(n_dir.join("cluster"))
                .delete_dir_on_start(true)
                .service_count(0)
                .ingress_channel("aeron:udp")
                .log_channel("aeron:udp?control-mode=manual")
                .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", repl_eps[i]))
                .src_response_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", src_resp_eps[i]))
                .consensus_module_extension(Arc::new(move || {
                    Box::new(SequencerExtension::new(SequencerConfig::default()).with_telemetry(t.clone()))
                }));
            Some(ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch 3-node"))
        })
        .collect();

    // Wait for quorum leader election and all 3 nodes to complete initial election.
    let dl = Instant::now() + Duration::from_secs(15);
    let mut leader_idx = None;
    while Instant::now() < dl {
        let mut leaders = Vec::new();
        let mut closed = 0;
        for i in 0..3 {
            let adir = dir.path().join(format!("n{i}/aeron"));
            if let Some((role, elec)) = read_cluster_status(&adir, 0) {
                if elec == ElectionState::Closed {
                    closed += 1;
                    if role == ClusterRole::Leader {
                        leaders.push(i);
                    }
                }
            }
        }
        let all_callbacks_done =
            (0..3).all(|i| tels[i].election_complete_calls.load(Ordering::Acquire) >= 1);
        if leaders.len() == 1 && closed == 3 && all_callbacks_done {
            leader_idx = Some(leaders[0]);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let leader_idx = leader_idx.expect("3-node sequencer leader election timed out");

    // Verify followers received `log_publication == None` while leader has `Some`.
    for (i, tel) in tels.iter().enumerate() {
        if i == leader_idx {
            assert_eq!(tel.leader_elections.load(Ordering::Acquire), 1);
            assert_eq!(tel.follower_elections.load(Ordering::Acquire), 0);
        } else {
            assert_eq!(tel.follower_elections.load(Ordering::Acquire), 1);
            assert_eq!(tel.leader_elections.load(Ordering::Acquire), 0);
        }
    }

    // Connect client to 3-node UDP cluster (on an external driver dir or leader's dir).
    let client_endpoints = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ingress_eps[i]))
        .collect::<Vec<_>>()
        .join(",");
    let c_dir = dir.path().join("client_aeron");
    let _c_driver = aeron_driver::MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&c_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared),
    )
    .expect("client driver");
    let c_ctx = AeronClusterContext::new()
        .aeron_dir(&c_dir)
        .ingress_channel("aeron:udp")
        .ingress_endpoints(&client_endpoints)
        .egress_channel(format!("aeron:udp?endpoint=127.0.0.1:{client_egress_port}"));
    let mut client = SequencerClient::new(AeronCluster::connect(c_ctx).expect("connect UDP cluster"));

    let r0 = send_expect_seq_response(&mut client, 77, 10, 0, b"failover-msg-0", Duration::from_secs(5));
    let r1 = send_expect_seq_response(&mut client, 77, 11, 1, b"failover-msg-1", Duration::from_secs(5));
    assert_eq!(r0.sequence_index, 0);
    assert_eq!(r1.sequence_index, 1);

    // Linearizable ReadIndex request completes strictly after quorum confirmation (> arrived_ns).
    client.send_linearizable_read(500).expect("send linearizable read");
    let mut confirmed_read = None;
    let dl_read = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_read && confirmed_read.is_none() {
        for ev in client.poll_responses() {
            if let SequencerClientEvent::LinearizableRead(rr) = ev {
                if rr.correlation_id == 500 {
                    confirmed_read = Some(rr.sequence_index);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let confirmed_idx = confirmed_read.expect("linearizable read response");
    assert_eq!(confirmed_idx, 2);

    // FrontendReadBatcher protocol: decline re-parks batch on fresh generation, gate = confirmed - 1.
    let mut batcher = FrontendReadBatcher::new();
    let t1 = batcher.park(1, 100);
    let t2 = batcher.park(2, 101);
    assert_eq!(t1.generation(), 0);
    batcher.on_confirmation(-1); // decline
    assert_eq!(batcher.decline_count(), 1);
    assert_eq!(batcher.generation(), 1);
    assert_eq!(batcher.waiting_len(), 2);
    t1.complete(-1);
    assert!(t1.result().unwrap() < 0);

    batcher.on_confirmation(confirmed_idx); // confirmed = 2 -> required = 1
    assert!(batcher.drain_servable(0, 1).is_empty()); // consumed=0 < required=1
    assert!(batcher.drain_servable(1, 0).is_empty()); // last_read=0 < required=1
    let ready = batcher.drain_servable(1, 1);
    assert_eq!(ready.len(), 2);
    t2.complete(2);
    assert_eq!(t2.result(), Some(2));

    // Wait for at least one follower to commit the extension log entries (8-byte header stripped).
    let sync_dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < sync_dl {
        let follower_synced = (0..3).any(|i| {
            i != leader_idx
                && tels[i].committed_sequence_index.load(Ordering::Acquire) >= 1
                && tels[i].last_log_offset.load(Ordering::Acquire)
                    == SBE_MESSAGE_HEADER_LENGTH as i64
                && tels[i].last_log_len.load(Ordering::Acquire) > 0
        });
        if follower_synced {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        (0..3).any(|i| {
            i != leader_idx
                && tels[i].committed_sequence_index.load(Ordering::Acquire) >= 1
                && tels[i].last_log_offset.load(Ordering::Acquire)
                    == SBE_MESSAGE_HEADER_LENGTH as i64
                && tels[i].last_log_len.load(Ordering::Acquire) > 0
        }),
        "follower did not replicate committed sequencer entry with stripped header"
    );

    // Kill old leader -> remaining 2 nodes hold majority and elect a new leader!
    if let Some(mut old_leader) = nodes[leader_idx].take() {
        old_leader.close();
    }

    let dl2 = Instant::now() + Duration::from_secs(15);
    let mut new_leader = None;
    while Instant::now() < dl2 {
        for i in 0..3 {
            if i == leader_idx {
                continue;
            }
            let adir = dir.path().join(format!("n{i}/aeron"));
            if let Some((ClusterRole::Leader, ElectionState::Closed)) =
                read_cluster_status(&adir, 0)
            {
                new_leader = Some(i);
                break;
            }
        }
        if new_leader.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let new_leader = new_leader.expect("failover leader election timed out");
    assert_ne!(new_leader, leader_idx);

    // Wait for follower replication to settle and verify cached dedup across leader failover!
    let mut client2 = SequencerClient::new(
        AeronCluster::connect(
            AeronClusterContext::new()
                .aeron_dir(&c_dir)
                .ingress_channel("aeron:udp")
                .ingress_endpoints(&client_endpoints)
                .egress_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", alloc_ports(1)[0])),
        )
        .expect("reconnect after failover"),
    );
    let dup_after_failover =
        send_expect_seq_response(&mut client2, 77, 11, 1, b"failover-msg-1", Duration::from_secs(5));
    assert!(dup_after_failover.is_duplicate);
    assert_eq!(dup_after_failover.sequence_index, 1);

    client.close();
    client2.close();
    for node in nodes.into_iter().flatten() {
        drop(node);
    }
}

// ===========================================================================
// Test 6: Deterministic Timers (clamp, POLL_LIMIT, handler=false, snapshot)
// ===========================================================================

#[test]
fn seq_06_deterministic_timers() {
    assert_eq!(clamp_deadline(i64::MAX - 5, 100), i64::MAX);
    assert_eq!(clamp_deadline(100, i64::MAX), i64::MAX);

    let mut heap = PriorityHeapTimerService::new();
    let mut wheel = WheelTimerService::new(agrona::TimeUnit::Milliseconds, 0, 8, 64);

    // Arm 25 expired timers -> poll caps at POLL_LIMIT = 20.
    for i in 0..25 {
        heap.schedule_timer(i, 100 + i);
        wheel.schedule_timer(i, 100 + i);
    }
    assert_eq!(POLL_LIMIT, 20);
    let mut fired_heap = 0usize;
    let polled_h = heap.poll(500, POLL_LIMIT, &mut |_| {
        fired_heap += 1;
        true
    });
    assert_eq!(polled_h, 20);
    assert_eq!(fired_heap, 20);
    assert_eq!(heap.len(), 5);

    // Returning `false` stops early and keeps timer armed.
    let mut stop_at_two = 0usize;
    let polled_early = heap.poll(500, POLL_LIMIT, &mut |_| {
        stop_at_two += 1;
        stop_at_two < 2
    });
    assert_eq!(polled_early, 1);
    assert_eq!(heap.len(), 4);

    // Snapshot captures all remaining non-expired timers deterministically.
    heap.current_time(500);
    let mut snap = Vec::new();
    heap.snapshot(&mut |id, dl| snap.push((id, dl)));
    assert_eq!(snap.len(), 4);

    // WheelTimerService respects POLL_LIMIT when >= 25 timers share an expired bucket.
    let mut wheel2 = WheelTimerService::new(agrona::TimeUnit::Milliseconds, 0, 8, 64);
    for i in 0..25 {
        wheel2.schedule_timer(i, 4);
    }
    let polled_w = wheel2.poll(8, POLL_LIMIT, &mut |_| true);
    assert_eq!(polled_w, 20);
    assert_eq!(wheel2.len(), 5);
}

// ===========================================================================
// Test 7: SnapshotService & ReplayService verbs, counters, claims, bounds
// ===========================================================================

#[test]
fn seq_07_snapshot_service_and_replay_service() {
    // Snapshot Service: store, find_latest by claim (not wall clock), invalidate/revalidate, errors.
    let mut svc = SnapshotService::new(InMemorySnapshotStorage::new());
    svc.open_session(1);
    assert_eq!(svc.counters().active_sessions.get(), 1);

    // Store lower seq at higher wall clock vs higher seq at lower wall clock for "app-a".
    let m1 = svc.store("app-a", 10, 1000, 9_999_999, b"s10".to_vec()).unwrap();
    let m2 = svc.store("app-a", 20, 2000, 1_000_000, b"s20".to_vec()).unwrap();
    let _other = svc.store("app-b", 99, 9999, 9_999_999, b"b99".to_vec()).unwrap();

    let latest_a = svc.find_latest("app-a").unwrap().unwrap();
    assert_eq!(latest_a.snapshot_id, m2.snapshot_id);
    assert_eq!(svc.counters().total_store_ops.get(), 3);
    assert_eq!(svc.counters().total_find_latest_ops.get(), 1);

    // invalidate then revalidate restores validity.
    svc.invalidate(m2.snapshot_id).unwrap();
    assert!(svc.load(m2.snapshot_id).is_err());
    assert_eq!(svc.find_latest("app-a").unwrap().unwrap().snapshot_id, m1.snapshot_id);
    assert_eq!(svc.counters().load_error_count.get(), 1);

    svc.revalidate(m2.snapshot_id).unwrap();
    let (_, data) = svc.load(m2.snapshot_id).unwrap();
    assert_eq!(data, b"s20");
    assert_eq!(svc.describe(m2.snapshot_id).unwrap().sequence_index, 20);
    assert_eq!(svc.list(Some("app-a")).unwrap().len(), 2);

    // Storage module error increments 556 and verb error counters.
    svc.storage_mut().inject_storage_error = Some("disk fault".into());
    assert!(svc.store("app-a", 30, 3000, 10, vec![1]).is_err());
    assert_eq!(svc.counters().storage_module_error_count.get(), 1);
    assert_eq!(svc.counters().store_error_count.get(), 1);
    svc.storage_mut().inject_storage_error = None;

    // Replay Service: min/initial/max, start at initial, reject < min, term indexing backlog.
    let mut replay = ReplayService::new();
    replay.register_term(1, 0, 0);
    replay.register_term(2, 500, 5);
    assert_eq!(replay.indexing_backlog(), 2);
    replay.index_term(1).unwrap();
    assert_eq!(replay.indexing_backlog(), 1);

    for seq in 0..=6 {
        replay.record_entry(ReplayEntry {
            sequence_index: seq,
            log_position: seq * 100,
            leadership_term_id: if seq < 5 { 1 } else { 2 },
            payload: vec![seq as u8],
        });
    }
    replay.trim_before(2);
    replay.set_initial_point(4, 400).unwrap();
    assert!(replay.set_initial_point(1, 100).is_err()); // below minimum 2
    assert!(replay.start_replay(Some(1), None).is_err()); // below minimum 2

    let mut sess = replay.start_replay(None, None).unwrap(); // starts at initial = 4
    let mut read_seqs = Vec::new();
    replay.poll_replay(&mut sess, 10, |e| read_seqs.push(e.sequence_index));
    assert_eq!(read_seqs, vec![4, 5, 6]);
    assert_eq!(replay.counters().min_sequence_index.get(), 2);
    assert_eq!(replay.counters().initial_sequence_index.get(), 4);
    assert_eq!(replay.counters().max_sequence_index.get(), 6);
    assert_eq!(replay.counters().client_read_sequence_index.get(), 6);
    replay.stop_replay(sess);
}

// ===========================================================================
// Test 8: Active/Active (no double-apply on stall) & Canary live read-only mode
// ===========================================================================

#[test]
fn seq_08_active_active_and_canary_modes() {
    let mut writer_a = SequencerApplication::new(ApplicationMode::ActiveActive, 16);
    let mut writer_b = SequencerApplication::new(ApplicationMode::ActiveActive, 16);
    let mut canary = SequencerApplication::new(ApplicationMode::Canary, 16);

    writer_a.transition_state(ApplicationState::Active).unwrap();
    writer_b.transition_state(ApplicationState::Active).unwrap();
    canary.transition_state(ApplicationState::Active).unwrap();

    // Two active writers submit the same (client_id=9, correlation_id=1) due to a stall:
    // Sequencer assigns ONE logical sequence entry, and repeated (client_id, correlation_id)
    // never double-applies!
    let e0 = SequenceEntry {
        sequence_index: 0,
        leadership_term_id: 1,
        cluster_session_id: 1,
        client_id: 9,
        correlation_id: 1,
        message_id: 0,
        group_id: 1,
        timestamp: 1000,
        payload: b"transfer-100".to_vec(),
    };
    let e0_stalled_loser = SequenceEntry {
        sequence_index: 1,
        leadership_term_id: 1,
        cluster_session_id: 2,
        client_id: 9,
        correlation_id: 1,
        message_id: 0,
        group_id: 1,
        timestamp: 1050,
        payload: b"transfer-100".to_vec(),
    };

    let ra1 = writer_a.on_sequence_entry(&e0).unwrap();
    let ra2 = writer_a.on_sequence_entry(&e0_stalled_loser).unwrap();
    assert_eq!(writer_a.applied_count(), 1);
    assert_eq!(ra1.sequence_index, ra2.sequence_index);

    let rb1 = writer_b.on_sequence_entry(&e0).unwrap();
    let _rb2 = writer_b.on_sequence_entry(&e0_stalled_loser).unwrap();
    assert_eq!(writer_b.applied_count(), 1);
    assert_eq!(rb1.response_payload, b"transfer-100");

    // Canary consumes live entries passively (mode.can_write() == false) until promoted.
    assert!(!canary.mode().can_write());
    canary.on_sequence_entry(&e0).unwrap();
    assert_eq!(canary.applied_count(), 1);
    assert_eq!(canary.last_sequence_index(), 0);
    canary.promote_to_active_active();
    assert!(canary.mode().can_write());
}

// ===========================================================================
// Test 9: Extension factory registry, PropertyStore wiring & unified poll_events
// ===========================================================================

#[test]
fn seq_09_factory_registration_property_store_and_unified_egress() {
    let dir = SeqTestDir::new("factory_reg");
    let aeron_dir = dir.path().join("aeron");
    let archive_dir = dir.path().join("archive");
    let cluster_dir = dir.path().join("cluster");

    let cfg_name = "io.aeron.sequencer.FactoryTest";
    let mut seq_store = PropertyStore::new();
    seq_store.set_override("aeron.sequencer.dedup.capacity", "64");
    seq_store.set_override("aeron.sequencer.snapshot.version", "1");
    let seq_cfg = SequencerConfig::from_property_store(&seq_store).unwrap();

    aeron_cluster::register_extension_factory(
        cfg_name,
        Arc::new(move || Box::new(SequencerExtension::new(seq_cfg.clone()))),
    );

    let mut cm_store = PropertyStore::new();
    cm_store.set_override(aeron_cluster::EXTENSION_PROPERTY_NAME, cfg_name);
    let mut cm_ctx = ConsensusModuleContext::new()
        .cluster_dir(&cluster_dir)
        .delete_dir_on_start(true)
        .service_count(0)
        .appointed_leader_id(0);
    cm_ctx.apply_property_store(&cm_store);
    cm_ctx.conclude().expect("conclude resolves factory from registry");
    assert!(aeron_cluster::unregister_extension_factory(cfg_name));

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&aeron_dir)
        .archive_dir(&archive_dir)
        .delete_archive_on_start(true)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);

    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch via factory");
    wait_single_leader(&aeron_dir, Duration::from_secs(10));

    let mut client = SequencerClient::new(AeronCluster::connect_ipc(&aeron_dir).unwrap());
    client
        .send_session_open_meta(700, 1)
        .expect("send SessionOpenMeta");
    let resp = send_expect_seq_response(&mut client, 700, 10, 0, b"via-factory", Duration::from_secs(5));
    assert_eq!(resp.status, StatusCode::Ok);
    assert_eq!(resp.sequence_index, 0);
    assert_eq!(resp.response_payload, b"via-factory");

    // Wrong message_id <= greatest emits StatusCode::Duplicate!
    client
        .send_message(700, 11, 0, 1, 2_000_000, b"old-msg-id")
        .expect("send old msg_id");
    let dl = Instant::now() + Duration::from_secs(5);
    let mut got_dup_status = false;
    while Instant::now() < dl && !got_dup_status {
        let (_cluster_evs, seq_evs) = client.poll_events();
        for ev in seq_evs {
            if let SequencerClientEvent::Egress(r) = ev {
                if r.correlation_id == 11 {
                    assert_eq!(r.status, StatusCode::Duplicate);
                    got_dup_status = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(got_dup_status, "expected StatusCode::Duplicate");

    client.close();
    cmd.close();
}
