use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{
    AllowAllAuthorisationService, ArchiveContext, ArchivingMediaDriver, AuthorisationService,
};
use aeron_client::Aeron;
use aeron_cluster::codecs::{
    ClusterSessionSnapshot, ConsensusModuleSnapshot, PendingMessageTrackerSnapshot,
    SbeMessageHeader, SnapshotMark, SnapshotMarker, TEMPLATE_BACKUP_QUERY,
    TEMPLATE_CLUSTER_SESSION, TEMPLATE_CONSENSUS_MODULE, TEMPLATE_HEARTBEAT_REQUEST,
    TEMPLATE_PENDING_MESSAGE_TRACKER, TEMPLATE_SESSION_MESSAGE_HEADER, TEMPLATE_SNAPSHOT_MARKER,
    TEMPLATE_STANDBY_SNAPSHOT,
};
use aeron_cluster::standby::agent::{ClusterStandbyAgent, ClusterStandbyState, StandbyLogHandler};
use aeron_cluster::standby::context::ClusterStandbyContext;
use aeron_cluster::standby::transition::{
    TransitionModule, TransitionModuleContext, TransitionModuleState,
};
use aeron_cluster::{
    replicate_standby_snapshots_with_timeout, AeronCluster, AeronClusterContext,
    AllowBackupAndStandbyAuthorisationService, Cluster, ClusterError, ClusterMarkFileReader,
    ClusterMember, ClusterRole, ClusterTimeUnit, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModule, ConsensusModuleContext, EgressEvent,
    ElectionState, NoOpStandbyLogHandler, RecordingLog, StandbySnapshot, StandbySnapshotEntry,
    TransitionNode, CLUSTER_SCHEMA_ID, CONSENSUS_MODULE_SERVICE_ID, ENTRY_TYPE_SNAPSHOT,
    ENTRY_TYPE_STANDBY_SNAPSHOT,
};
use aeron_common::concurrent::{default_error_handler, Agent, AgentInvoker};
use aeron_common::error::{AeronError, Result as CommonResult};
use aeron_common::properties::PropertyStore;
use aeron_driver::Context as DriverContext;

fn unique_dir(name: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aeron-rust-stby-{name}-{}-{n}", std::process::id()));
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

fn alloc_udp_ports(n: usize) -> Vec<u16> {
    let socks: Vec<UdpSocket> = (0..n)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    socks.iter().map(|s| s.local_addr().unwrap().port()).collect()
}

fn launch_test_driver(
    drv_dir: &std::path::Path,
    arch_dir: &std::path::Path,
    arch_endpoint: &str,
) -> ArchivingMediaDriver {
    ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(drv_dir)
            .small_buffers()
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        ArchiveContext::new()
            .small_buffers()
            .archive_dir(arch_dir)
            .control_channel(format!("aeron:udp?endpoint={arch_endpoint}"))
            .control_stream_id(aeron_archive::codecs::CONTROL_STREAM_ID_DEFAULT)
            .recording_events_enabled(false)
            .delete_archive_on_start(true),
    )
    .unwrap()
}

fn connect_local_archive(
    drv_dir: &std::path::Path,
    response_stream_offset: i32,
) -> aeron_archive::AeronArchive {
    aeron_archive::AeronArchive::connect(
        aeron_archive::AeronArchiveContext::new()
            .aeron_directory_name(drv_dir.to_string_lossy().as_ref())
            .control_request_channel(aeron_common::channel_uri::IPC_CHANNEL)
            .control_request_stream_id(aeron_archive::codecs::LOCAL_CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel(aeron_common::channel_uri::IPC_CHANNEL)
            .control_response_stream_id(
                aeron_archive::codecs::CONTROL_RESPONSE_STREAM_ID_DEFAULT + response_stream_offset,
            ),
    )
    .unwrap()
}

struct TestHandler {
    closed: Arc<AtomicBool>,
    fragments: Arc<AtomicUsize>,
    archive_endpoint: String,
    service0_recording_id: Option<i64>,
}

#[derive(Default)]
struct NoOpService;

impl ClusteredService for NoOpService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot: Option<&aeron_client::Image>) {}
    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _ts: i64) {}
    fn on_session_close(&mut self, _cluster: &mut Cluster, _sid: i64, _ts: i64, _r: aeron_cluster::CloseReason) {}
    fn on_session_message(&mut self, _cluster: &mut Cluster, _sid: i64, _ts: i64, _data: &[u8], _h: &aeron_client::Header) {}
    fn on_timer_event(&mut self, _cluster: &mut Cluster, _corr_id: i64, _ts: i64) {}
    fn on_take_snapshot(&mut self, _cluster: &mut Cluster, _pub: &mut aeron_client::ExclusivePublication) {}
    fn on_role_change(&mut self, _cluster: &mut Cluster, _new_role: ClusterRole) {}
    fn on_terminate(&mut self, _cluster: &mut Cluster) {}
    fn on_new_leadership_term_event(
        &mut self,
        _cluster: &mut Cluster,
        _term_id: i64,
        _log_pos: i64,
        _ts: i64,
        _base: i64,
        _leader_id: i32,
        _log_sid: i32,
        _tu: ClusterTimeUnit,
        _ver: i32,
    ) {
    }
}

impl StandbyLogHandler for TestHandler {
    fn on_log_fragment(&mut self, _template_id: u16, _payload: &[u8]) {
        self.fragments.fetch_add(1, Ordering::Relaxed);
    }

    fn on_standby_snapshot_taken(
        &mut self,
        log_position: i64,
    ) -> aeron_cluster::Result<Vec<StandbySnapshotEntry>> {
        if let Some(rec_id) = self.service0_recording_id {
            return Ok(vec![StandbySnapshotEntry {
                recording_id: rec_id,
                leadership_term_id: 0,
                term_base_log_position: 0,
                log_position,
                timestamp: 1_234_567,
                service_id: 0,
                archive_endpoint: self.archive_endpoint.clone(),
            }]);
        }
        Ok(vec![StandbySnapshotEntry {
            recording_id: 99,
            leadership_term_id: 0,
            term_base_log_position: 0,
            log_position,
            timestamp: 1_234_567,
            service_id: CONSENSUS_MODULE_SERVICE_ID,
            archive_endpoint: self.archive_endpoint.clone(),
        }])
    }

    fn on_close_sessions(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[test]
fn standby_01_context_validation_wildcard_split_endpoints_and_tuple_resolution() {
    let dir = unique_dir("ctx");
    let _g = DirGuard(dir.clone());

    let members = "0,in0:9000,cons0:20001,log0:9002,catch0:9003,arch0:8010|\
                   1,in1:9100,cons1:20101,log1:9102,catch1:9103,arch1:8110";
    let cons = ClusterStandbyContext::consensus_endpoints_from_members(members).unwrap();
    assert_eq!(cons, "cons0:20001,cons1:20101");

    // Non-wildcard response endpoint rejected without split endpoints.
    let mut bad = ClusterStandbyContext::new()
        .cluster_member_id(3)
        .cluster_consensus_endpoints(&cons)
        .response_endpoint("127.0.0.1:20300")
        .standby_dir(&dir);
    assert!(bad.conclude().is_err());

    // Wildcard response endpoint passes.
    let mut good_wild = ClusterStandbyContext::new()
        .cluster_member_id(3)
        .cluster_consensus_endpoints(&cons)
        .response_endpoint("127.0.0.1:0")
        .standby_dir(&dir);
    assert!(good_wild.conclude().is_ok());

    // Split endpoints: duplicate fails, distinct fixed ports pass.
    let mut dup_split = ClusterStandbyContext::new()
        .cluster_member_id(3)
        .cluster_consensus_endpoints(&cons)
        .catchup_endpoint("127.0.0.1:21001")
        .cluster_consensus_response_endpoint("127.0.0.1:21001")
        .cluster_archive_response_endpoint("127.0.0.1:21003")
        .standby_dir(&dir);
    assert!(dup_split.conclude().is_err());

    let mut good_split = ClusterStandbyContext::new()
        .cluster_member_id(3)
        .cluster_consensus_endpoints(&cons)
        .catchup_endpoint("127.0.0.1:21001")
        .cluster_consensus_response_endpoint("127.0.0.1:21002")
        .cluster_archive_response_endpoint("127.0.0.1:21003")
        .standby_dir(&dir);
    assert!(good_split.conclude().is_ok());

    // Standby cycle threshold uses its own key and ignores aeron.cluster.cycle.threshold.
    let mut store = PropertyStore::new();
    store.set_override("aeron.cluster.cycle.threshold", "999s");
    store.set_override("aeron.cluster.standby.cycle.threshold", "250ms");
    store.set_override("aeron.cluster.member.id", "3");
    store.set_override("aeron.cluster.consensus.endpoints", "127.0.0.1:20001");
    store.set_override("aeron.cluster.standby.response.endpoint", "127.0.0.1:0");
    let parsed = ClusterStandbyContext::from_properties(&store).unwrap();
    assert_eq!(parsed.standby_cycle_threshold_ns, 250_000_000);
}

#[test]
fn standby_02_codecs_auth_and_recording_log_standby_snapshot_roundtrip() {
    let dir = unique_dir("reclog");
    let _g = DirGuard(dir.clone());

    let auth = AllowBackupAndStandbyAuthorisationService;
    assert!(auth.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_BACKUP_QUERY, &[]));
    assert!(auth.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_HEARTBEAT_REQUEST, &[]));
    assert!(auth.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_STANDBY_SNAPSHOT, &[]));
    assert!(!auth.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_SESSION_MESSAGE_HEADER, &[]));

    let msg = StandbySnapshot {
        correlation_id: 77,
        version: 11,
        response_stream_id: 102,
        snapshots: vec![StandbySnapshotEntry {
            recording_id: 42,
            leadership_term_id: 3,
            term_base_log_position: 1024,
            log_position: 4096,
            timestamp: 987_654_321,
            service_id: -1,
            archive_endpoint: "standby-node:8010".into(),
        }],
        response_channel: "aeron:udp?endpoint=127.0.0.1:20300".into(),
        encoded_credentials: vec![1, 2, 3, 4],
    };
    let mut buf = Vec::new();
    msg.encode(&mut buf);
    assert_eq!(StandbySnapshot::decode(&buf).unwrap(), msg);

    let tn = TransitionNode {
        correlation_id: 55,
        member_id: 2,
        delay_ns: 60_000_000_000,
    };
    buf.clear();
    tn.encode(&mut buf);
    assert_eq!(TransitionNode::decode(&buf).unwrap(), tn);

    let mut log = RecordingLog::open(&dir, true, 0).unwrap();
    // Spec §13: ENTRY_TYPE_STANDBY_SNAPSHOT without endpoint must be rejected.
    assert!(log.append_standby_snapshot(1, 0, 0, 128, 999, -1, "").is_err());

    log.append_standby_snapshot(17, 2, 1024, 8192, 555_666, -1, "node-d:8010")
        .unwrap();
    drop(log);

    let reopened = RecordingLog::open_read_only(&dir).unwrap();
    let e = &reopened.entries()[0];
    assert_eq!(e.entry_type, ENTRY_TYPE_STANDBY_SNAPSHOT);
    assert_eq!(e.recording_id, 17);
    assert_eq!(e.leadership_term_id, 2);
    assert_eq!(e.term_base_log_position, 1024);
    assert_eq!(e.log_position, 8192);
    assert_eq!(e.timestamp, 555_666);
    assert_eq!(e.service_id, -1);
    assert_eq!(e.archive_endpoint, "node-d:8010");
}

#[test]
fn standby_03_live_standby_sync_standby_snapshot_notification_and_gating() {
    let dir = unique_dir("live-stby");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(5);
    let cluster_ingress = format!("127.0.0.1:{}", ports[0]);
    let cluster_cons = format!("127.0.0.1:{}", ports[1]);
    let cluster_log = format!("127.0.0.1:{}", ports[2]);
    let cluster_arch = format!("127.0.0.1:{}", ports[3]);
    let unreachable_cons = format!("127.0.0.1:{}", ports[4]); // closed socket -> per-member skip!

    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let cl_dir = dir.join("cluster0");
    let stby_dir = dir.join("standby3");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&drv_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&arch_dir)
        .control_channel(format!("aeron:udp?endpoint={cluster_arch}"))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

    let member_str = format!(
        "0,{cluster_ingress},{cluster_cons},{cluster_log},{cluster_ingress},{cluster_arch}"
    );
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_id(0)
        .member_id(0)
        .appointed_leader_id(0)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .cluster_dir(&cl_dir)
        .cluster_members(&member_str)
        .ingress_channel("aeron:ipc")
        .log_channel("aeron:ipc")
        .accept_standby_snapshots(true)
        .standby_snapshot_notification_processing_delay_ns(150_000_000); // 150 ms delay gate!
    let _cm = ConsensusModule::launch(cm_ctx).unwrap();
    let _svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&drv_dir)
            .cluster_dir(&cl_dir),
        NoOpService,
    )
    .unwrap();

    // Wait for cluster leader ready.
    let aeron = Aeron::connect(aeron_client::Context::new().set_aeron_dir(&drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        let reader = aeron.counters_reader();
        let cid = aeron_cluster::find_cluster_counter_id(
            &reader,
            aeron_common::counters::CLUSTER_NODE_ROLE_TYPE_ID,
            0,
        );
        if cid >= 0 && reader.get_counter_value(cid).unwrap_or(0) == 2 {
            break;
        }
        assert!(Instant::now() < dl, "timed out waiting for cluster leader");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Create a genuine local archive recording for service_id=0 so StandbyAgent emits a real
    // CM -1 + service 0 snapshot pair and restart reloads a valid CM -1 recording from archive.
    let mut svc_arch = connect_local_archive(&drv_dir, 57);
    let _sub_id = svc_arch
        .start_recording(
            aeron_common::channel_uri::IPC_CHANNEL,
            9001,
            aeron_archive::SourceLocation::Local,
        )
        .unwrap();
    let mut svc_pub = aeron
        .add_exclusive_publication(aeron_common::channel_uri::IPC_CHANNEL, 9001)
        .unwrap();
    while !svc_pub.is_connected() {
        assert!(Instant::now() < dl);
        std::thread::sleep(Duration::from_millis(1));
    }
    svc_pub.offer(&[1u8; 16]).unwrap();
    let svc_rec_id = loop {
        if let Ok(recs) =
            svc_arch.list_recordings_for_uri(0, 10, aeron_common::channel_uri::IPC_CHANNEL, 9001)
        {
            if let Some(r) = recs.last() {
                if svc_arch
                    .get_max_recorded_position(r.recording_id)
                    .unwrap_or(0)
                    > 0
                {
                    break r.recording_id;
                }
            }
        }
        assert!(Instant::now() < dl, "timed out waiting for svc_rec_id");
        std::thread::sleep(Duration::from_millis(2));
    };
    let _ = svc_arch.stop_recording_by_identity(svc_rec_id);
    drop(svc_pub);
    drop(svc_arch);

    // Launch standby with first endpoint unreachable + second endpoint live -> exercises per-member notification timeout/skip!
    let closed_flag = Arc::new(AtomicBool::new(false));
    let frag_count = Arc::new(AtomicUsize::new(0));
    let stby_ctx = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(3)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .standby_dir(&stby_dir)
        .cluster_consensus_endpoints(format!("{unreachable_cons},{cluster_cons}"))
        .response_endpoint("127.0.0.1:0")
        .standby_archive_endpoint(&cluster_arch)
        .standby_snapshots_enabled(true)
        .standby_snapshot_notifications_enabled(true);
    let mut stby_agent = ClusterStandbyAgent::start(
        stby_ctx.clone(),
        Box::new(TestHandler {
            closed: closed_flag.clone(),
            fragments: frag_count,
            archive_endpoint: cluster_arch.clone(),
            service0_recording_id: Some(svc_rec_id),
        }),
    )
    .unwrap();

    let s_dl = Instant::now() + Duration::from_secs(5);
    while stby_agent.state() != ClusterStandbyState::Standby {
        stby_agent.do_work().unwrap();
        assert!(Instant::now() < s_dl, "timed out waiting for Standby state (state={:?}, err={:?})", stby_agent.state(), stby_agent.last_error());
        std::thread::sleep(Duration::from_millis(2));
    }

    // Trigger a standby snapshot & notification at position 0 (committed).
    // Cluster node must apply it ONLY AFTER the 150ms delay expires and increment counter 232!
    stby_agent.take_and_notify_standby_snapshot(0).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    let reader = aeron.counters_reader();
    let stby_snap_cid = aeron_cluster::find_cluster_counter_id(
        &reader,
        aeron_common::counters::CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID,
        0,
    );
    assert!(stby_snap_cid >= 0, "Cluster standby snapshots received counter 232 should be allocated");

    let n_dl = Instant::now() + Duration::from_secs(3);
    while reader.get_counter_value(stby_snap_cid).unwrap_or(0) < 1 {
        assert!(
            Instant::now() < n_dl,
            "timed out waiting for cluster to record standby snapshot notification"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    stby_agent.on_close();
    assert!(closed_flag.load(Ordering::Acquire));

    // Restart standby on same dir: verifies stop_recording_by_identity path cleanly succeeds.
    let mut restarted =
        ClusterStandbyAgent::start(stby_ctx, Box::new(NoOpStandbyLogHandler)).unwrap();
    restarted.on_close();
}

#[test]
fn standby_04_transition_module_sessions_close_transition_as_member_and_tool() {
    let dir = unique_dir("transition");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(3);
    let cluster_cons = format!("127.0.0.1:{}", ports[0]);
    let cluster_ingress = format!("127.0.0.1:{}", ports[1]);
    let cluster_arch = format!("127.0.0.1:{}", ports[2]);

    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let stby_dir = dir.join("standby");
    let new_cm_dir = dir.join("consensus_replaced");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&drv_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&arch_dir)
        .control_channel(format!("aeron:udp?endpoint={cluster_arch}"))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

    let cm_ctx = ConsensusModuleContext::new()
        .cluster_id(0)
        .member_id(0)
        .appointed_leader_id(1)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .cluster_dir(&new_cm_dir)
        .cluster_members(format!(
            "1,{cluster_ingress},{cluster_cons},{cluster_ingress},{cluster_ingress},{cluster_arch}"
        ))
        .ingress_channel("aeron:ipc")
        .log_channel("aeron:ipc");

    let stby_ctx = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(3)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .standby_dir(&stby_dir)
        .cluster_consensus_endpoints(&cluster_cons)
        .response_endpoint("127.0.0.1:0");

    let closed_flag = Arc::new(AtomicBool::new(false));
    let t_ctx = TransitionModuleContext::new(cm_ctx, stby_ctx);
    let mut tm = TransitionModule::launch(
        t_ctx,
        Box::new(TestHandler {
            closed: closed_flag.clone(),
            fragments: Arc::new(AtomicUsize::new(0)),
            archive_endpoint: cluster_arch,
            service0_recording_id: None,
        }),
    )
    .unwrap();
    assert_eq!(tm.state(), TransitionModuleState::Standby);

    assert!(ClusterMarkFileReader::open(&stby_dir.join("transition-mark.dat")).is_ok());

    tm.request_transition_as_member(1, Duration::from_millis(10));
    let dl = Instant::now() + Duration::from_secs(5);
    while tm.state() != TransitionModuleState::Consensus {
        tm.do_work().unwrap();
        assert!(
            Instant::now() < dl,
            "timed out transitioning standby -> consensus (state={:?}, err={:?})",
            tm.state(),
            tm.last_error()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let _svc_after = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&drv_dir)
            .cluster_dir(&new_cm_dir),
        NoOpService,
    )
    .ok();

    assert!(closed_flag.load(Ordering::Acquire), "sessions must close on transition");
    assert_eq!(
        std::fs::read_to_string(stby_dir.join("transition-state")).unwrap().trim(),
        "CONSENSUS"
    );
    assert!(new_cm_dir.join("recording.log").exists());

    // Run compiled aeron-cluster-tool `errors` & `describe-transition` subcommands directly against stby_dir!
    let tool_bin = env!("CARGO_BIN_EXE_aeron-cluster-tool");
    let out_desc = Command::new(tool_bin)
        .arg(&stby_dir)
        .arg("describe-transition")
        .output()
        .unwrap();
    assert!(out_desc.status.success(), "describe-transition failed: {:?}", out_desc);
    assert!(String::from_utf8_lossy(&out_desc.stdout).contains("TransitionState: CONSENSUS"));

    let out_errs = Command::new(tool_bin)
        .arg(&stby_dir)
        .arg("errors")
        .output()
        .unwrap();
    assert!(out_errs.status.success(), "errors failed: {:?}", out_errs);

    tm.close();

    // Test reset-standby CLI command moves recording.log aside.
    let reset_out = Command::new(tool_bin)
        .arg(&stby_dir)
        .arg("reset-standby")
        .output()
        .unwrap();
    assert!(reset_out.status.success());
    assert!(!stby_dir.join("recording.log").exists());
}

#[test]
fn standby_05_handler_rejects_empty_and_missing_archive_endpoint() {
    let dir = unique_dir("empty_handler");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(3);
    let cluster_cons = format!("127.0.0.1:{}", ports[0]);
    let cluster_ingress = format!("127.0.0.1:{}", ports[1]);
    let cluster_arch = format!("127.0.0.1:{}", ports[2]);

    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let cl_dir = dir.join("cluster");
    let stby_dir = dir.join("standby");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&drv_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&arch_dir)
        .control_channel(format!("aeron:udp?endpoint={cluster_arch}"))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

    let member_str = format!(
        "0,{cluster_ingress},{cluster_cons},{cluster_ingress},{cluster_ingress},{cluster_arch}"
    );
    let _cm = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&drv_dir)
            .cluster_dir(&cl_dir)
            .cluster_members(&member_str)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc"),
    )
    .unwrap();
    let _svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&drv_dir)
            .cluster_dir(&cl_dir),
        NoOpService,
    )
    .unwrap();

    let stby_ctx = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(1)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .standby_dir(&stby_dir)
        .cluster_consensus_endpoints(&cluster_cons)
        .response_endpoint("127.0.0.1:0")
        .standby_archive_endpoint(&cluster_arch);
    let mut agent =
        ClusterStandbyAgent::start(stby_ctx, Box::new(NoOpStandbyLogHandler)).unwrap();
    let err = agent.take_and_notify_standby_snapshot(1024);
    assert!(
        matches!(err, Err(ClusterError::InvalidState(_))),
        "empty handler result must be rejected instead of writing a placeholder: {err:?}"
    );
    assert!(agent.recording_log().latest_standby_snapshots(1).is_empty());
    agent.on_close();

    // Missing standby_archive_endpoint must also fail cleanly even for service_count = 0.
    let stby_dir2 = dir.join("standby_no_ep");
    let stby_ctx2 = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(2)
        .service_count(0)
        .aeron_dir(&drv_dir)
        .standby_dir(&stby_dir2)
        .cluster_consensus_endpoints(&cluster_cons)
        .response_endpoint("127.0.0.1:0");
    let mut agent2 =
        ClusterStandbyAgent::start(stby_ctx2, Box::new(NoOpStandbyLogHandler)).unwrap();
    let err2 = agent2.take_and_notify_standby_snapshot(0);
    assert!(matches!(err2, Err(ClusterError::InvalidState(_))));
    agent2.on_close();
}

#[derive(Clone)]
struct CountingService {
    snapshot_count: Arc<AtomicUsize>,
    msg_count: Arc<AtomicUsize>,
}

impl ClusteredService for CountingService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot: Option<&aeron_client::Image>) {}
    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _ts: i64) {}
    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _sid: i64,
        _ts: i64,
        _r: aeron_cluster::CloseReason,
    ) {
    }
    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        _ts: i64,
        data: &[u8],
        _h: &aeron_client::Header,
    ) {
        self.msg_count.fetch_add(1, Ordering::Relaxed);
        let _ = cluster.offer_session(cluster_session_id, data);
    }
    fn on_timer_event(&mut self, _cluster: &mut Cluster, _corr_id: i64, _ts: i64) {}
    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        snapshot_pub: &mut aeron_client::ExclusivePublication,
    ) {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            match snapshot_pub.offer(b"svc-snap-payload") {
                Ok(_) => break,
                Err(_) if Instant::now() < dl => std::thread::yield_now(),
                Err(e) => panic!("CountingService::on_take_snapshot offer failed: {e:?}"),
            }
        }
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
    }
    fn on_role_change(&mut self, _cluster: &mut Cluster, _new_role: ClusterRole) {}
    fn on_terminate(&mut self, _cluster: &mut Cluster) {}
    fn on_new_leadership_term_event(
        &mut self,
        _cluster: &mut Cluster,
        _term_id: i64,
        _log_pos: i64,
        _ts: i64,
        _base: i64,
        _leader_id: i32,
        _log_sid: i32,
        _tu: ClusterTimeUnit,
        _ver: i32,
    ) {
    }
}

#[test]
fn standby_06_attached_service_container_standby_snapshot_and_replication() {
    let dir = unique_dir("attached_stby");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(7);
    let cluster_ingress = format!("127.0.0.1:{}", ports[0]);
    let cluster_cons = format!("127.0.0.1:{}", ports[1]);
    let cluster_log = format!("127.0.0.1:{}", ports[2]);
    let cluster_catchup = format!("127.0.0.1:{}", ports[3]);
    let cluster_arch = format!("127.0.0.1:{}", ports[4]);
    let stby_arch = format!("127.0.0.1:{}", ports[5]);
    let target_arch = format!("127.0.0.1:{}", ports[6]);

    let leader_drv_dir = dir.join("leader_driver");
    let leader_arch_dir = dir.join("leader_archive");
    let leader_cl_dir = dir.join("leader_cluster");

    let stby_drv_dir = dir.join("standby_driver");
    let stby_arch_dir = dir.join("standby_archive");
    let stby_dir = dir.join("standby");

    let target_drv_dir = dir.join("target_driver");
    let target_arch_dir = dir.join("target_archive");

    let _leader_amd = launch_test_driver(&leader_drv_dir, &leader_arch_dir, &cluster_arch);

    let member_str = format!(
        "0,{cluster_ingress},{cluster_cons},{cluster_log},{cluster_catchup},{cluster_arch}"
    );
    let _cm = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&leader_drv_dir)
            .cluster_dir(&leader_cl_dir)
            .cluster_members(&member_str)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc")
            .pending_message_capacity(32)
            .accept_standby_snapshots(true),
    )
    .unwrap();

    let voter_snap_cnt = Arc::new(AtomicUsize::new(0));
    let voter_msg_cnt = Arc::new(AtomicUsize::new(0));
    let _voter_svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&leader_drv_dir)
            .cluster_dir(&leader_cl_dir),
        CountingService {
            snapshot_count: voter_snap_cnt.clone(),
            msg_count: voter_msg_cnt.clone(),
        },
    )
    .unwrap();

    // Wait for leader election & attach client, commit one message so log has real session + payload.
    let leader_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&leader_drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        let reader = leader_aeron.counters_reader();
        let role_cid = aeron_cluster::find_cluster_counter_id(
            &reader,
            aeron_common::counters::CLUSTER_NODE_ROLE_TYPE_ID,
            0,
        );
        let elec_cid = aeron_cluster::find_cluster_counter_id(
            &reader,
            aeron_common::counters::CLUSTER_ELECTION_STATE_TYPE_ID,
            0,
        );
        if role_cid >= 0
            && reader.get_counter_value(role_cid).unwrap_or(0) == 2
            && elec_cid >= 0
            && reader.get_counter_value(elec_cid).unwrap_or(-1)
                == aeron_cluster::ElectionState::Closed as i64
        {
            break;
        }
        assert!(Instant::now() < dl, "timed out waiting for cluster leader");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut client = AeronCluster::connect_ipc(&leader_drv_dir).unwrap();
    let msg_dl = Instant::now() + Duration::from_secs(5);
    loop {
        match client.offer(b"ping-standby") {
            Ok(_) => break,
            Err(_) if Instant::now() < msg_dl => {
                client.poll_egress();
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("client offer failed: {e}"),
        }
    }
    while voter_msg_cnt.load(Ordering::Acquire) < 1 {
        assert!(Instant::now() < msg_dl, "voter never applied client message");
        client.poll_egress();
        std::thread::sleep(Duration::from_millis(2));
    }

    // Separate standby media driver + archive + attached ClusteredServiceContainer!
    let _stby_amd = launch_test_driver(&stby_drv_dir, &stby_arch_dir, &stby_arch);

    let stby_ctx = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(1)
        .service_count(1)
        .aeron_dir(&stby_drv_dir)
        .standby_dir(&stby_dir)
        .cluster_consensus_endpoints(&cluster_cons)
        .response_endpoint("127.0.0.1:0")
        .standby_archive_endpoint(&stby_arch)
        .pending_message_capacity(32)
        .attach_service_containers(true)
        .standby_snapshots_enabled(true)
        .standby_snapshot_notifications_enabled(true);
    let mut stby_agent =
        ClusterStandbyAgent::start(stby_ctx, Box::new(NoOpStandbyLogHandler)).unwrap();

    let stby_snap_cnt = Arc::new(AtomicUsize::new(0));
    let stby_msg_cnt = Arc::new(AtomicUsize::new(0));
    let stby_svc = CountingService {
        snapshot_count: stby_snap_cnt.clone(),
        msg_count: stby_msg_cnt.clone(),
    };
    let stby_svc_ctx = ClusteredServiceContainerContext::new()
        .service_id(0)
        .aeron_dir(&stby_drv_dir)
        .cluster_dir(&stby_dir);
    let mut stby_svc_handle: Option<ClusteredServiceContainer> = None;

    let stby_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&stby_drv_dir)).unwrap();
    let s_dl = Instant::now() + Duration::from_secs(10);
    while stby_agent.state() != ClusterStandbyState::Standby || stby_msg_cnt.load(Ordering::Acquire) < 1
    {
        stby_agent.do_work().unwrap();
        if stby_svc_handle.is_none() {
            let reader = stby_aeron.counters_reader();
            if aeron_cluster::find_cluster_counter_id(
                &reader,
                aeron_common::counters::CLUSTER_RECOVERY_STATE_TYPE_ID,
                0,
            ) >= 0
            {
                stby_svc_handle =
                    Some(ClusteredServiceContainer::launch(stby_svc_ctx.clone(), stby_svc.clone()).unwrap());
            }
        }
        assert!(
            Instant::now() < s_dl,
            "timed out waiting for standby container replay (state={:?}, err={:?}, msgs={})",
            stby_agent.state(),
            stby_agent.last_error(),
            stby_msg_cnt.load(Ordering::Acquire)
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    // Trigger ToggleState::StandbySnapshot on leader.
    let leader_reader = leader_aeron.counters_reader();
    let toggle_cid = aeron_cluster::find_cluster_counter_id(
        &leader_reader,
        aeron_common::counters::CLUSTER_CONTROL_TOGGLE_TYPE_ID,
        0,
    );
    assert!(toggle_cid >= 0);
    let toggle_counter =
        aeron_common::concurrent::AtomicCounter::new(leader_reader.values_buffer(), toggle_cid)
            .unwrap();
    assert!(aeron_cluster::ToggleState::StandbySnapshot.toggle(&toggle_counter));

    // Wait for standby to take BOTH service 0 and CM -1 snapshots and notify leader.
    let snap_dl = Instant::now() + Duration::from_secs(10);
    while stby_agent.recording_log().latest_standby_snapshots(1).len() < 2 {
        stby_agent.do_work().unwrap();
        assert!(
            Instant::now() < snap_dl,
            "timed out waiting for attached standby snapshot (entries={:?}, err={:?}, log_pos={}, stby_snaps={}, voter_snaps={})",
            stby_agent.recording_log().latest_standby_snapshots(1),
            stby_agent.last_error(),
            stby_agent.log_position(),
            stby_snap_cnt.load(Ordering::Acquire),
            voter_snap_cnt.load(Ordering::Acquire)
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    assert_eq!(
        voter_snap_cnt.load(Ordering::Acquire),
        0,
        "voter service must NOT snapshot on STANDBY_SNAPSHOT barrier"
    );
    assert_eq!(stby_snap_cnt.load(Ordering::Acquire), 1);

    let snaps = stby_agent.recording_log().latest_standby_snapshots(1);
    let cm_entry = snaps
        .iter()
        .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        .expect("CM -1 standby snapshot must exist");
    let svc_entry = snaps
        .iter()
        .find(|e| e.service_id == 0)
        .expect("service 0 standby snapshot must exist");
    assert_ne!(
        cm_entry.recording_id,
        stby_agent.local_log_recording_id(),
        "CM -1 standby snapshot must be its own archive recording, not local_log_recording_id"
    );
    assert_eq!(svc_entry.log_position, cm_entry.log_position);
    assert_eq!(svc_entry.archive_endpoint, stby_arch);
    assert_eq!(cm_entry.archive_endpoint, stby_arch);

    // Verify leader received the StandbySnapshot notification (counter 232).
    let leader_stby_cid = aeron_cluster::find_cluster_counter_id(
        &leader_reader,
        aeron_common::counters::CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID,
        0,
    );
    let n_dl = Instant::now() + Duration::from_secs(5);
    while leader_reader.get_counter_value(leader_stby_cid).unwrap_or(0) < 1 {
        stby_agent.do_work().unwrap();
        assert!(Instant::now() < n_dl, "leader should record standby snapshot notification");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Decode the CM -1 recording directly from standby's archive and verify wire frames!
    let mut stby_arch_client = connect_local_archive(&stby_drv_dir, 71);
    let (rep_sid, rep_sub) = stby_arch_client
        .replay(
            cm_entry.recording_id,
            0,
            aeron_archive::NULL_LENGTH,
            aeron_common::channel_uri::IPC_CHANNEL,
            107,
        )
        .unwrap();
    let img_dl = Instant::now() + Duration::from_secs(5);
    let img = loop {
        if let Some(i) = rep_sub.image_by_session_id(rep_sid as i32) {
            break i;
        }
        assert!(Instant::now() < img_dl);
        std::thread::sleep(Duration::from_millis(2));
    };
    let mut seen_begin = false;
    let mut seen_cm = false;
    let mut seen_sess = false;
    let mut seen_tracker = false;
    let mut seen_end = false;
    let mut asm = aeron_cluster::SessionAssembler::new();
    while !seen_end {
        asm.poll(&rep_sub, 16, |data, _| {
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id == CLUSTER_SCHEMA_ID {
                    match sh.template_id {
                        TEMPLATE_SNAPSHOT_MARKER => {
                            let m = SnapshotMarker::decode(data).unwrap();
                            if m.mark == SnapshotMark::Begin {
                                seen_begin = true;
                            } else if m.mark == SnapshotMark::End {
                                seen_end = true;
                            }
                        }
                        TEMPLATE_CONSENSUS_MODULE => {
                            let cm = ConsensusModuleSnapshot::decode(data).unwrap();
                            assert_eq!(cm.pending_message_capacity, 32);
                            seen_cm = true;
                        }
                        TEMPLATE_CLUSTER_SESSION => {
                            let s = ClusterSessionSnapshot::decode(data).unwrap();
                            assert!(s.cluster_session_id >= 1);
                            seen_sess = true;
                        }
                        TEMPLATE_PENDING_MESSAGE_TRACKER => {
                            let t = PendingMessageTrackerSnapshot::decode(data).unwrap();
                            assert_eq!(t.service_id, 0);
                            assert_eq!(t.pending_message_capacity, 32);
                            seen_tracker = true;
                        }
                        _ => {}
                    }
                }
            }
        });
        assert!(Instant::now() < img_dl, "timed out reading standby CM -1 snapshot");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(img);
    let _ = stby_arch_client.stop_replay(rep_sid);
    drop(stby_arch_client);
    assert!(seen_begin && seen_cm && seen_sess && seen_tracker && seen_end);

    // Pre-replicate leader's recorded standby snapshots into a third archive + RecordingLog!
    let _target_amd = launch_test_driver(&target_drv_dir, &target_arch_dir, &target_arch);
    let mut target_arch_client = connect_local_archive(&target_drv_dir, 72);
    let repl_count = replicate_standby_snapshots_with_timeout(
        &leader_cl_dir,
        &mut target_arch_client,
        1,
        "aeron:udp?endpoint=127.0.0.1:0",
        "",
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(repl_count, 2);
    let leader_log = RecordingLog::open(&leader_cl_dir, false, 0).unwrap();
    let target_snaps = leader_log.latest_snapshots(1);
    assert_eq!(target_snaps.len(), 2);
    assert_eq!(target_snaps[0].service_id, CONSENSUS_MODULE_SERVICE_ID);
    assert_eq!(target_snaps[1].service_id, 0);
    assert_ne!(
        target_snaps[0].recording_id, target_snaps[1].recording_id,
        "CM -1 and service 0 snapshots must replicate to distinct recording IDs"
    );

    let target_recs = target_arch_client.list_recordings(0, 10).unwrap();
    assert_eq!(target_recs.len(), 2);
    for snap in &target_snaps {
        let rec = target_recs
            .iter()
            .find(|r| r.recording_id == snap.recording_id)
            .expect("replicated snapshot recording must exist in target archive");
        assert!(
            rec.stop_position > rec.start_position,
            "replicated recording {} must have non-empty data (start={}, stop={})",
            rec.recording_id,
            rec.start_position,
            rec.stop_position
        );
    }

    // Replay service 0's replicated snapshot from target_archive and verify Begin, End, and payload.
    let (svc_rep_sid, svc_rep_sub) = target_arch_client
        .replay(
            target_snaps[1].recording_id,
            0,
            aeron_archive::NULL_LENGTH,
            aeron_common::channel_uri::IPC_CHANNEL,
            108,
        )
        .unwrap();
    let svc_img_dl = Instant::now() + Duration::from_secs(5);
    let svc_img = loop {
        if let Some(i) = svc_rep_sub.image_by_session_id(svc_rep_sid as i32) {
            break i;
        }
        assert!(Instant::now() < svc_img_dl);
        std::thread::sleep(Duration::from_millis(2));
    };
    let mut seen_svc_begin = false;
    let mut seen_svc_end = false;
    let mut seen_svc_payload = false;
    let mut svc_asm = aeron_cluster::SessionAssembler::new();
    while !(seen_svc_begin && seen_svc_end && seen_svc_payload) {
        svc_asm.poll(&svc_rep_sub, 16, |data, _| {
            if seen_svc_end && data == b"svc-snap-payload" {
                seen_svc_payload = true;
            }
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id == CLUSTER_SCHEMA_ID
                    && sh.template_id == TEMPLATE_SNAPSHOT_MARKER
                {
                    let m = SnapshotMarker::decode(data).unwrap();
                    if m.mark == SnapshotMark::Begin {
                        seen_svc_begin = true;
                    } else if m.mark == SnapshotMark::End {
                        seen_svc_end = true;
                    }
                }
            }
        });
        assert!(
            Instant::now() < svc_img_dl,
            "timed out reading replicated service 0 snapshot (begin={seen_svc_begin}, end={seen_svc_end}, payload={seen_svc_payload})"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(svc_img);
    let _ = target_arch_client.stop_replay(svc_rep_sid);
    assert!(seen_svc_begin && seen_svc_end && seen_svc_payload);

    drop(stby_svc_handle);
    stby_agent.on_close();
}

#[test]
fn standby_07_replication_timeout_and_incomplete_set_leave_recording_log_clean() {
    let dir = unique_dir("repl_timeout");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(2);
    let dead_arch = format!("127.0.0.1:{}", ports[0]);
    let local_arch = format!("127.0.0.1:{}", ports[1]);

    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let cl_dir = dir.join("cluster");
    std::fs::create_dir_all(&cl_dir).unwrap();

    let _amd = launch_test_driver(&drv_dir, &arch_dir, &local_arch);
    let mut archive = connect_local_archive(&drv_dir, 75);

    // 1. Incomplete standby snapshot set (only CM -1, missing service 0) must fail without partial commit.
    {
        let mut rlog = RecordingLog::open(&cl_dir, true, 0).unwrap();
        rlog.append_standby_snapshot(10, 0, 0, 512, 100, CONSENSUS_MODULE_SERVICE_ID, &dead_arch)
            .unwrap();
    }
    let incomplete_err = replicate_standby_snapshots_with_timeout(
        &cl_dir,
        &mut archive,
        1,
        "aeron:udp?endpoint=127.0.0.1:0",
        "",
        Duration::from_millis(200),
    );
    assert!(matches!(incomplete_err, Err(ClusterError::InvalidState(_))));
    assert!(RecordingLog::open(&cl_dir, false, 0)
        .unwrap()
        .latest_snapshots(1)
        .is_empty());

    // 2. Complete standby snapshot metadata pointing at unreachable archive times out without committing ENTRY_TYPE_SNAPSHOT.
    {
        let mut rlog = RecordingLog::open(&cl_dir, true, 0).unwrap();
        rlog.append_standby_snapshot(11, 0, 0, 1024, 200, 0, &dead_arch)
            .unwrap();
        rlog.append_standby_snapshot(
            12,
            0,
            0,
            1024,
            200,
            CONSENSUS_MODULE_SERVICE_ID,
            &dead_arch,
        )
        .unwrap();
    }
    let timeout_err = replicate_standby_snapshots_with_timeout(
        &cl_dir,
        &mut archive,
        1,
        "aeron:udp?endpoint=127.0.0.1:0",
        "",
        Duration::from_millis(200),
    );
    assert!(
        matches!(timeout_err, Err(ClusterError::Timeout(_))),
        "expected Timeout error, got {timeout_err:?}"
    );
    let entries = RecordingLog::open(&cl_dir, false, 0).unwrap();
    assert!(
        !entries
            .entries()
            .iter()
            .any(|e| e.is_valid && e.entry_type == ENTRY_TYPE_SNAPSHOT),
        "timed-out replication must NEVER commit ENTRY_TYPE_SNAPSHOT"
    );
}

#[test]
fn standby_08_hardening_regressions() {
    // 1. AeronError::AgentTermination cleanly closes AgentInvoker and runs on_close().
    struct FatalAgent {
        closed: Arc<AtomicBool>,
    }
    impl Agent for FatalAgent {
        fn do_work(&mut self) -> CommonResult<usize> {
            Err(AeronError::AgentTermination("fatal stop".into()))
        }
        fn on_close(&mut self) {
            self.closed.store(true, Ordering::Release);
        }
        fn role_name(&self) -> &str {
            "fatal-agent"
        }
    }
    let closed_flag = Arc::new(AtomicBool::new(false));
    let mut invoker = AgentInvoker::new(
        FatalAgent {
            closed: closed_flag.clone(),
        },
        default_error_handler(),
    );
    assert_eq!(invoker.invoke(), 0);
    assert!(invoker.is_closed());
    assert!(closed_flag.load(Ordering::Acquire));

    // 2. ClusterStandbyContext validation & property parsing.
    let dir = unique_dir("standby_regressions");
    let _g = DirGuard(dir.clone());
    assert!(
        ClusterStandbyContext::new()
            .cluster_member_id(1)
            .cluster_consensus_endpoints("127.0.0.1:20001")
            .response_endpoint(":0")
            .standby_dir(&dir)
            .conclude()
            .is_err(),
        "bare ':0' wildcard must be rejected"
    );
    assert!(
        ClusterStandbyContext::new()
            .cluster_member_id(1)
            .cluster_consensus_endpoints("127.0.0.1:20001")
            .response_endpoint("127.0.0.1:0")
            .catchup_endpoint("127.0.0.1:21001")
            .cluster_consensus_response_endpoint("127.0.0.1:21001")
            .standby_dir(&dir)
            .conclude()
            .is_err(),
        "duplicate partial split endpoints must be rejected"
    );
    assert!(
        ClusterStandbyContext::new()
            .cluster_member_id(1)
            .cluster_consensus_endpoints("127.0.0.1:20001")
            .response_endpoint("127.0.0.1:0")
            .standby_consensus_endpoint("127.0.0.1:22001")
            .standby_archive_endpoint("127.0.0.1:22001")
            .standby_dir(&dir)
            .conclude()
            .is_err(),
        "equal standby consensus & archive endpoints must be rejected"
    );
    assert!(
        ClusterStandbyContext::new()
            .cluster_member_id(1)
            .cluster_consensus_endpoints("127.0.0.1:20001")
            .response_endpoint("127.0.0.1:0")
            .backup_interval_ns(0)
            .standby_dir(&dir)
            .conclude()
            .is_err(),
        "non-positive backup_interval_ns must be rejected"
    );

    let mut store = PropertyStore::new();
    store.set_override("aeron.cluster.member.id", "4");
    store.set_override("aeron.cluster.service.count", "3");
    store.set_override("aeron.cluster.consensus.endpoints", "127.0.0.1:20001");
    store.set_override("aeron.cluster.standby.response.endpoint", "127.0.0.1:0");
    store.set_override("aeron.cluster.remote.archive.control.stream.id", "42");
    store.set_override("aeron.cluster.standby.snapshot.notification.timeout", "3s");
    store.set_override("aeron.cluster.standby.consensus.endpoint", "   ");
    let parsed_stby = ClusterStandbyContext::from_properties(&store).unwrap();
    assert_eq!(parsed_stby.service_count, 3);
    assert_eq!(parsed_stby.remote_archive_control_stream_id, 42);
    assert_eq!(
        parsed_stby.standby_snapshot_notification_timeout_ns,
        3_000_000_000
    );
    assert_eq!(parsed_stby.standby_consensus_endpoint, None);

    // 3. ClusterMember 5-8 field parse + (None, Some(egressResp)) round-trip.
    let parsed_5 = ClusterMember::parse("0,in0:9000,cons0:9001,log0:9002,catch0:9003").unwrap();
    assert_eq!(parsed_5.len(), 1);
    assert_eq!(parsed_5[0].archive_endpoint, "");
    assert_eq!(parsed_5[0].archive_response_endpoint, None);
    let parsed_8 = ClusterMember::parse(
        "0,in0:9000,cons0:9001,log0:9002,catch0:9003,arch0:8010,,eg0:9009",
    )
    .unwrap();
    assert_eq!(parsed_8[0].archive_response_endpoint, None);
    assert_eq!(parsed_8[0].egress_response_endpoint.as_deref(), Some("eg0:9009"));
    let re_encoded = ClusterMember::encode_as_string(&parsed_8);
    assert_eq!(
        re_encoded,
        "0,in0:9000,cons0:9001,log0:9002,catch0:9003,arch0:8010,,eg0:9009"
    );

    // 4. ConsensusModuleContext standby_member_ids disjoint check + apply_property_store.
    let mut cm_store = PropertyStore::new();
    cm_store.set_override(
        "aeron.cluster.members",
        "0,in0:9000,cons0:9001,log0:9002,catch0:9003,arch0:8010",
    );
    cm_store.set_override("aeron.cluster.accept.standby.snapshots", "true");
    cm_store.set_override("aeron.cluster.standby.member.ids", "3, 4");
    cm_store.set_override("aeron.cluster.member.endpoints", "nodeA:9000,nodeB:9000");
    cm_store.set_override("aeron.cluster.cycle.threshold", "75ms");
    let mut cm_ctx = ConsensusModuleContext::new().cluster_dir(dir.join("cm_props"));
    cm_ctx.apply_property_store(&cm_store);
    assert!(cm_ctx.accept_standby_snapshots);
    assert_eq!(cm_ctx.standby_member_ids, vec![3, 4]);
    assert_eq!(
        cm_ctx.member_endpoints.as_deref(),
        Some("nodeA:9000,nodeB:9000")
    );
    assert_eq!(cm_ctx.cycle_threshold_ns, 75_000_000);
    assert!(cm_ctx.conclude().is_ok());

    let mut overlapping = ConsensusModuleContext::new()
        .cluster_dir(dir.join("cm_overlap"))
        .cluster_members("0,in0:9000,cons0:9001,log0:9002,catch0:9003,arch0:8010")
        .standby_member_ids(vec![0]);
    assert!(overlapping.conclude().is_err());

    // 5. RecordingLog standby helpers & whitespace rejection.
    let reclog_dir = dir.join("reclog_gen");
    {
        let mut log = RecordingLog::open(&reclog_dir, true, 0).unwrap();
        assert!(log
            .append_standby_snapshot(1, 0, 0, 100, 10, -1, "   \t ")
            .is_err());
        log.append_standby_snapshot(10, 0, 0, 128, 100, 0, "stby:8010")
            .unwrap();
        log.append_standby_snapshot(11, 0, 0, 128, 100, -1, "stby:8010")
            .unwrap();
        log.append_standby_snapshot(12, 1, 128, 256, 200, -1, "stby:8010")
            .unwrap();
    }
    let reopened = RecordingLog::open_read_only(&reclog_dir).unwrap();
    let gens = reopened.standby_snapshot_generations(1);
    assert_eq!(gens.len(), 2);
    assert_eq!(gens[0][0].log_position, 256);
    assert!(!RecordingLog::is_complete_snapshot_set(&gens[0], 1));
    assert_eq!(gens[1][0].log_position, 128);
    assert!(RecordingLog::is_complete_snapshot_set(&gens[1], 1));

    // 6. aeron-cluster-tool CLI strict validation, STANDBY_SNAPSHOT label, and sibling invalidation.
    let tool_bin = env!("CARGO_BIN_EXE_aeron-cluster-tool");
    let bad_flag = Command::new(tool_bin)
        .args([reclog_dir.to_str().unwrap(), "describe", "--bogus"])
        .output()
        .unwrap();
    assert!(!bad_flag.status.success());

    let bad_dur = Command::new(tool_bin)
        .args([
            "-Daeron.cluster.tool.timeout=notaduration",
            reclog_dir.to_str().unwrap(),
            "recording-log",
        ])
        .output()
        .unwrap();
    assert!(!bad_dur.status.success());

    let missing_dir = dir.join("does_not_exist");
    let desc_missing = Command::new(tool_bin)
        .args([missing_dir.to_str().unwrap(), "describe"])
        .output()
        .unwrap();
    assert!(!desc_missing.status.success());

    let no_mark_trans = Command::new(tool_bin)
        .args([reclog_dir.to_str().unwrap(), "transition"])
        .output()
        .unwrap();
    assert!(!no_mark_trans.status.success());

    let desc_ok = Command::new(tool_bin)
        .args([reclog_dir.to_str().unwrap(), "describe"])
        .output()
        .unwrap();
    assert!(desc_ok.status.success());
    let desc_stdout = String::from_utf8_lossy(&desc_ok.stdout);
    assert!(desc_stdout.contains("type=STANDBY_SNAPSHOT"));

    // Invalidate newest standby snapshot (pos=256), then invalidate complete sibling set (pos=128).
    let inv1 = Command::new(tool_bin)
        .args([reclog_dir.to_str().unwrap(), "invalidate-latest-snapshot"])
        .output()
        .unwrap();
    assert!(inv1.status.success());
    let inv2 = Command::new(tool_bin)
        .args([reclog_dir.to_str().unwrap(), "invalidate-latest-snapshot"])
        .output()
        .unwrap();
    assert!(inv2.status.success());
    let after_inv = RecordingLog::open_read_only(&reclog_dir).unwrap();
    assert!(after_inv.standby_snapshot_generations(1).is_empty());
    assert!(after_inv
        .entries()
        .iter()
        .all(|e| !e.is_valid));

    // 7. AeronCluster::connect rejects is_ingress_exclusive = false.
    let mut non_excl_ctx = AeronClusterContext::new().aeron_dir(dir.join("unused_drv"));
    non_excl_ctx.is_ingress_exclusive = false;
    let non_excl = AeronCluster::connect(non_excl_ctx);
    assert!(matches!(non_excl, Err(ClusterError::Configuration(_))));

    // 8. Live fail-closed missing CM -1 recording & invalid target_member_id pre-teardown check.
    let ports = alloc_udp_ports(3);
    let drv_dir = dir.join("live_drv");
    let arch_dir = dir.join("live_arch");
    let missing_stby_dir = dir.join("missing_rec_stby");
    let _amd = launch_test_driver(
        &drv_dir,
        &arch_dir,
        &format!("127.0.0.1:{}", ports[0]),
    );
    {
        let mut log = RecordingLog::open(&missing_stby_dir, true, 0).unwrap();
        log.append_snapshot(999_999, 0, 0, 64, 1, CONSENSUS_MODULE_SERVICE_ID)
            .unwrap();
    }
    let missing_res = ClusterStandbyAgent::start(
        ClusterStandbyContext::new()
            .cluster_id(0)
            .cluster_member_id(5)
            .aeron_dir(&drv_dir)
            .standby_dir(&missing_stby_dir)
            .cluster_consensus_endpoints(format!("127.0.0.1:{}", ports[1]))
            .response_endpoint("127.0.0.1:0"),
        Box::new(NoOpStandbyLogHandler),
    );
    assert!(
        matches!(missing_res, Err(ClusterError::InvalidState(_))),
        "ClusterStandbyAgent::start must fail closed on missing local CM snapshot recording"
    );

    let tm_dir = dir.join("tm_invalid_target");
    let mut tm = TransitionModule::launch(
        TransitionModuleContext::new(
            ConsensusModuleContext::new()
                .cluster_id(0)
                .member_id(0)
                .aeron_dir(&drv_dir)
                .cluster_dir(dir.join("tm_new_cm"))
                .cluster_members(format!(
                    "0,127.0.0.1:{0},127.0.0.1:{1},127.0.0.1:{0},127.0.0.1:{0},127.0.0.1:{2}",
                    ports[2], ports[1], ports[0]
                )),
            ClusterStandbyContext::new()
                .cluster_id(0)
                .cluster_member_id(6)
                .aeron_dir(&drv_dir)
                .standby_dir(&tm_dir)
                .cluster_consensus_endpoints(format!("127.0.0.1:{}", ports[1]))
                .response_endpoint("127.0.0.1:0"),
        ),
        Box::new(NoOpStandbyLogHandler),
    )
    .unwrap();
    tm.request_transition_as_member(99, Duration::ZERO);
    let trans_err = tm.do_work();
    assert!(
        matches!(trans_err, Err(ClusterError::Configuration(_))),
        "transition to unknown target_member_id must fail with Configuration: {trans_err:?}"
    );
    assert_eq!(tm.state(), TransitionModuleState::Closed);
    tm.close();
}

#[derive(Clone)]
struct DrSnapshotService {
    total: Arc<AtomicI64>,
    snapshot_count: Arc<AtomicUsize>,
    msg_count: Arc<AtomicUsize>,
}

impl DrSnapshotService {
    fn new() -> Self {
        Self {
            total: Arc::new(AtomicI64::new(0)),
            snapshot_count: Arc::new(AtomicUsize::new(0)),
            msg_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ClusteredService for DrSnapshotService {
    fn on_start(&mut self, _cluster: &mut Cluster, snapshot: Option<&aeron_client::Image>) {
        if let Some(img) = snapshot {
            let dl = Instant::now() + Duration::from_secs(5);
            while !img.is_end_of_stream() && !img.is_closed() && Instant::now() < dl {
                let n = img.poll(
                    |data, _| {
                        if data.len() >= 8 {
                            let v = i64::from_le_bytes(data[0..8].try_into().unwrap());
                            self.total.store(v, Ordering::SeqCst);
                        }
                    },
                    16,
                );
                if n == 0 {
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
    }

    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _ts: i64) {}

    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _sid: i64,
        _ts: i64,
        _r: aeron_cluster::CloseReason,
    ) {
    }

    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        _ts: i64,
        data: &[u8],
        _h: &aeron_client::Header,
    ) {
        let delta = if data.len() >= 8 {
            i64::from_le_bytes(data[0..8].try_into().unwrap())
        } else {
            1
        };
        let next = self.total.fetch_add(delta, Ordering::SeqCst) + delta;
        self.msg_count.fetch_add(1, Ordering::SeqCst);
        if cluster.role() == ClusterRole::Leader {
            let reply = format!("TOTAL={next}");
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                match cluster.offer_session(cluster_session_id, reply.as_bytes()) {
                    Ok(_) => break,
                    Err(_) if Instant::now() < dl => std::thread::sleep(Duration::from_micros(200)),
                    Err(_) => break,
                }
            }
        }
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, _corr_id: i64, _ts: i64) {}

    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        snapshot_pub: &mut aeron_client::ExclusivePublication,
    ) {
        let val = self.total.load(Ordering::SeqCst).to_le_bytes();
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            match snapshot_pub.offer(&val) {
                Ok(_) => break,
                Err(_) if Instant::now() < dl => std::thread::yield_now(),
                Err(e) => panic!("DrSnapshotService::on_take_snapshot offer failed: {e:?}"),
            }
        }
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
    }

    fn on_role_change(&mut self, _cluster: &mut Cluster, _new_role: ClusterRole) {}
    fn on_terminate(&mut self, _cluster: &mut Cluster) {}
    fn on_new_leadership_term_event(
        &mut self,
        _cluster: &mut Cluster,
        _term_id: i64,
        _log_pos: i64,
        _ts: i64,
        _base: i64,
        _leader_id: i32,
        _log_sid: i32,
        _tu: ClusterTimeUnit,
        _ver: i32,
    ) {
    }
}

fn launch_persistent_test_driver(
    drv_dir: &std::path::Path,
    arch_dir: &std::path::Path,
    arch_endpoint: &str,
    repl_endpoint: &str,
    delete_archive_on_start: bool,
) -> ArchivingMediaDriver {
    let mut a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(arch_dir)
        .control_channel(format!("aeron:udp?endpoint={arch_endpoint}"))
        .control_stream_id(aeron_archive::codecs::CONTROL_STREAM_ID_DEFAULT)
        .recording_events_enabled(false)
        .segment_file_length(128 * 1024)
        .delete_archive_on_start(delete_archive_on_start);
    if !repl_endpoint.is_empty() {
        a_ctx = a_ctx.replication_channel(format!("aeron:udp?endpoint={repl_endpoint}"));
    }
    ArchivingMediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(drv_dir)
            .small_buffers()
            .set_publication_term_buffer_length(64 * 1024)
            .set_ipc_term_buffer_length(64 * 1024)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
        a_ctx,
    )
    .unwrap()
}

fn read_node_status(aeron: &Aeron, cluster_id: i32) -> Option<(ClusterRole, ElectionState, i64)> {
    let reader = aeron.counters_reader();
    let role_cid = aeron_cluster::find_cluster_counter_id(
        &reader,
        aeron_common::counters::CLUSTER_NODE_ROLE_TYPE_ID,
        cluster_id,
    );
    let elec_cid = aeron_cluster::find_cluster_counter_id(
        &reader,
        aeron_common::counters::CLUSTER_ELECTION_STATE_TYPE_ID,
        cluster_id,
    );
    let term_cid = aeron_cluster::find_cluster_counter_id(
        &reader,
        aeron_common::counters::CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID,
        cluster_id,
    );
    if role_cid < 0 || elec_cid < 0 || term_cid < 0 {
        return None;
    }
    let role = ClusterRole::from_i64(reader.get_counter_value(role_cid).ok()?);
    let elec = ElectionState::from_i64(reader.get_counter_value(elec_cid).ok()?);
    let term = reader.get_counter_value(term_cid).ok()?;
    Some((role, elec, term))
}

fn send_expect_reply_dr(client: &mut AeronCluster, payload: &[u8], timeout: Duration) -> Vec<u8> {
    let dl = Instant::now() + timeout;
    loop {
        match client.offer(payload) {
            Ok(_) => break,
            Err(_) if Instant::now() < dl => {
                for _ in client.poll_egress() {}
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("client offer failed: {e}"),
        }
    }
    while Instant::now() < dl {
        for ev in client.poll_egress() {
            if let EgressEvent::Message { data, .. } = ev {
                return data;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for DR client reply");
}

fn produce_standby_snapshots(
    root: &std::path::Path,
    initial_delta: i64,
) -> (ArchivingMediaDriver, Vec<aeron_cluster::RecordingLogEntry>) {
    let ports = alloc_udp_ports(6);
    let cluster_ingress = format!("127.0.0.1:{}", ports[0]);
    let cluster_cons = format!("127.0.0.1:{}", ports[1]);
    let cluster_log = format!("127.0.0.1:{}", ports[2]);
    let cluster_catchup = format!("127.0.0.1:{}", ports[3]);
    let cluster_arch = format!("127.0.0.1:{}", ports[4]);
    let stby_arch = format!("127.0.0.1:{}", ports[5]);

    let leader_drv_dir = root.join("primary_driver");
    let leader_arch_dir = root.join("primary_archive");
    let leader_cl_dir = root.join("primary_cluster");

    let stby_drv_dir = root.join("standby_driver");
    let stby_arch_dir = root.join("standby_archive");
    let stby_dir = root.join("standby_cluster");

    let leader_amd = launch_test_driver(&leader_drv_dir, &leader_arch_dir, &cluster_arch);
    let member_str = format!(
        "0,{cluster_ingress},{cluster_cons},{cluster_log},{cluster_catchup},{cluster_arch}"
    );
    let mut cm = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&leader_drv_dir)
            .cluster_dir(&leader_cl_dir)
            .cluster_members(&member_str)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc")
            .pending_message_capacity(32)
            .accept_standby_snapshots(true),
    )
    .unwrap();
    let leader_svc_state = DrSnapshotService::new();
    let mut leader_svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&leader_drv_dir)
            .cluster_dir(&leader_cl_dir),
        leader_svc_state.clone(),
    )
    .unwrap();

    let leader_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&leader_drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while !matches!(
        read_node_status(&leader_aeron, 0),
        Some((ClusterRole::Leader, ElectionState::Closed, _))
    ) {
        assert!(Instant::now() < dl, "primary leader did not become ready");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut client = AeronCluster::connect_ipc(&leader_drv_dir).unwrap();
    let reply = send_expect_reply_dr(&mut client, &initial_delta.to_le_bytes(), Duration::from_secs(5));
    assert_eq!(reply, format!("TOTAL={initial_delta}").as_bytes());

    let stby_amd = launch_test_driver(&stby_drv_dir, &stby_arch_dir, &stby_arch);
    let stby_ctx = ClusterStandbyContext::new()
        .cluster_id(0)
        .cluster_member_id(1)
        .service_count(1)
        .aeron_dir(&stby_drv_dir)
        .standby_dir(&stby_dir)
        .cluster_consensus_endpoints(&cluster_cons)
        .response_endpoint("127.0.0.1:0")
        .standby_archive_endpoint(&stby_arch)
        .pending_message_capacity(32)
        .attach_service_containers(true)
        .standby_snapshots_enabled(true)
        .standby_snapshot_notifications_enabled(true);
    let mut stby_agent =
        ClusterStandbyAgent::start(stby_ctx, Box::new(NoOpStandbyLogHandler)).unwrap();

    let stby_svc_state = DrSnapshotService::new();
    let stby_svc_ctx = ClusteredServiceContainerContext::new()
        .service_id(0)
        .aeron_dir(&stby_drv_dir)
        .cluster_dir(&stby_dir);
    let mut stby_svc_handle: Option<ClusteredServiceContainer> = None;

    let stby_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&stby_drv_dir)).unwrap();
    let s_dl = Instant::now() + Duration::from_secs(10);
    while stby_agent.state() != ClusterStandbyState::Standby
        || stby_svc_state.msg_count.load(Ordering::SeqCst) < 1
    {
        stby_agent.do_work().unwrap();
        if stby_svc_handle.is_none() {
            let reader = stby_aeron.counters_reader();
            if aeron_cluster::find_cluster_counter_id(
                &reader,
                aeron_common::counters::CLUSTER_RECOVERY_STATE_TYPE_ID,
                0,
            ) >= 0
            {
                stby_svc_handle = Some(
                    ClusteredServiceContainer::launch(
                        stby_svc_ctx.clone(),
                        stby_svc_state.clone(),
                    )
                    .unwrap(),
                );
            }
        }
        assert!(Instant::now() < s_dl, "standby did not catch up");
        std::thread::sleep(Duration::from_millis(2));
    }

    let leader_reader = leader_aeron.counters_reader();
    let toggle_cid = aeron_cluster::find_cluster_counter_id(
        &leader_reader,
        aeron_common::counters::CLUSTER_CONTROL_TOGGLE_TYPE_ID,
        0,
    );
    assert!(toggle_cid >= 0);
    let toggle_counter =
        aeron_common::concurrent::AtomicCounter::new(leader_reader.values_buffer(), toggle_cid)
            .unwrap();
    assert!(aeron_cluster::ToggleState::StandbySnapshot.toggle(&toggle_counter));

    let snap_dl = Instant::now() + Duration::from_secs(10);
    while stby_agent.recording_log().latest_standby_snapshots(1).len() < 2 {
        stby_agent.do_work().unwrap();
        assert!(Instant::now() < snap_dl, "standby snapshot was not taken");
        std::thread::sleep(Duration::from_millis(2));
    }
    let snaps = stby_agent.recording_log().latest_standby_snapshots(1);
    assert_eq!(snaps.len(), 2);

    drop(client);
    if let Some(mut s) = stby_svc_handle.take() {
        s.close();
    }
    stby_agent.on_close();
    leader_svc.close();
    cm.close();
    drop(leader_aeron);
    drop(stby_aeron);
    drop(leader_amd);

    (stby_amd, snaps)
}

#[test]
fn standby_09_snapshot_only_cold_boot_non_zero_position_and_restart() {
    let dir = unique_dir("cold_boot_single");
    let _g = DirGuard(dir.clone());

    let (_stby_amd, snaps) = produce_standby_snapshots(&dir, 42);
    let cm_snap = snaps
        .iter()
        .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        .unwrap();
    let svc_snap = snaps.iter().find(|e| e.service_id == 0).unwrap();
    let snap_pos = cm_snap.log_position;
    let snap_term = cm_snap.leadership_term_id;
    assert!(snap_pos > 0, "snapshot log_position must be non-zero");

    // Brand-new DR node with an empty archive and a RecordingLog containing ONLY standby snapshots.
    let dr_ports = alloc_udp_ports(5);
    let dr_arch = format!("127.0.0.1:{}", dr_ports[4]);
    let dr_members = format!(
        "0,127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
        dr_ports[0], dr_ports[1], dr_ports[2], dr_ports[3], dr_ports[4]
    );
    let dr_drv_dir = dir.join("dr_driver");
    let dr_arch_dir = dir.join("dr_archive");
    let dr_cl_dir = dir.join("dr_cluster");

    {
        let mut log = RecordingLog::open(&dr_cl_dir, true, 0).unwrap();
        for e in [svc_snap, cm_snap] {
            log.append_standby_snapshot(
                e.recording_id,
                e.leadership_term_id,
                e.term_base_log_position,
                e.log_position,
                e.timestamp,
                e.service_id,
                &e.archive_endpoint,
            )
            .unwrap();
        }
    }

    let dr_amd = launch_persistent_test_driver(&dr_drv_dir, &dr_arch_dir, &dr_arch, "", true);
    let mut dr_cm = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir)
            .cluster_members(&dr_members)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc")
            .delete_dir_on_start(false)
            .close_recovered_sessions_on_start(true)
            .accept_standby_snapshots(true)
            .fail_on_standby_snapshot_replication_error(true),
    )
    .unwrap();
    let dr_svc_state = DrSnapshotService::new();
    let mut dr_svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir),
        dr_svc_state.clone(),
    )
    .unwrap();

    let dr_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&dr_drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(10);
    while !matches!(
        read_node_status(&dr_aeron, 0),
        Some((ClusterRole::Leader, ElectionState::Closed, _))
    ) {
        assert!(Instant::now() < dl, "DR leader did not reach Closed");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        dr_svc_state.total.load(Ordering::SeqCst),
        42,
        "DR service must restore pre-DR snapshot state"
    );

    let mut client = AeronCluster::connect_ipc(&dr_drv_dir).unwrap();
    let reply = send_expect_reply_dr(&mut client, &10i64.to_le_bytes(), Duration::from_secs(5));
    assert_eq!(reply, b"TOTAL=52");

    let dr_log = RecordingLog::open_read_only(&dr_cl_dir).unwrap();
    let dr_term = dr_log
        .find_last_term()
        .expect("DR cold boot must record ENTRY_TYPE_TERM");
    assert!(
        dr_term.leadership_term_id > snap_term,
        "DR term {} must advance past snapshot term {}",
        dr_term.leadership_term_id,
        snap_term
    );
    assert_eq!(
        dr_term.term_base_log_position, snap_pos,
        "DR term must start at snapshot log_position={snap_pos}, not 0"
    );
    let dr_log_rec_id = dr_term.recording_id;

    let mut dr_arch_client = connect_local_archive(&dr_drv_dir, 91);
    let rec_desc = dr_arch_client
        .list_recording(dr_log_rec_id)
        .unwrap()
        .expect("DR log recording must exist in archive");
    assert_eq!(
        rec_desc.start_position, snap_pos,
        "DR archive recording must start at snap_pos={snap_pos}, got {}",
        rec_desc.start_position
    );
    let max_rec_pos = dr_arch_client
        .get_max_recorded_position(dr_log_rec_id)
        .unwrap();
    assert!(
        max_rec_pos > snap_pos,
        "DR recording must advance past snap_pos={snap_pos}, got {max_rec_pos}"
    );

    // Cleanly shut down DR node and wait for its recording to stop before testing persistent restart.
    drop(client);
    dr_svc.close();
    dr_cm.close();
    let _ = dr_arch_client.stop_recording_by_identity(dr_log_rec_id);
    let stop_dl = Instant::now() + Duration::from_secs(5);
    let prev_stop_pos = loop {
        let d = dr_arch_client
            .list_recording(dr_log_rec_id)
            .unwrap()
            .unwrap();
        if d.stop_position != aeron_archive::NULL_POSITION {
            break d.stop_position;
        }
        assert!(Instant::now() < stop_dl, "DR log recording did not stop");
        std::thread::sleep(Duration::from_millis(5));
    };

    let plan = RecordingLog::open_read_only(&dr_cl_dir)
        .unwrap()
        .create_recovery_plan(&mut dr_arch_client, 1)
        .unwrap();
    assert_eq!(
        plan.appended_log_position, prev_stop_pos,
        "recovery plan must not double-count snap_pos on restart"
    );

    drop(dr_arch_client);
    drop(dr_aeron);
    drop(dr_amd);

    // Restart DR node against the persisted archive and cluster directory.
    let dr_amd2 = launch_persistent_test_driver(&dr_drv_dir, &dr_arch_dir, &dr_arch, "", false);
    let mut dr_cm2 = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir)
            .cluster_members(&dr_members)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc")
            .delete_dir_on_start(false)
            .close_recovered_sessions_on_start(true)
            .accept_standby_snapshots(true)
            .fail_on_standby_snapshot_replication_error(true),
    )
    .unwrap();
    let dr_svc_state2 = DrSnapshotService::new();
    let mut dr_svc2 = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir),
        dr_svc_state2.clone(),
    )
    .unwrap();

    let dr_aeron2 =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&dr_drv_dir)).unwrap();
    let dl2 = Instant::now() + Duration::from_secs(10);
    while !matches!(
        read_node_status(&dr_aeron2, 0),
        Some((ClusterRole::Leader, ElectionState::Closed, _))
    ) {
        assert!(Instant::now() < dl2, "restarted DR leader did not reach Closed");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut client2 = AeronCluster::connect_ipc(&dr_drv_dir).unwrap();
    let reply2 = send_expect_reply_dr(&mut client2, &8i64.to_le_bytes(), Duration::from_secs(5));
    assert_eq!(
        reply2, b"TOTAL=60",
        "restarted DR node must replay post-DR write (42+10=52) then apply +8 -> 60"
    );

    let dr_log2 = RecordingLog::open_read_only(&dr_cl_dir).unwrap();
    let dr_term2 = dr_log2.find_last_term().unwrap();
    assert_eq!(
        dr_term2.recording_id, dr_log_rec_id,
        "restarted DR leader must extend the same log recording_id"
    );
    assert_eq!(
        dr_term2.term_base_log_position, prev_stop_pos,
        "restarted DR term must start at prev_stop_pos={prev_stop_pos}"
    );

    drop(client2);
    dr_svc2.close();
    dr_cm2.close();
    drop(dr_aeron2);
    drop(dr_amd2);
}

#[test]
fn standby_10_snapshot_only_cold_boot_ignores_colliding_stale_term_entry() {
    let dir = unique_dir("cold_boot_stale_term");
    let _g = DirGuard(dir.clone());

    let (_stby_amd, snaps) = produce_standby_snapshots(&dir, 42);
    let cm_snap = snaps
        .iter()
        .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        .unwrap();
    let svc_snap = snaps.iter().find(|e| e.service_id == 0).unwrap();
    let snap_pos = cm_snap.log_position;
    assert!(snap_pos > 0);

    let dr_ports = alloc_udp_ports(5);
    let dr_arch = format!("127.0.0.1:{}", dr_ports[4]);
    let dr_members = format!(
        "0,127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
        dr_ports[0], dr_ports[1], dr_ports[2], dr_ports[3], dr_ports[4]
    );
    let dr_drv_dir = dir.join("dr_driver");
    let dr_arch_dir = dir.join("dr_archive");
    let dr_cl_dir = dir.join("dr_cluster");

    // Seed recording.log with a stale copied ENTRY_TYPE_TERM (recording_id=0) BEFORE the standby
    // snapshots; the empty DR archive will assign recording_id 0 and 1 to the replicated snapshots.
    {
        let mut log = RecordingLog::open(&dr_cl_dir, true, 0).unwrap();
        log.append_term(0, 0, 0, 1000).unwrap();
        for e in [svc_snap, cm_snap] {
            log.append_standby_snapshot(
                e.recording_id,
                e.leadership_term_id,
                e.term_base_log_position,
                e.log_position,
                e.timestamp,
                e.service_id,
                &e.archive_endpoint,
            )
            .unwrap();
        }
    }

    let _dr_amd = launch_persistent_test_driver(&dr_drv_dir, &dr_arch_dir, &dr_arch, "", true);
    let mut dr_cm = ConsensusModule::launch(
        ConsensusModuleContext::new()
            .cluster_id(0)
            .member_id(0)
            .appointed_leader_id(0)
            .service_count(1)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir)
            .cluster_members(&dr_members)
            .ingress_channel("aeron:ipc")
            .log_channel("aeron:ipc")
            .delete_dir_on_start(false)
            .close_recovered_sessions_on_start(true)
            .accept_standby_snapshots(true)
            .fail_on_standby_snapshot_replication_error(true),
    )
    .unwrap();
    let dr_svc_state = DrSnapshotService::new();
    let mut dr_svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&dr_drv_dir)
            .cluster_dir(&dr_cl_dir),
        dr_svc_state.clone(),
    )
    .unwrap();

    let dr_aeron =
        Aeron::connect(aeron_client::Context::new().set_aeron_dir(&dr_drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(10);
    while !matches!(
        read_node_status(&dr_aeron, 0),
        Some((ClusterRole::Leader, ElectionState::Closed, _))
    ) {
        assert!(Instant::now() < dl, "DR leader did not reach Closed");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut client = AeronCluster::connect_ipc(&dr_drv_dir).unwrap();
    let reply = send_expect_reply_dr(&mut client, &5i64.to_le_bytes(), Duration::from_secs(5));
    assert_eq!(reply, b"TOTAL=47");

    let dr_log = RecordingLog::open_read_only(&dr_cl_dir).unwrap();
    let dr_term = dr_log.find_last_term().unwrap();
    assert_eq!(dr_term.term_base_log_position, snap_pos);
    let snap_rec_ids: Vec<i64> = dr_log
        .latest_snapshots(1)
        .into_iter()
        .map(|s| s.recording_id)
        .collect();
    assert!(
        !snap_rec_ids.contains(&dr_term.recording_id),
        "new DR log recording_id {} must not collide with snapshot recordings {:?}",
        dr_term.recording_id,
        snap_rec_ids
    );

    let mut dr_arch_client = connect_local_archive(&dr_drv_dir, 92);
    let rec_desc = dr_arch_client
        .list_recording(dr_term.recording_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_desc.start_position, snap_pos);

    drop(client);
    dr_svc.close();
    dr_cm.close();
}

#[test]
fn standby_11_three_node_udp_snapshot_only_cold_boot() {
    let dir = unique_dir("cold_boot_3node");
    let _g = DirGuard(dir.clone());

    let (_stby_amd, snaps) = produce_standby_snapshots(&dir, 42);
    let cm_snap = snaps
        .iter()
        .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        .unwrap();
    let svc_snap = snaps.iter().find(|e| e.service_id == 0).unwrap();
    let snap_pos = cm_snap.log_position;
    let snap_term = cm_snap.leadership_term_id;
    assert!(snap_pos > 0);

    let ports = alloc_udp_ports(22);
    let ingress_ports = &ports[0..3];
    let cons_ports = &ports[3..6];
    let log_ports = &ports[6..9];
    let catchup_ports = &ports[9..12];
    let arch_ports = &ports[12..15];
    let repl_ports = &ports[15..18];
    let src_resp_ports = &ports[18..21];
    let client_egress_port = ports[21];

    let members_str = (0..3)
        .map(|i| {
            format!(
                "{i},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
                ingress_ports[i], cons_ports[i], log_ports[i], catchup_ports[i], arch_ports[i]
            )
        })
        .collect::<Vec<_>>()
        .join("|");

    let mut amds = Vec::new();
    let mut cms = Vec::new();
    let mut svcs = Vec::new();
    let mut svc_states = Vec::new();
    let mut aerons = Vec::new();
    let mut cl_dirs = Vec::new();
    let mut drv_dirs = Vec::new();

    for i in 0..3 {
        let drv_dir = dir.join(format!("dr_drv_{i}"));
        let arch_dir = dir.join(format!("dr_arch_{i}"));
        let cl_dir = dir.join(format!("dr_cl_{i}"));
        {
            let mut log = RecordingLog::open(&cl_dir, true, 0).unwrap();
            for e in [svc_snap, cm_snap] {
                log.append_standby_snapshot(
                    e.recording_id,
                    e.leadership_term_id,
                    e.term_base_log_position,
                    e.log_position,
                    e.timestamp,
                    e.service_id,
                    &e.archive_endpoint,
                )
                .unwrap();
            }
        }
        let amd = launch_persistent_test_driver(
            &drv_dir,
            &arch_dir,
            &format!("127.0.0.1:{}", arch_ports[i]),
            &format!("127.0.0.1:{}", repl_ports[i]),
            true,
        );
        let cm = ConsensusModule::launch(
            ConsensusModuleContext::new()
                .cluster_id(0)
                .member_id(i as i32)
                .appointed_leader_id(-1)
                .service_count(1)
                .aeron_dir(&drv_dir)
                .cluster_dir(&cl_dir)
                .cluster_members(&members_str)
                .ingress_channel("aeron:udp")
                .log_channel("aeron:udp")
                .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", repl_ports[i]))
                .src_response_channel(format!(
                    "aeron:udp?endpoint=127.0.0.1:{}",
                    src_resp_ports[i]
                ))
                .authorisation_service(Arc::new(AllowAllAuthorisationService))
                .delete_dir_on_start(false)
                .close_recovered_sessions_on_start(true)
                .accept_standby_snapshots(true)
                .fail_on_standby_snapshot_replication_error(true)
                .leader_heartbeat_timeout_ns(1_200_000_000)
                .election_timeout_ns(600_000_000)
                .startup_canvass_timeout_ns(450_000_000),
        )
        .unwrap();
        let svc_state = DrSnapshotService::new();
        let svc = ClusteredServiceContainer::launch(
            ClusteredServiceContainerContext::new()
                .service_id(0)
                .aeron_dir(&drv_dir)
                .cluster_dir(&cl_dir),
            svc_state.clone(),
        )
        .unwrap();
        let aeron = Aeron::connect(aeron_client::Context::new().set_aeron_dir(&drv_dir)).unwrap();
        amds.push(amd);
        cms.push(cm);
        svcs.push(svc);
        svc_states.push(svc_state);
        aerons.push(aeron);
        cl_dirs.push(cl_dir);
        drv_dirs.push(drv_dir);
    }

    let dl = Instant::now() + Duration::from_secs(20);
    let leader_idx = loop {
        let mut leaders = Vec::new();
        let mut closed = 0usize;
        for (i, aeron) in aerons.iter().enumerate() {
            if let Some((role, elec, _)) = read_node_status(aeron, 0) {
                if elec == ElectionState::Closed {
                    closed += 1;
                    if role == ClusterRole::Leader {
                        leaders.push(i);
                    }
                }
            }
        }
        if closed == 3 && leaders.len() == 1 {
            break leaders[0];
        }
        if Instant::now() >= dl {
            let statuses: Vec<_> = aerons.iter().map(|a| read_node_status(a, 0)).collect();
            panic!("3-node DR cold boot did not converge to Closed: {statuses:?}");
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    for i in 0..3 {
        assert_eq!(
            svc_states[i].total.load(Ordering::SeqCst),
            42,
            "node {i} service must restore snapshot total=42"
        );
        let log = RecordingLog::open_read_only(&cl_dirs[i]).unwrap();
        let term = log
            .find_last_term()
            .unwrap_or_else(|| panic!("node {i} missing ENTRY_TYPE_TERM"));
        assert!(term.leadership_term_id > snap_term);
        assert_eq!(
            term.term_base_log_position, snap_pos,
            "node {i} term_base_log_position mismatch"
        );
        let mut arch_client = connect_local_archive(&drv_dirs[i], 100 + i as i32);
        let desc = arch_client
            .list_recording(term.recording_id)
            .unwrap()
            .unwrap_or_else(|| panic!("node {i} missing log recording {}", term.recording_id));
        assert_eq!(
            desc.start_position, snap_pos,
            "node {i} archive recording start_position mismatch"
        );
    }

    let endpoints = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ingress_ports[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut client = AeronCluster::connect_endpoints(
        &drv_dirs[leader_idx],
        endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{client_egress_port}"),
    )
    .unwrap();
    let reply = send_expect_reply_dr(&mut client, &15i64.to_le_bytes(), Duration::from_secs(5));
    assert_eq!(reply, b"TOTAL=57");

    let rep_dl = Instant::now() + Duration::from_secs(10);
    while !svc_states
        .iter()
        .all(|s| s.total.load(Ordering::SeqCst) == 57)
    {
        assert!(
            Instant::now() < rep_dl,
            "followers did not apply post-DR message: {:?}",
            svc_states
                .iter()
                .map(|s| s.total.load(Ordering::SeqCst))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    drop(client);
    for mut s in svcs {
        s.close();
    }
    for mut c in cms {
        c.close();
    }
    drop(aerons);
    drop(amds);
}
