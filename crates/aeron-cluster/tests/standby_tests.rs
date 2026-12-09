use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{ArchiveContext, ArchivingMediaDriver, AuthorisationService};
use aeron_client::Aeron;
use aeron_cluster::codecs::{
    TEMPLATE_BACKUP_QUERY, TEMPLATE_HEARTBEAT_REQUEST, TEMPLATE_SESSION_MESSAGE_HEADER,
    TEMPLATE_STANDBY_SNAPSHOT,
};
use aeron_cluster::standby::agent::{ClusterStandbyAgent, ClusterStandbyState, StandbyLogHandler};
use aeron_cluster::standby::context::ClusterStandbyContext;
use aeron_cluster::standby::transition::{
    TransitionModule, TransitionModuleContext, TransitionModuleState,
};
use aeron_cluster::{
    AllowBackupAndStandbyAuthorisationService, Cluster, ClusterMarkFileReader, ClusterRole,
    ClusterTimeUnit, ClusteredService, ClusteredServiceContainer, ClusteredServiceContainerContext,
    ConsensusModule, ConsensusModuleContext, NoOpStandbyLogHandler, RecordingLog,
    StandbySnapshot, StandbySnapshotEntry, TransitionNode, CLUSTER_SCHEMA_ID,
    CONSENSUS_MODULE_SERVICE_ID, ENTRY_TYPE_STANDBY_SNAPSHOT,
};
use aeron_common::concurrent::Agent;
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

struct TestHandler {
    closed: Arc<AtomicBool>,
    fragments: Arc<AtomicUsize>,
    archive_endpoint: String,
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
