use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aeron_archive::{ArchiveContext, ArchiveThreadingMode, AuthorisationService};
use aeron_client::Image;
use aeron_cluster::codecs::{
    ClusterSessionSnapshot, CLUSTER_SCHEMA_ID, TEMPLATE_BACKUP_QUERY, TEMPLATE_HEARTBEAT_REQUEST,
    TEMPLATE_STANDBY_SNAPSHOT,
};
use aeron_cluster::{
    is_service_session_id, AeronCluster, AdminResponseCode,
    AllowBackupAndStandbyAuthorisationService, CloseReason, Cluster, ClusterMarkFileReader,
    ClusterRole, ClusteredMediaDriver, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModuleContext, EgressEvent, ElectionState,
    NodeStateFile, PendingMessageTrackerSnapshot, RecordingLog, CONSENSUS_MODULE_SERVICE_ID,
    SERVICE_SESSION_ID_BASE, TEMPLATE_ADMIN_REQUEST,
};
use aeron_common::counters::{CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID};
use aeron_common::logbuffer::Header;
use aeron_driver::{Context as DriverContext, ThreadingMode};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aeron_cluster_parity_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct NoopService;

impl ClusteredService for NoopService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot_image: Option<&Image>) {}

    fn on_session_open(&mut self, _cluster: &mut Cluster, _cluster_session_id: i64, _timestamp: i64) {
    }

    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _cluster_session_id: i64,
        _timestamp: i64,
        _close_reason: CloseReason,
    ) {
    }

    fn on_session_message(
        &mut self,
        _cluster: &mut Cluster,
        _cluster_session_id: i64,
        _timestamp: i64,
        _data: &[u8],
        _header: &Header,
    ) {
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, _correlation_id: i64, _timestamp: i64) {}

    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        _snapshot_publication: &mut aeron_client::ExclusivePublication,
    ) {
    }
}

#[test]
fn close_reason_null_val_round_trip() {
    let snap = ClusterSessionSnapshot {
        cluster_session_id: 42,
        correlation_id: 7,
        opened_log_position: 1024,
        time_of_last_activity: 999_999,
        close_reason: CloseReason::NullVal,
        response_stream_id: 102,
        response_channel: "aeron:ipc".to_string(),
    };
    let mut buf = Vec::new();
    snap.encode(&mut buf);
    let decoded = ClusterSessionSnapshot::decode(&buf).expect("decode ClusterSessionSnapshot");
    assert_eq!(decoded.close_reason, CloseReason::NullVal);
    assert_eq!(decoded.cluster_session_id, 42);
    assert_eq!(CloseReason::NullVal as i32, i32::MIN);
}

#[test]
fn pending_message_tracker_snapshot_round_trip() {
    let msg = PendingMessageTrackerSnapshot {
        next_service_session_id: SERVICE_SESSION_ID_BASE + 5,
        log_service_session_id: SERVICE_SESSION_ID_BASE + 4,
        pending_message_capacity: 128,
        service_id: 2,
    };
    let mut buf = Vec::new();
    msg.encode(&mut buf);
    let decoded =
        PendingMessageTrackerSnapshot::decode(&buf).expect("decode PendingMessageTrackerSnapshot");
    assert_eq!(decoded, msg);
}

#[test]
fn recording_log_recovery_plan_does_not_double_count_extended_terms() {
    let dir = TempDir::new("recovery_plan");
    let mut log = RecordingLog::open(&dir.path, true, 0).expect("open recording.log");

    // Term 0 starts at base 0 on recording 100 and commits at 2048.
    log.append_term(100, 0, 0, 1000).expect("append term 0");
    log.commit_log_position(0, 2048).expect("commit term 0");

    // Snapshots at pos 2048.
    log.append_snapshot(101, 0, 0, 2048, 1010, CONSENSUS_MODULE_SERVICE_ID)
        .expect("append cm snap");
    log.append_snapshot(102, 0, 0, 2048, 1010, 0)
        .expect("append svc snap");

    // Term 1 continues on the SAME recording_id 100 starting at base 2048.
    log.append_term(100, 1, 2048, 2000).expect("append term 1");
    log.commit_log_position(1, 4096).expect("commit term 1");

    // Archive reports stop_position = 4096 for recording 100 (since term 0 began at 0).
    let appended = log.compute_appended_log_position(100, 2048, 4096, 2048);
    assert_eq!(appended, 4096);

    let plan = log.create_offline_recovery_plan(1);
    assert_eq!(plan.last_leadership_term_id, 1);
    assert_eq!(plan.last_term_base_log_position, 2048);
    assert_eq!(plan.committed_log_position, 4096);
    assert_eq!(plan.appended_log_position, 4096);
}

#[test]
fn service_session_id_boundaries() {
    assert!(is_service_session_id(i64::MIN));
    assert!(is_service_session_id(SERVICE_SESSION_ID_BASE));
    assert!(is_service_session_id(-1));
    assert!(!is_service_session_id(0));
    assert!(!is_service_session_id(1));
    assert!(!is_service_session_id(i64::MAX));
}

#[test]
fn aeron_cluster_tool_offline_subcommands() {
    let bin = env!("CARGO_BIN_EXE_aeron-cluster-tool");

    let out_ver = Command::new(bin).arg("--version").output().expect("run --version");
    assert!(out_ver.status.success());
    assert!(String::from_utf8_lossy(&out_ver.stdout).contains("aeron-cluster-tool"));

    let out_help = Command::new(bin).arg("--help").output().expect("run --help");
    assert!(out_help.status.success());

    let dir = TempDir::new("cluster_tool");
    let seed = Command::new(bin)
        .args([
            dir.path.to_str().unwrap(),
            "seed-node-state",
            "9",
            "4096",
            "12345",
        ])
        .output()
        .expect("run seed-node-state");
    assert!(
        seed.status.success(),
        "{}",
        String::from_utf8_lossy(&seed.stderr)
    );

    let ns = Command::new(bin)
        .args([dir.path.to_str().unwrap(), "node-state"])
        .output()
        .expect("run node-state");
    assert!(ns.status.success());
    let ns_out = String::from_utf8_lossy(&ns.stdout);
    assert!(ns_out.contains("candidate_term_id=9"));
    assert!(ns_out.contains("log_position=4096"));

    {
        let mut rlog = RecordingLog::open(&dir.path, true, 0).expect("open rlog");
        rlog.append_term(10, 0, 0, 100).expect("append term");
        rlog.commit_log_position(0, 512).expect("commit");
        rlog.append_snapshot(11, 0, 0, 512, 105, CONSENSUS_MODULE_SERVICE_ID)
            .expect("append snapshot");
    }

    let rec_out = Command::new(bin)
        .args([dir.path.to_str().unwrap(), "recording-log"])
        .output()
        .expect("run recording-log");
    assert!(rec_out.status.success());
    assert!(String::from_utf8_lossy(&rec_out.stdout).contains("SNAPSHOT"));

    let plan_out = Command::new(bin)
        .args([dir.path.to_str().unwrap(), "recovery-plan", "0"])
        .output()
        .expect("run recovery-plan");
    assert!(plan_out.status.success());
    assert!(String::from_utf8_lossy(&plan_out.stdout).contains("snapshots=1"));

    let inv_out = Command::new(bin)
        .args([dir.path.to_str().unwrap(), "invalidate-latest-snapshot"])
        .output()
        .expect("run invalidate-latest-snapshot");
    assert!(inv_out.status.success());

    let rlog = RecordingLog::open_read_only(&dir.path).expect("reopen rlog");
    assert!(rlog
        .get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID)
        .is_none());
    let _ = NodeStateFile::open(&dir.path, false, 0).expect("reopen node-state");
}

#[test]
fn default_authorisation_service_denies_admin_request() {
    let authz = AllowBackupAndStandbyAuthorisationService;
    assert!(!authz.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_ADMIN_REQUEST, &[]));
    assert!(authz.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_BACKUP_QUERY, &[]));
    assert!(authz.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_HEARTBEAT_REQUEST, &[]));
    assert!(authz.is_authorised(CLUSTER_SCHEMA_ID as i32, TEMPLATE_STANDBY_SNAPSHOT, &[]));

    // Verify live ConsensusModule rejects AdminRequest with UnauthorisedAccess by default.
    let dir = TempDir::new("admin_authz");
    let aeron_dir = dir.path.join("aeron");
    let archive_dir = dir.path.join("archive");
    let cluster_dir = dir.path.join("cluster");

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
        .recording_events_enabled(false)
        .control_channel_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024);

    let cm_ctx = ConsensusModuleContext::new()
        .member_id(0)
        .cluster_dir(&cluster_dir)
        .delete_dir_on_start(true);

    let cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch CMD");
    let aeron_dir_str = cmd.aeron_dir().expect("aeron_dir");
    let svc_ctx = ClusteredServiceContainerContext::new()
        .service_id(0)
        .aeron_dir(&aeron_dir_str)
        .cluster_dir(&cluster_dir);
    let _svc = ClusteredServiceContainer::launch(svc_ctx, NoopService).expect("launch CSC");

    let reader = ClusterMarkFileReader::open(&cluster_dir.join("cluster-mark.dat"))
        .expect("mark file readable");
    let _ = reader.header().cluster_id;

    let mut client = {
        let aeron = aeron_client::Aeron::connect(
            aeron_client::Context::new().set_aeron_dir(&aeron_dir_str),
        )
        .expect("connect aeron");
        let counters = aeron.counters_reader();
        let dl = Instant::now() + Duration::from_secs(10);
        while Instant::now() < dl {
            let role_cid = aeron_cluster::find_cluster_counter_id(
                &counters,
                CLUSTER_NODE_ROLE_TYPE_ID,
                0,
            );
            let elec_cid = aeron_cluster::find_cluster_counter_id(
                &counters,
                CLUSTER_ELECTION_STATE_TYPE_ID,
                0,
            );
            if role_cid != -1 && elec_cid != -1 {
                let r = counters.get_counter_value(role_cid).unwrap_or(-1);
                let e = counters.get_counter_value(elec_cid).unwrap_or(-1);
                if r == ClusterRole::Leader as i64 && e == ElectionState::Closed as i64 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        AeronCluster::connect_ipc(&aeron_dir_str).expect("connect cluster IPC")
    };

    while client.send_admin_request_to_take_snapshot(888).is_err() {
        std::thread::sleep(Duration::from_millis(2));
    }

    let dl = Instant::now() + Duration::from_secs(5);
    let mut got_unauthorised = false;
    while Instant::now() < dl && !got_unauthorised {
        for ev in client.poll_egress() {
            if let EgressEvent::AdminResponse {
                correlation_id: 888,
                response_code: AdminResponseCode::UnauthorisedAccess,
                ..
            } = ev
            {
                got_unauthorised = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        got_unauthorised,
        "expected default AuthorisationService to return AdminResponseCode::UnauthorisedAccess"
    );
}
