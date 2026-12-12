use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_archive::{
    AllowAllAuthorisationService, AeronArchive, AeronArchiveContext, ArchiveContext,
    ArchiveThreadingMode, ArchivingMediaDriver, ChallengeAuthenticator, StaticCredentialsSupplier,
    NULL_COUNTER_ID,
};
use aeron_archive::codecs::{
    CONTROL_RESPONSE_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT,
};
use aeron_client::{Aeron, Context as ClientContext, ExclusivePublication, Image};
use aeron_cluster::{
    find_cluster_counter_id, find_service_counter_id, AeronCluster, AeronClusterContext,
    AdminResponseCode, CloseReason, Cluster, ClusterBackup, ClusterBackupContext,
    ClusterComponentType, ClusterError, ClusterMarkFile, ClusterMarkFileReader, ClusterRole,
    ClusteredMediaDriver, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModuleContext, EgressEvent, ElectionState,
    NodeStateFile, RecordingLog, ToggleState, CONSENSUS_MODULE_SERVICE_ID,
};
use aeron_common::clock::{EpochClock, SystemEpochClock};
use aeron_common::concurrent::AtomicCounter;
use aeron_common::counters::{
    CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID, CLUSTER_COMMIT_POSITION_TYPE_ID,
    CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID,
    CLUSTER_NODE_ROLE_TYPE_ID,
};
use aeron_common::logbuffer::Header;
use aeron_driver::{Context as DriverContext, ThreadingMode};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aeron_cluster_{name}_{}_{seq}",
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

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn alloc_ports(count: usize) -> Vec<u16> {
    let mut sockets = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
        ports.push(sock.local_addr().unwrap().port());
        sockets.push(sock);
    }
    drop(sockets);
    ports
}

fn poll_until_msg(client: &mut AeronCluster, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for ev in client.poll_egress() {
            if let EgressEvent::Message { data, .. } = ev {
                return data;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for egress message");
}

fn send_expect_reply(client: &mut AeronCluster, payload: &[u8], timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    loop {
        match client.offer(payload) {
            Ok(_) => break,
            Err(_) => {
                for _ in client.poll_egress() {}
                if Instant::now() >= deadline {
                    panic!("timed out offering payload to cluster");
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    poll_until_msg(client, timeout)
}

#[derive(Default)]
struct SharedServiceMetrics {
    total: AtomicI64,
    fired_timers: Mutex<Vec<i64>>,
    closed_reasons: Mutex<Vec<(i64, CloseReason)>>,
    terminated: AtomicBool,
    pause_messages: AtomicBool,
}

struct StatefulClusterService {
    metrics: Arc<SharedServiceMetrics>,
}

impl StatefulClusterService {
    fn new(metrics: Arc<SharedServiceMetrics>) -> Self {
        Self { metrics }
    }

    fn offer_session_retry(cluster: &mut Cluster, session_id: i64, data: &[u8]) {
        if cluster.role() != ClusterRole::Leader {
            return;
        }
        let dl = Instant::now() + Duration::from_millis(2000);
        loop {
            match cluster.offer_session(session_id, data) {
                Ok(_) => return,
                Err(_) if Instant::now() < dl => std::thread::sleep(Duration::from_micros(250)),
                Err(_) => return,
            }
        }
    }
}

impl ClusteredService for StatefulClusterService {
    fn on_start(&mut self, _cluster: &mut Cluster, snapshot_image: Option<&Image>) {
        if let Some(img) = snapshot_image {
            let total = &self.metrics.total;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !img.is_end_of_stream() && !img.is_closed() && Instant::now() < deadline {
                let n = img.poll(
                    |data, _header| {
                        if data.len() >= 8 {
                            let val = i64::from_le_bytes(data[0..8].try_into().unwrap());
                            total.store(val, Ordering::SeqCst);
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

    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _timestamp: i64) {}

    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        session_id: i64,
        _timestamp: i64,
        close_reason: CloseReason,
    ) {
        self.metrics
            .closed_reasons
            .lock()
            .unwrap()
            .push((session_id, close_reason));
    }

    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        session_id: i64,
        timestamp: i64,
        buffer: &[u8],
        _header: &Header,
    ) {
        while self.metrics.pause_messages.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let text = std::str::from_utf8(buffer).unwrap_or("");
        if let Some(rest) = text.strip_prefix("ADD:") {
            if let Ok(delta) = rest.trim().parse::<i64>() {
                let updated = self.metrics.total.fetch_add(delta, Ordering::SeqCst) + delta;
                let reply = format!("TOTAL={updated}");
                Self::offer_session_retry(cluster, session_id, reply.as_bytes());
                return;
            }
        } else if let Some(rest) = text.strip_prefix("TIMER:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() == 2 {
                if let (Ok(corr), Ok(delay_ms)) =
                    (parts[0].trim().parse::<i64>(), parts[1].trim().parse::<i64>())
                {
                    let _ = cluster.schedule_timer(corr, timestamp + delay_ms);
                    Self::offer_session_retry(cluster, session_id, b"TIMER_SCHEDULED");
                    return;
                }
            }
        } else if let Some(rest) = text.strip_prefix("CANCEL:") {
            if let Ok(corr) = rest.trim().parse::<i64>() {
                let _ = cluster.cancel_timer(corr);
                Self::offer_session_retry(cluster, session_id, b"TIMER_CANCELLED");
                return;
            }
        }
        Self::offer_session_retry(cluster, session_id, buffer);
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, correlation_id: i64, _timestamp: i64) {
        self.metrics
            .fired_timers
            .lock()
            .unwrap()
            .push(correlation_id);
    }

    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        snapshot_publication: &mut ExclusivePublication,
    ) {
        let val = self.metrics.total.load(Ordering::SeqCst).to_le_bytes();
        let deadline = Instant::now() + Duration::from_secs(5);
        while snapshot_publication.offer(&val).is_err() && Instant::now() < deadline {
            std::thread::yield_now();
        }
    }

    fn on_terminate(&mut self, _cluster: &mut Cluster) {
        self.metrics.terminated.store(true, Ordering::SeqCst);
    }
}

fn read_cluster_status(aeron_dir: &Path, cluster_id: i32) -> Option<(ClusterRole, ElectionState, i64)> {
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).ok()?;
    let reader = aeron.counters_reader();
    let role_id = find_cluster_counter_id(&reader, CLUSTER_NODE_ROLE_TYPE_ID, cluster_id);
    let elec_id = find_cluster_counter_id(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, cluster_id);
    let term_id = find_cluster_counter_id(&reader, CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID, cluster_id);
    if role_id == NULL_COUNTER_ID || elec_id == NULL_COUNTER_ID || term_id == NULL_COUNTER_ID {
        return None;
    }
    let role = ClusterRole::from_i64(AtomicCounter::new(reader.values_buffer(), role_id).ok()?.get());
    let elec = ElectionState::from_i64(AtomicCounter::new(reader.values_buffer(), elec_id).ok()?.get());
    let term = AtomicCounter::new(reader.values_buffer(), term_id).ok()?.get();
    Some((role, elec, term))
}

struct NodeDirs {
    aeron_dir: PathBuf,
    archive_dir: PathBuf,
    cluster_dir: PathBuf,
}

impl NodeDirs {
    fn from_root(root: &Path, id: i32) -> Self {
        Self {
            aeron_dir: root.join(format!("n{id}_aeron")),
            archive_dir: root.join(format!("n{id}_archive")),
            cluster_dir: root.join(format!("n{id}_cluster")),
        }
    }
}

struct ClusterNode {
    id: i32,
    dirs: NodeDirs,
    svc: Option<ClusteredServiceContainer>,
    cmd: Option<ClusteredMediaDriver>,
    metrics: Arc<SharedServiceMetrics>,
}

impl ClusterNode {
    #[allow(clippy::too_many_arguments)]
    fn launch(
        id: i32,
        dirs: NodeDirs,
        members_str: &str,
        archive_ep: &str,
        replication_ep: &str,
        src_resp_ep: &str,
        delete_on_start: bool,
        appointed_leader_id: i32,
        metrics: Arc<SharedServiceMetrics>,
    ) -> Self {
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&dirs.aeron_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared)
            .set_publication_term_buffer_length(64 * 1024)
            .set_ipc_term_buffer_length(64 * 1024);

        let mut a_ctx = ArchiveContext::new()
            .aeron_directory_name(&dirs.aeron_dir)
            .archive_dir(&dirs.archive_dir)
            .delete_archive_on_start(delete_on_start)
            .recording_events_enabled(false)
            .threading_mode(ArchiveThreadingMode::Shared)
            .segment_file_length(128 * 1024);
        if !archive_ep.is_empty() {
            let repl_ch = if replication_ep.is_empty() {
                "aeron:udp?endpoint=127.0.0.1:0".to_string()
            } else {
                format!("aeron:udp?endpoint={replication_ep}")
            };
            a_ctx = a_ctx
                .control_channel(format!("aeron:udp?endpoint={archive_ep}"))
                .replication_channel(repl_ch);
        } else {
            a_ctx = a_ctx.control_channel_enabled(false);
        }

        let mut cm_ctx = ConsensusModuleContext::new()
            .member_id(id)
            .appointed_leader_id(appointed_leader_id)
            .cluster_members(members_str)
            .cluster_dir(&dirs.cluster_dir)
            .authorisation_service(Arc::new(AllowAllAuthorisationService))
            .delete_dir_on_start(delete_on_start)
            .leader_heartbeat_timeout_ns(1_200_000_000)
            .election_timeout_ns(600_000_000)
            .startup_canvass_timeout_ns(450_000_000);
        if !members_str.is_empty() {
            let repl_ch = if replication_ep.is_empty() {
                String::new()
            } else {
                format!("aeron:udp?endpoint={replication_ep}")
            };
            let src_resp_ch = if src_resp_ep.is_empty() {
                String::new()
            } else {
                format!("aeron:udp?endpoint={src_resp_ep}")
            };
            cm_ctx = cm_ctx
                .ingress_channel("aeron:udp")
                .log_channel("aeron:udp")
                .src_response_channel(src_resp_ch)
                .replication_channel(repl_ch);
        }

        let cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch CMD");
        let aeron_dir = cmd.aeron_dir().unwrap();

        let svc_ctx = ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(aeron_dir)
            .cluster_dir(&dirs.cluster_dir);
        let svc = ClusteredServiceContainer::launch(
            svc_ctx,
            StatefulClusterService::new(metrics.clone()),
        )
        .expect("launch CSC");

        Self {
            id,
            dirs,
            svc: Some(svc),
            cmd: Some(cmd),
            metrics,
        }
    }

    fn aeron_dir(&self) -> &Path {
        &self.dirs.aeron_dir
    }

    fn shutdown(&mut self) {
        if let Some(mut svc) = self.svc.take() {
            svc.close();
        }
        if let Some(mut cmd) = self.cmd.take() {
            cmd.close();
        }
    }
}

impl Drop for ClusterNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[test]
fn test_01_recording_log_and_node_state_roundtrip() {
    let dir = TestDir::new("t01");
    let cluster_dir = dir.path().join("cluster");

    {
        let mut log = RecordingLog::open(&cluster_dir, true, 0).unwrap();
        let idx0 = log.append_term(10, 0, 0, 1000).unwrap();
        assert_eq!(idx0, 0);
        log.commit_log_position(0, 4096).unwrap();
        log.commit_leadership_term_timestamp(0, 1050).unwrap();
        log.append_snapshot(11, 0, 0, 4096, 1100, 0).unwrap();
        log.append_snapshot(12, 0, 0, 4096, 1101, CONSENSUS_MODULE_SERVICE_ID)
            .unwrap();
        let idx1 = log.append_term(13, 1, 4096, 1200).unwrap();
        log.invalidate_entry(idx1).unwrap();
    }

    {
        let log = RecordingLog::open(&cluster_dir, false, 0).unwrap();
        let last = log.find_last_term().expect("term 0 valid");
        assert_eq!(last.leadership_term_id, 0);
        assert_eq!(last.log_position, 4096);
        assert_eq!(last.timestamp, 1050);
        assert!(log.find_term_entry(1).is_none());
        let cm_snap = log.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID).unwrap();
        assert_eq!(cm_snap.recording_id, 12);
        let svc_snap = log.get_latest_snapshot(0).unwrap();
        assert_eq!(svc_snap.recording_id, 11);
    }

    {
        let ns = NodeStateFile::open(&cluster_dir, true, 0).unwrap();
        assert_eq!(ns.propose_max_candidate_term_id(5, 1024, 5000).unwrap(), 5);
        assert_eq!(ns.propose_max_candidate_term_id(3, 2048, 6000).unwrap(), 5);
    }
    {
        let ns = NodeStateFile::open(&cluster_dir, false, 0).unwrap();
        assert_eq!(ns.candidate_term_id(), 5);
    }

    let mark_path = cluster_dir.join("cluster-mark.dat");
    let clock: Arc<dyn EpochClock> = Arc::new(SystemEpochClock);
    {
        let mark = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::ConsensusModule,
            16 * 1024,
            5000,
            clock.clone(),
            10,
            104,
            105,
            101,
            0,
            -1,
            0,
            "/tmp/aeron",
            "aeron:udp",
            "aeron:udp",
            "svc0",
        )
        .unwrap();
        mark.signal_ready(clock.time());
        mark.error_log().record(1, "test error recorded");
    }
    let reader = ClusterMarkFileReader::open(&mark_path).unwrap();
    assert_eq!(reader.header().member_id, 0);
    let errs = reader.read_errors(0);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].3.contains("test error recorded"));
}

#[test]
fn test_02_single_node_ipc_echo_and_timers() {
    let dir = TestDir::new("t02");
    let metrics = Arc::new(SharedServiceMetrics::default());
    let mut node = ClusterNode::launch(
        0,
        NodeDirs::from_root(dir.path(), 0),
        "",
        "",
        "",
        "",
        true,
        0,
        metrics.clone(),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
            read_cluster_status(node.aeron_dir(), 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut client = AeronCluster::connect_ipc(node.aeron_dir()).expect("connect IPC");
    for i in 0..10 {
        let msg = format!("hello-cluster-{i}");
        let reply = send_expect_reply(&mut client, msg.as_bytes(), Duration::from_secs(5));
        assert_eq!(reply, msg.as_bytes());
    }

    let r1 = send_expect_reply(&mut client, b"TIMER:101:25", Duration::from_secs(5));
    assert_eq!(r1, b"TIMER_SCHEDULED");
    let r2 = send_expect_reply(&mut client, b"TIMER:102:150", Duration::from_secs(5));
    assert_eq!(r2, b"TIMER_SCHEDULED");
    let rc = send_expect_reply(&mut client, b"CANCEL:102", Duration::from_secs(5));
    assert_eq!(rc, b"TIMER_CANCELLED");

    let timer_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < timer_dl {
        if metrics.fired_timers.lock().unwrap().contains(&101) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(200));

    let fired = metrics.fired_timers.lock().unwrap();
    assert!(fired.contains(&101), "timer 101 must fire");
    assert!(!fired.contains(&102), "cancelled timer 102 must not fire");

    drop(client);
    node.shutdown();
}

#[test]
fn test_03_single_node_snapshot_and_restart_recovery() {
    let dir = TestDir::new("t03");
    let dirs = NodeDirs::from_root(dir.path(), 0);
    let metrics1 = Arc::new(SharedServiceMetrics::default());

    {
        let mut node = ClusterNode::launch(
            0,
            NodeDirs {
                aeron_dir: dirs.aeron_dir.clone(),
                archive_dir: dirs.archive_dir.clone(),
                cluster_dir: dirs.cluster_dir.clone(),
            },
            "",
            "",
            "",
            "",
            true,
            0,
            metrics1.clone(),
        );
        let dl = Instant::now() + Duration::from_secs(10);
        while Instant::now() < dl {
            if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
                read_cluster_status(node.aeron_dir(), 0)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut client = AeronCluster::connect_ipc(node.aeron_dir()).unwrap();
        assert_eq!(send_expect_reply(&mut client, b"ADD:10", Duration::from_secs(5)), b"TOTAL=10");
        assert_eq!(send_expect_reply(&mut client, b"ADD:32", Duration::from_secs(5)), b"TOTAL=42");

        while client.send_admin_request_to_take_snapshot(77).is_err() {
            std::thread::sleep(Duration::from_millis(2));
        }

        let snap_dl = Instant::now() + Duration::from_secs(10);
        let mut admin_ok = false;
        while Instant::now() < snap_dl {
            for ev in client.poll_egress() {
                if let EgressEvent::AdminResponse {
                    correlation_id: 77,
                    response_code: AdminResponseCode::Ok,
                    ..
                } = ev
                {
                    admin_ok = true;
                }
            }
            if let Ok(rl) = RecordingLog::open(&dirs.cluster_dir, false, 0) {
                if rl.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID).is_some()
                    && rl.get_latest_snapshot(0).is_some()
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(admin_ok);

        let rl = RecordingLog::open(&dirs.cluster_dir, false, 0).unwrap();
        assert!(rl.get_latest_snapshot(0).is_some());
        assert!(rl.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID).is_some());

        drop(client);
        node.shutdown();
    }

    // Restart node on existing cluster_dir and archive_dir.
    let metrics2 = Arc::new(SharedServiceMetrics::default());
    let mut node2 = ClusterNode::launch(
        0,
        NodeDirs {
            aeron_dir: dirs.aeron_dir,
            archive_dir: dirs.archive_dir,
            cluster_dir: dirs.cluster_dir,
        },
        "",
        "",
        "",
        "",
        false,
        0,
        metrics2.clone(),
    );

    let dl = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed, term)) =
            read_cluster_status(node2.aeron_dir(), 0)
        {
            if term >= 1 {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready,
        "restarted node2 failed to reach Leader/Closed term>=1: {:?}",
        read_cluster_status(node2.aeron_dir(), 0)
    );

    assert_eq!(metrics2.total.load(Ordering::SeqCst), 42);

    let mut client2 = AeronCluster::connect_ipc(node2.aeron_dir()).unwrap();
    assert_eq!(
        send_expect_reply(&mut client2, b"ADD:8", Duration::from_secs(5)),
        b"TOTAL=50"
    );

    drop(client2);
    node2.shutdown();
}

#[test]
fn test_04_authentication_challenge_and_rejection() {
    let dir = TestDir::new("t04");
    let dirs = NodeDirs::from_root(dir.path(), 0);
    let metrics = Arc::new(SharedServiceMetrics::default());

    let auth = Arc::new(ChallengeAuthenticator::new(
        b"init-token".to_vec(),
        b"nonce-123".to_vec(),
        b"challenge-ok".to_vec(),
    ));

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&dirs.aeron_dir)
        .set_dir_delete_on_start(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&dirs.aeron_dir)
        .archive_dir(&dirs.archive_dir)
        .delete_archive_on_start(true)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_dir(&dirs.cluster_dir)
        .delete_dir_on_start(true)
        .appointed_leader_id(0)
        .authenticator(auth);

    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).unwrap();
    let mut svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .aeron_dir(&dirs.aeron_dir)
            .cluster_dir(&dirs.cluster_dir),
        StatefulClusterService::new(metrics),
    )
    .unwrap();

    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
            read_cluster_status(&dirs.aeron_dir, 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let bad_res = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&dirs.aeron_dir)
            .credentials_supplier(Arc::new(StaticCredentialsSupplier::new(
                b"wrong-token".to_vec(),
                b"".to_vec(),
            ))),
    );
    assert!(matches!(bad_res, Err(ClusterError::AuthenticationRejected(_))));

    let mut ok_client = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&dirs.aeron_dir)
            .credentials_supplier(Arc::new(StaticCredentialsSupplier::new(
                b"init-token".to_vec(),
                b"challenge-ok".to_vec(),
            ))),
    )
    .expect("valid challenge credentials should succeed");

    assert_eq!(
        send_expect_reply(&mut ok_client, b"authed-ping", Duration::from_secs(5)),
        b"authed-ping"
    );

    drop(ok_client);
    svc.close();
    cmd.close();
}

#[test]
fn test_05_session_timeout_and_keep_alive() {
    let dir = TestDir::new("t05");
    let dirs = NodeDirs::from_root(dir.path(), 0);
    let metrics = Arc::new(SharedServiceMetrics::default());

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&dirs.aeron_dir)
        .set_dir_delete_on_start(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&dirs.aeron_dir)
        .archive_dir(&dirs.archive_dir)
        .delete_archive_on_start(true)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_dir(&dirs.cluster_dir)
        .delete_dir_on_start(true)
        .appointed_leader_id(0)
        .session_timeout_ns(500_000_000);

    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).unwrap();
    let mut svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .aeron_dir(&dirs.aeron_dir)
            .cluster_dir(&dirs.cluster_dir),
        StatefulClusterService::new(metrics.clone()),
    )
    .unwrap();

    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
            read_cluster_status(&dirs.aeron_dir, 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut c_keep = AeronCluster::connect_ipc(&dirs.aeron_dir).unwrap();
    let c_idle = AeronCluster::connect_ipc(&dirs.aeron_dir).unwrap();
    let idle_sid = c_idle.cluster_session_id();
    let keep_sid = c_keep.cluster_session_id();

    let end = Instant::now() + Duration::from_millis(850);
    while Instant::now() < end {
        let _ = c_keep.send_keep_alive();
        for _ in c_keep.poll_egress() {}
        std::thread::sleep(Duration::from_millis(80));
    }

    let reasons = metrics.closed_reasons.lock().unwrap();
    assert!(
        reasons
            .iter()
            .any(|&(sid, reason)| sid == idle_sid && reason == CloseReason::Timeout),
        "idle session {idle_sid} should time out, got {reasons:?}"
    );
    assert!(
        !reasons.iter().any(|&(sid, _)| sid == keep_sid),
        "kept-alive session {keep_sid} must remain open"
    );
    drop(reasons);

    assert_eq!(
        send_expect_reply(&mut c_keep, b"still-alive", Duration::from_secs(5)),
        b"still-alive"
    );

    drop(c_idle);
    drop(c_keep);
    svc.close();
    cmd.close();
}

struct ClusterPorts {
    ingress: Vec<u16>,
    consensus: Vec<u16>,
    log: Vec<u16>,
    catchup: Vec<u16>,
    archive: Vec<u16>,
    replication: Vec<u16>,
    src_resp: Vec<u16>,
    client_egress: u16,
}

impl ClusterPorts {
    fn alloc_3() -> Self {
        let p = alloc_ports(22);
        Self {
            ingress: p[0..3].to_vec(),
            consensus: p[3..6].to_vec(),
            log: p[6..9].to_vec(),
            catchup: p[9..12].to_vec(),
            archive: p[12..15].to_vec(),
            replication: p[15..18].to_vec(),
            src_resp: p[18..21].to_vec(),
            client_egress: p[21],
        }
    }

    fn members_string(&self) -> String {
        (0..3)
            .map(|i| {
                format!(
                    "{i},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
                    self.ingress[i],
                    self.consensus[i],
                    self.log[i],
                    self.catchup[i],
                    self.archive[i]
                )
            })
            .collect::<Vec<_>>()
            .join("|")
    }
}

fn launch_three_node_cluster(root: &Path, ports: &ClusterPorts) -> Vec<ClusterNode> {
    let members_str = ports.members_string();
    (0..3)
        .map(|i| {
            let archive_ep = format!("127.0.0.1:{}", ports.archive[i]);
            let repl_ep = format!("127.0.0.1:{}", ports.replication[i]);
            let src_resp_ep = format!("127.0.0.1:{}", ports.src_resp[i]);
            ClusterNode::launch(
                i as i32,
                NodeDirs::from_root(root, i as i32),
                &members_str,
                &archive_ep,
                &repl_ep,
                &src_resp_ep,
                true,
                -1,
                Arc::new(SharedServiceMetrics::default()),
            )
        })
        .collect()
}

fn wait_for_quorum_leader(nodes: &[ClusterNode], timeout: Duration) -> (usize, i64) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut leaders = Vec::new();
        let mut ready_count = 0usize;
        for (idx, n) in nodes.iter().enumerate() {
            if n.cmd.is_none() {
                continue;
            }
            if let Some((role, elec, term)) = read_cluster_status(n.aeron_dir(), 0) {
                if elec == ElectionState::Closed {
                    ready_count += 1;
                    if role == ClusterRole::Leader {
                        leaders.push((idx, term));
                    }
                }
            }
        }
        if leaders.len() == 1 && ready_count >= 2 {
            return leaders[0];
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let statuses: Vec<_> = nodes
        .iter()
        .filter(|n| n.cmd.is_some())
        .map(|n| (n.id, read_cluster_status(n.aeron_dir(), 0)))
        .collect();
    panic!("timed out waiting for Raft leader election across cluster nodes: {statuses:?}");
}

fn wait_all_nodes_closed(nodes: &[ClusterNode], timeout: Duration) {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        let closed = nodes
            .iter()
            .filter(|n| {
                matches!(
                    read_cluster_status(n.aeron_dir(), 0),
                    Some((_, ElectionState::Closed, _))
                )
            })
            .count();
        if closed == nodes.len() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn test_06_three_node_udp_election_and_replication() {
    let dir = TestDir::new("t06");
    let ports = ClusterPorts::alloc_3();
    let mut nodes = launch_three_node_cluster(dir.path(), &ports);

    let (leader_idx, _term) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    let follower_idx = (leader_idx + 1) % 3;

    // Wait until all 3 nodes complete initial election so replication covers all 3.
    wait_all_nodes_closed(&nodes, Duration::from_secs(10));

    // Deliberately point client at follower first to exercise EventCode::Redirect -> Leader.
    let follower_first_endpoints = format!(
        "{follower_idx}=127.0.0.1:{},{leader_idx}=127.0.0.1:{}",
        ports.ingress[follower_idx], ports.ingress[leader_idx]
    );
    let mut client = AeronCluster::connect_endpoints(
        nodes[leader_idx].aeron_dir(),
        follower_first_endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{}", ports.client_egress),
    )
    .expect("connect to 3-node cluster via redirect");
    assert_eq!(client.leader_member_id(), leader_idx as i32);

    for _ in 0..5 {
        let reply = send_expect_reply(&mut client, b"ADD:10", Duration::from_secs(5));
        assert!(reply.starts_with(b"TOTAL="));
    }

    let rep_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < rep_dl {
        if nodes
            .iter()
            .all(|n| n.metrics.total.load(Ordering::SeqCst) == 50)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    for n in &nodes {
        assert_eq!(
            n.metrics.total.load(Ordering::SeqCst),
            50,
            "node {} did not replicate total=50",
            n.id
        );
    }

    drop(client);
    for n in &mut nodes {
        n.shutdown();
    }
}

#[test]
fn test_07_three_node_leader_failover_and_client_reconnection() {
    let dir = TestDir::new("t07");
    let ports = ClusterPorts::alloc_3();
    let mut nodes = launch_three_node_cluster(dir.path(), &ports);

    let (leader_idx, term0) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    wait_all_nodes_closed(&nodes, Duration::from_secs(10));
    let client_node_idx = (leader_idx + 1) % 3;

    let endpoints: String = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ports.ingress[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut client = AeronCluster::connect_endpoints(
        nodes[client_node_idx].aeron_dir(),
        endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{}", ports.client_egress),
    )
    .unwrap();

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:25", Duration::from_secs(5)),
        b"TOTAL=25"
    );

    let rep_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < rep_dl {
        if nodes
            .iter()
            .all(|n| n.metrics.total.load(Ordering::SeqCst) == 25)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    // Kill the current Leader!
    nodes[leader_idx].shutdown();

    let (new_leader_idx, term1) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    assert_ne!(new_leader_idx, leader_idx);
    assert!(term1 > term0);

    let nl_dl = Instant::now() + Duration::from_secs(10);
    let mut saw_new_leader = false;
    while Instant::now() < nl_dl && !saw_new_leader {
        for ev in client.poll_egress() {
            if let EgressEvent::NewLeader { leader_member_id, .. } = ev {
                if leader_member_id == new_leader_idx as i32 {
                    saw_new_leader = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_new_leader, "client should receive NewLeaderEvent");

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:15", Duration::from_secs(8)),
        b"TOTAL=40"
    );

    drop(client);
    for n in &mut nodes {
        n.shutdown();
    }
}

#[test]
fn test_08_follower_restart_and_archive_catchup() {
    let dir = TestDir::new("t08");
    let ports = ClusterPorts::alloc_3();
    let members_str = ports.members_string();
    let mut nodes = launch_three_node_cluster(dir.path(), &ports);

    let (leader_idx, _) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    wait_all_nodes_closed(&nodes, Duration::from_secs(10));
    let follower_idx = (leader_idx + 1) % 3;

    let endpoints: String = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ports.ingress[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut client = AeronCluster::connect_endpoints(
        nodes[leader_idx].aeron_dir(),
        endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{}", ports.client_egress),
    )
    .unwrap();

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:10", Duration::from_secs(5)),
        b"TOTAL=10"
    );

    let rep_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < rep_dl {
        if nodes
            .iter()
            .all(|n| n.metrics.total.load(Ordering::SeqCst) == 10)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    // Stop the follower while cluster remains operational with 2/3 quorum.
    nodes[follower_idx].shutdown();

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:20", Duration::from_secs(5)),
        b"TOTAL=30"
    );
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:30", Duration::from_secs(5)),
        b"TOTAL=60"
    );

    // Restart the stopped follower on its persistent dirs and verify archive catchup.
    let restarted_metrics = Arc::new(SharedServiceMetrics::default());
    let mut restarted = ClusterNode::launch(
        follower_idx as i32,
        NodeDirs::from_root(dir.path(), follower_idx as i32),
        &members_str,
        &format!("127.0.0.1:{}", ports.archive[follower_idx]),
        &format!("127.0.0.1:{}", ports.replication[follower_idx]),
        &format!("127.0.0.1:{}", ports.src_resp[follower_idx]),
        false,
        -1,
        restarted_metrics.clone(),
    );

    let catchup_dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < catchup_dl {
        if restarted_metrics.total.load(Ordering::SeqCst) == 60 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(restarted_metrics.total.load(Ordering::SeqCst), 60);

    drop(client);
    restarted.shutdown();
    for n in &mut nodes {
        n.shutdown();
    }
}

#[test]
fn test_09_cluster_backup_sync_and_recovery() {
    let dir = TestDir::new("t09");
    let p = alloc_ports(12);
    let members_str = format!(
        "0,127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
        p[0], p[1], p[2], p[3], p[4]
    );
    let metrics = Arc::new(SharedServiceMetrics::default());
    let mut node = ClusterNode::launch(
        0,
        NodeDirs::from_root(dir.path(), 0),
        &members_str,
        &format!("127.0.0.1:{}", p[4]),
        &format!("127.0.0.1:{}", p[6]),
        &format!("127.0.0.1:{}", p[7]),
        true,
        0,
        metrics,
    );

    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
            read_cluster_status(node.aeron_dir(), 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut client = AeronCluster::connect_endpoints(
        node.aeron_dir(),
        format!("0=127.0.0.1:{}", p[0]),
        format!("aeron:udp?endpoint=127.0.0.1:{}", p[8]),
    )
    .unwrap();
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:77", Duration::from_secs(5)),
        b"TOTAL=77"
    );

    while client.send_admin_request_to_take_snapshot(12).is_err() {
        std::thread::sleep(Duration::from_millis(2));
    }
    let snap_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < snap_dl {
        for _ in client.poll_egress() {}
        if let Ok(rl) = RecordingLog::open(&node.dirs.cluster_dir, false, 0) {
            if rl.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID).is_some()
                && rl.get_latest_snapshot(0).is_some()
            {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Launch standalone ArchivingMediaDriver for backup node.
    let backup_aeron_dir = dir.path().join("backup_aeron");
    let backup_archive_dir = dir.path().join("backup_archive");
    let backup_cluster_dir = dir.path().join("backup_cluster");
    let bd_ctx = DriverContext::new()
        .set_aeron_dir(&backup_aeron_dir)
        .set_dir_delete_on_start(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_publication_term_buffer_length(64 * 1024)
        .set_ipc_term_buffer_length(64 * 1024);
    let ba_ctx = ArchiveContext::new()
        .aeron_directory_name(&backup_aeron_dir)
        .archive_dir(&backup_archive_dir)
        .delete_archive_on_start(true)
        .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[5]))
        .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[9]))
        .recording_events_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared);
    let mut backup_amd = ArchivingMediaDriver::launch(bd_ctx, ba_ctx).unwrap();

    let b_ctx = ClusterBackupContext::new()
        .aeron_dir(&backup_aeron_dir)
        .cluster_dir(&backup_cluster_dir)
        .cluster_members(&members_str)
        .catchup_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[10]))
        .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[9]))
        .src_response_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[11]));

    let mut backup = ClusterBackup::start(b_ctx).expect("start ClusterBackup");
    let sync_res = backup.sync_once().expect("ClusterBackup sync_once");
    assert!(sync_res.snapshots_replicated >= 2);
    assert!(sync_res.log_recording_id >= 0);
    assert!(sync_res.commit_position > 0);
    assert!(backup
        .recording_log()
        .get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID)
        .is_some());
    assert!(backup.recording_log().get_latest_snapshot(0).is_some());

    backup.close();
    backup_amd.close();
    drop(client);
    node.shutdown();
}

#[test]
fn test_10_cluster_tool_describe_and_shutdown() {
    let dir = TestDir::new("t10");
    let metrics = Arc::new(SharedServiceMetrics::default());
    let mut node = ClusterNode::launch(
        0,
        NodeDirs::from_root(dir.path(), 0),
        "",
        "",
        "",
        "",
        true,
        0,
        metrics.clone(),
    );

    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if let Some((ClusterRole::Leader, ElectionState::Closed, _)) =
            read_cluster_status(node.aeron_dir(), 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut client = AeronCluster::connect_ipc(node.aeron_dir()).unwrap();
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:5", Duration::from_secs(5)),
        b"TOTAL=5"
    );
    drop(client);

    let tool_bin = env!("CARGO_BIN_EXE_aeron-cluster-tool");
    let desc_out = Command::new(tool_bin)
        .arg(&node.dirs.cluster_dir)
        .arg("describe")
        .output()
        .expect("run aeron-cluster-tool describe");
    assert!(desc_out.status.success());
    let stdout = String::from_utf8_lossy(&desc_out.stdout);
    assert!(stdout.contains("MarkFile:"), "stdout={stdout}");
    assert!(stdout.contains("RecordingLog"), "stdout={stdout}");

    let shut_out = Command::new(tool_bin)
        .arg(&node.dirs.cluster_dir)
        .arg("shutdown")
        .output()
        .expect("run aeron-cluster-tool shutdown");
    assert!(
        shut_out.status.success(),
        "shutdown failed: stdout={} stderr={}",
        String::from_utf8_lossy(&shut_out.stdout),
        String::from_utf8_lossy(&shut_out.stderr)
    );

    let term_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < term_dl {
        if metrics.terminated.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(metrics.terminated.load(Ordering::SeqCst));

    let _ = ToggleState::Neutral;
    node.shutdown();
}

fn read_commit_position(aeron_dir: &Path, cluster_id: i32) -> Option<i64> {
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).ok()?;
    let reader = aeron.counters_reader();
    let cid = find_cluster_counter_id(&reader, CLUSTER_COMMIT_POSITION_TYPE_ID, cluster_id);
    if cid == NULL_COUNTER_ID {
        return None;
    }
    reader.get_counter_value(cid).ok()
}

fn read_service_log_position(aeron_dir: &Path, cluster_id: i32, service_id: i32) -> Option<i64> {
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).ok()?;
    let reader = aeron.counters_reader();
    let cid = find_service_counter_id(
        &reader,
        CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID,
        cluster_id,
        service_id,
    );
    if cid == NULL_COUNTER_ID {
        return None;
    }
    reader.get_counter_value(cid).ok()
}

#[test]
fn test_11_late_joining_follower_recovers_without_log_gap_and_wins_failover() {
    let dir = TestDir::new("t11");
    let ports = ClusterPorts::alloc_3();
    let members_str = ports.members_string();

    // Start only nodes 0 and 1 first so Term 0 advances well past log_position 0 before node 2 joins.
    let mut nodes: Vec<ClusterNode> = (0..2)
        .map(|i| {
            ClusterNode::launch(
                i as i32,
                NodeDirs::from_root(dir.path(), i as i32),
                &members_str,
                &format!("127.0.0.1:{}", ports.archive[i]),
                &format!("127.0.0.1:{}", ports.replication[i]),
                &format!("127.0.0.1:{}", ports.src_resp[i]),
                true,
                -1,
                Arc::new(SharedServiceMetrics::default()),
            )
        })
        .collect();

    let (leader_idx, _term0) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    wait_all_nodes_closed(&nodes, Duration::from_secs(10));

    let client_node_idx = 1 - leader_idx;
    let endpoints: String = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ports.ingress[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut client = AeronCluster::connect_endpoints(
        nodes[client_node_idx].aeron_dir(),
        endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{}", ports.client_egress),
    )
    .expect("connect to 2/3 quorum cluster");

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:10", Duration::from_secs(5)),
        b"TOTAL=10"
    );
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:20", Duration::from_secs(5)),
        b"TOTAL=30"
    );

    let rep_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < rep_dl {
        if nodes
            .iter()
            .all(|n| n.metrics.total.load(Ordering::SeqCst) == 30)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(nodes
        .iter()
        .all(|n| n.metrics.total.load(Ordering::SeqCst) == 30));

    // Launch node 2 late while Term 0 leader is already far past position 0.
    nodes.push(ClusterNode::launch(
        2,
        NodeDirs::from_root(dir.path(), 2),
        &members_str,
        &format!("127.0.0.1:{}", ports.archive[2]),
        &format!("127.0.0.1:{}", ports.replication[2]),
        &format!("127.0.0.1:{}", ports.src_resp[2]),
        true,
        -1,
        Arc::new(SharedServiceMetrics::default()),
    ));

    wait_all_nodes_closed(&nodes, Duration::from_secs(20));
    let catchup_dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < catchup_dl {
        if nodes[2].metrics.total.load(Ordering::SeqCst) == 30 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        nodes[2].metrics.total.load(Ordering::SeqCst),
        30,
        "late-joining follower must catch up and apply full Term 0 state"
    );

    // Verify node 2's Term 0 log recording has start_position == 0 (no gapped hole) and service counter matches.
    let rl2 = RecordingLog::open(&nodes[2].dirs.cluster_dir, false, 0).expect("open node2 RecordingLog");
    let term_entry = rl2.find_last_term().expect("node2 term entry");
    let mut archive2 = AeronArchive::connect(
        AeronArchiveContext::new()
            .aeron_directory_name(nodes[2].aeron_dir().to_string_lossy().as_ref())
            .control_request_channel("aeron:ipc")
            .control_request_stream_id(LOCAL_CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel("aeron:ipc")
            .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT + 91),
    )
    .expect("connect archive2");
    let rec_desc = archive2
        .list_recording(term_entry.recording_id)
        .expect("list node2 log recording")
        .expect("node2 recording exists");
    archive2.close();
    assert_eq!(
        rec_desc.start_position, 0,
        "late-joining follower must not retain a gapped recording starting > 0"
    );
    let commit2 = read_commit_position(nodes[2].aeron_dir(), 0).unwrap_or(0);
    assert!(commit2 > 0);
    let svc_pos_dl = Instant::now() + Duration::from_secs(2);
    let mut svc_pos2 = read_service_log_position(nodes[2].aeron_dir(), 0, 0).unwrap_or(0);
    while svc_pos2 != commit2 && Instant::now() < svc_pos_dl {
        std::thread::sleep(Duration::from_millis(10));
        svc_pos2 = read_service_log_position(nodes[2].aeron_dir(), 0, 0).unwrap_or(0);
    }
    assert_eq!(svc_pos2, commit2);

    // Now fail over from Term 0 leader and ensure total remains preserved (RPO=0).
    nodes[leader_idx].shutdown();
    let (_new_leader_idx, _term1) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    let nl_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < nl_dl {
        if client.poll_egress().iter().any(|ev| matches!(ev, EgressEvent::NewLeader { .. })) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:15", Duration::from_secs(8)),
        b"TOTAL=45"
    );

    drop(client);
    for n in &mut nodes {
        n.shutdown();
    }
}

#[test]
fn test_12_failover_replays_lagging_service_before_serving_new_term() {
    let dir = TestDir::new("t12");
    let ports = ClusterPorts::alloc_3();
    let mut nodes = launch_three_node_cluster(dir.path(), &ports);

    let (leader_idx, term0) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    wait_all_nodes_closed(&nodes, Duration::from_secs(10));

    let endpoints: String = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", ports.ingress[i]))
        .collect::<Vec<_>>()
        .join(",");
    let client_node_idx = (leader_idx + 1) % 3;
    let mut client = AeronCluster::connect_endpoints(
        nodes[client_node_idx].aeron_dir(),
        endpoints,
        format!("aeron:udp?endpoint=127.0.0.1:{}", ports.client_egress),
    )
    .expect("connect client");

    // Establish initial session open across all services before pausing followers' service application.
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:5", Duration::from_secs(5)),
        b"TOTAL=5"
    );
    let init_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < init_dl {
        if nodes.iter().all(|n| n.metrics.total.load(Ordering::SeqCst) == 5) {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(nodes.iter().all(|n| n.metrics.total.load(Ordering::SeqCst) == 5));

    // Pause service message handling on both followers while ConsensusModule continues replicating & committing.
    for (idx, n) in nodes.iter().enumerate() {
        if idx != leader_idx {
            n.metrics.pause_messages.store(true, Ordering::Release);
        }
    }

    assert_eq!(
        send_expect_reply(&mut client, b"ADD:10", Duration::from_secs(5)),
        b"TOTAL=15"
    );
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:20", Duration::from_secs(5)),
        b"TOTAL=35"
    );
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:25", Duration::from_secs(5)),
        b"TOTAL=60"
    );

    let leader_commit = read_commit_position(nodes[leader_idx].aeron_dir(), 0).unwrap();
    let commit_dl = Instant::now() + Duration::from_secs(10);
    let mut all_committed = false;
    while Instant::now() < commit_dl {
        if nodes
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != leader_idx)
            .all(|(_, n)| read_commit_position(n.aeron_dir(), 0).unwrap_or(0) >= leader_commit)
        {
            all_committed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        all_committed,
        "followers must reach leader commit_position {leader_commit} before failover"
    );
    for (idx, n) in nodes.iter().enumerate() {
        if idx != leader_idx {
            assert_eq!(
                n.metrics.total.load(Ordering::SeqCst),
                5,
                "follower {idx} service should still be paused before failover"
            );
            assert!(
                read_service_log_position(n.aeron_dir(), 0, 0).unwrap_or(0) < leader_commit,
                "follower {idx} service log_position must lag behind commit_position"
            );
        }
    }

    // Shutdown Term 0 leader while followers' services still lag; release pause once election starts.
    nodes[leader_idx].shutdown();
    let elec_dl = Instant::now() + Duration::from_secs(10);
    let mut all_in_election = false;
    while Instant::now() < elec_dl {
        if nodes.iter().enumerate().all(|(i, n)| {
            i == leader_idx
                || matches!(
                    read_cluster_status(n.aeron_dir(), 0),
                    Some((_, elec, _)) if elec != ElectionState::Closed
                )
        }) {
            all_in_election = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        all_in_election,
        "surviving followers must enter election while services are paused"
    );
    for (idx, n) in nodes.iter().enumerate() {
        if idx != leader_idx {
            n.metrics.pause_messages.store(false, Ordering::Release);
        }
    }

    let (new_leader_idx, term1) = wait_for_quorum_leader(&nodes, Duration::from_secs(20));
    assert_ne!(new_leader_idx, leader_idx);
    assert!(term1 > term0);

    let nl_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < nl_dl {
        if client.poll_egress().iter().any(|ev| matches!(ev, EgressEvent::NewLeader { .. })) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        send_expect_reply(&mut client, b"ADD:5", Duration::from_secs(8)),
        b"TOTAL=65"
    );
    let final_dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < final_dl {
        if nodes
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != leader_idx)
            .all(|(_, n)| n.metrics.total.load(Ordering::SeqCst) == 65)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    for (idx, n) in nodes.iter().enumerate() {
        if idx != leader_idx {
            assert_eq!(
                n.metrics.total.load(Ordering::SeqCst),
                65,
                "surviving node {idx} must catch up to TOTAL=65"
            );
        }
    }

    drop(client);
    for n in &mut nodes {
        n.shutdown();
    }
}
