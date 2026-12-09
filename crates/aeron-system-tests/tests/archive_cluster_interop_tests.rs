use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aeron_archive::{
    AeronArchive, AeronArchiveContext, AllowAllAuthorisationService, ArchiveContext,
    ArchiveThreadingMode, ArchivingMediaDriver, RecordingPos, SourceLocation, NULL_COUNTER_ID,
};
use aeron_client::{ExclusivePublication, FragmentAssembler, Header, Image};
use aeron_cluster::{
    find_cluster_counter_id, AeronCluster, AeronClusterContext, CloseReason, Cluster,
    ClusterRole, ClusteredMediaDriver, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModuleContext, EgressEvent, ElectionState,
};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::counters::{CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID};
use aeron_driver::{Context as DriverContext, ThreadingMode};
use aeron_system_tests::{
    alloc_udp_ports, compile_java_source, launch_driver, make_seq_payload, offer_retry_exclusive,
    require_java_env, spawn_java_class, verify_seq_payload, wait_for_file, wait_until, ChildGuard,
    JavaInteropEnv, TestDir,
};

struct JavaDaemon {
    guard: ChildGuard,
    stop_file: PathBuf,
}

impl JavaDaemon {
    fn launch(
        env: &JavaInteropEnv,
        classes_dir: &Path,
        ready_file: &Path,
        stop_file: PathBuf,
        args: &[&str],
    ) -> Self {
        let guard = spawn_java_class(env, classes_dir, "InteropArchiveCluster", args);
        wait_for_file(ready_file, Duration::from_secs(30));
        Self { guard, stop_file }
    }
}

impl Drop for JavaDaemon {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.stop_file, b"stop\n");
        self.guard.wait_or_terminate(Duration::from_secs(5));
    }
}

struct EchoClusterService;

impl ClusteredService for EchoClusterService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot_image: Option<&Image>) {}

    fn on_session_open(&mut self, _cluster: &mut Cluster, _id: i64, _timestamp: i64) {}

    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _id: i64,
        _timestamp: i64,
        _close_reason: CloseReason,
    ) {
    }

    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        _timestamp: i64,
        buffer: &[u8],
        _header: &Header,
    ) {
        let req = std::str::from_utf8(buffer).expect("utf8 ping payload");
        let reply = format!("echo:{req}");
        for _ in 0..200 {
            if cluster.offer_session(cluster_session_id, reply.as_bytes()).is_ok() {
                return;
            }
            std::thread::yield_now();
        }
        panic!("failed offering Rust cluster echo response");
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, _correlation_id: i64, _timestamp: i64) {}

    fn on_take_snapshot(&mut self, _cluster: &mut Cluster, _pub: &mut ExclusivePublication) {}
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_java_archive_with_rust_client() {
    let Some(jenv) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_jarch_rcli");
    let classes_dir = tmp.sub("classes");
    compile_java_source(&jenv, "InteropArchiveCluster.java", &classes_dir);

    let ports = alloc_udp_ports(2);
    let ctrl_ep = format!("127.0.0.1:{}", ports[0]);
    let repl_ep = format!("127.0.0.1:{}", ports[1]);
    let aeron_dir = tmp.path().join("jarch_aeron");
    let archive_dir = tmp.sub("jarch_store");
    let ready_file = tmp.path().join("jarch.ready");
    let stop_file = tmp.path().join("jarch.stop");

    let _jdrv = JavaDaemon::launch(
        &jenv,
        &classes_dir,
        &ready_file,
        stop_file.clone(),
        &[
            "archive-server",
            &aeron_dir.to_string_lossy(),
            &archive_dir.to_string_lossy(),
            &ctrl_ep,
            &repl_ep,
            &ready_file.to_string_lossy(),
            &stop_file.to_string_lossy(),
        ],
    );

    let mut archive = AeronArchive::connect(
        AeronArchiveContext::new()
            .aeron_directory_name(aeron_dir.to_string_lossy())
            .control_request_channel(IPC_CHANNEL)
            .control_response_channel(IPC_CHANNEL),
    )
    .expect("connect Rust AeronArchive to Java ArchivingMediaDriver");

    let stream_id = 4001;
    let replay_stream_id = 4002;
    let sub_id = archive
        .start_recording(IPC_CHANNEL, stream_id, SourceLocation::Local)
        .unwrap();

    let mut pub_ = archive
        .aeron()
        .add_exclusive_publication(IPC_CHANNEL, stream_id)
        .unwrap();
    assert!(wait_until(Duration::from_secs(10), || pub_.is_connected()));

    let mut rec_id = 0i64;
    assert!(wait_until(Duration::from_secs(10), || {
        let reader = archive.aeron().counters_reader();
        let cid =
            RecordingPos::find_counter_id_by_session(&reader, pub_.session_id(), archive.archive_id());
        if cid != NULL_COUNTER_ID {
            let id = RecordingPos::get_recording_id(&reader, cid);
            if id >= 0 {
                rec_id = id;
                return true;
            }
        }
        false
    }));

    let count = 30u64;
    let mut last_pos = 0i64;
    for seq in 0..count {
        last_pos = offer_retry_exclusive(
            &mut pub_,
            &make_seq_payload(seq, 64),
            Duration::from_secs(5),
        );
    }

    assert!(wait_until(Duration::from_secs(10), || {
        archive.get_recording_position(rec_id).unwrap_or(-1) >= last_pos
    }));
    drop(pub_);
    assert!(wait_until(Duration::from_secs(10), || {
        archive.get_stop_position(rec_id).unwrap_or(-1) == last_pos
    }));
    archive.stop_recording_subscription(sub_id).unwrap();

    let desc = archive
        .list_recording(rec_id)
        .unwrap()
        .expect("recording descriptor from Java Archive");
    assert_eq!(desc.recording_id, rec_id);
    assert_eq!(desc.stop_position, last_pos);

    let (_replay_id, replay_sub) = archive
        .replay(rec_id, 0, last_pos, IPC_CHANNEL, replay_stream_id)
        .unwrap();
    let recv = Cell::new(0u64);
    let mut asm = FragmentAssembler::new(|data, _| {
        let cur = recv.get();
        verify_seq_payload(data, cur, 64);
        recv.set(cur + 1);
    });
    assert!(wait_until(Duration::from_secs(10), || {
        replay_sub.poll(|d, h| asm.on_fragment(d, h), 16);
        recv.get() == count
    }));
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_rust_archive_with_java_client() {
    let Some(jenv) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_rarch_jcli");
    let classes_dir = tmp.sub("classes");
    compile_java_source(&jenv, "InteropArchiveCluster.java", &classes_dir);

    let ports = alloc_udp_ports(2);
    let aeron_dir = tmp.sub("rarch_aeron");
    let archive_dir = tmp.sub("rarch_store");
    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_threading_mode(ThreadingMode::Shared)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .archive_dir(&archive_dir)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024)
        .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]))
        .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let mut amd =
        ArchivingMediaDriver::launch(d_ctx, a_ctx).expect("launch Rust ArchivingMediaDriver");

    let done_file = tmp.path().join("jcli.done");
    let mut j_cli = spawn_java_class(
        &jenv,
        &classes_dir,
        "InteropArchiveCluster",
        &[
            "archive-client",
            &aeron_dir.to_string_lossy(),
            "4101",
            "4102",
            "30",
            &done_file.to_string_lossy(),
        ],
    );
    j_cli.wait_success(Duration::from_secs(25), "Java archive-client");
    assert!(done_file.is_file());
    amd.close();
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_java_cluster_with_rust_client() {
    let Some(jenv) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_jclus_rcli");
    let classes_dir = tmp.sub("classes");
    compile_java_source(&jenv, "InteropArchiveCluster.java", &classes_dir);

    let ports = alloc_udp_ports(7);
    let jdrv_dir = tmp.path().join("jclus_aeron");
    let cluster_dir = tmp.sub("jclus_dir");
    let archive_dir = tmp.sub("jclus_arch");
    let ready_file = tmp.path().join("jclus.ready");
    let stop_file = tmp.path().join("jclus.stop");
    let p_strs: Vec<String> = ports[..6].iter().map(|p| p.to_string()).collect();

    let _jclus = JavaDaemon::launch(
        &jenv,
        &classes_dir,
        &ready_file,
        stop_file.clone(),
        &[
            "cluster-server",
            &jdrv_dir.to_string_lossy(),
            &cluster_dir.to_string_lossy(),
            &archive_dir.to_string_lossy(),
            &p_strs[0],
            &p_strs[1],
            &p_strs[2],
            &p_strs[3],
            &p_strs[4],
            &p_strs[5],
            &ready_file.to_string_lossy(),
            &stop_file.to_string_lossy(),
        ],
    );

    let rs_cli_dir = tmp.sub("rs_cli_aeron");
    let _rs_drv = launch_driver(&rs_cli_dir, |c| c.small_buffers());
    let ingress_endpoints = format!("0=127.0.0.1:{}", ports[0]);
    let egress_channel = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[6]);

    let mut client = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&rs_cli_dir)
            .ingress_channel("aeron:udp")
            .ingress_endpoints(ingress_endpoints)
            .egress_channel(egress_channel),
    )
    .expect("connect Rust AeronCluster client to Java cluster");

    for i in 0..10 {
        let msg = format!("ping-{i}");
        assert!(wait_until(Duration::from_secs(5), || {
            let _ = client.poll_egress();
            client.offer(msg.as_bytes()).is_ok()
        }));
        let expected = format!("echo:{msg}");
        let mut got = false;
        assert!(wait_until(Duration::from_secs(10), || {
            for ev in client.poll_egress() {
                if let EgressEvent::Message { data, .. } = ev {
                    if String::from_utf8_lossy(&data) == expected {
                        got = true;
                    }
                }
            }
            got
        }));
    }
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_rust_cluster_with_java_client() {
    let Some(jenv) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_rclus_jcli");
    let classes_dir = tmp.sub("classes");
    compile_java_source(&jenv, "InteropArchiveCluster.java", &classes_dir);

    let ports = alloc_udp_ports(7);
    let rdrv_dir = tmp.sub("rclus_aeron");
    let cluster_dir = tmp.sub("rclus_dir");
    let archive_dir = tmp.sub("rclus_arch");

    let members = format!(
        "0,127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
        ports[0], ports[1], ports[2], ports[3], ports[4]
    );
    let d_ctx = DriverContext::new()
        .set_aeron_dir(&rdrv_dir)
        .set_threading_mode(ThreadingMode::Shared)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .archive_dir(&archive_dir)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024)
        .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[4]))
        .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[5]))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let cm_ctx = ConsensusModuleContext::new()
        .member_id(0)
        .appointed_leader_id(0)
        .cluster_dir(&cluster_dir)
        .cluster_members(members)
        .ingress_channel("aeron:udp")
        .log_channel("aeron:udp")
        .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[5]))
        .authorisation_service(std::sync::Arc::new(AllowAllAuthorisationService))
        .delete_dir_on_start(true);
    let mut cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx)
        .expect("launch Rust ClusteredMediaDriver");
    let cmd_dir = cmd.aeron_dir().expect("cluster aeron dir");

    let svc_ctx = ClusteredServiceContainerContext::new()
        .aeron_dir(&cmd_dir)
        .cluster_dir(&cluster_dir)
        .service_id(0);
    let mut svc = ClusteredServiceContainer::launch(svc_ctx, EchoClusterService)
        .expect("launch Rust ClusteredServiceContainer");

    let probe = aeron_client::Aeron::connect(
        aeron_client::Context::new().set_aeron_dir(&cmd_dir),
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(15), || {
        let reader = probe.counters_reader();
        let role_id = find_cluster_counter_id(&reader, CLUSTER_NODE_ROLE_TYPE_ID, 0);
        let elec_id = find_cluster_counter_id(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, 0);
        if role_id == NULL_COUNTER_ID || elec_id == NULL_COUNTER_ID {
            return false;
        }
        let role = reader
            .get_counter_value(role_id)
            .ok()
            .map(ClusterRole::from_i64);
        let elec = reader
            .get_counter_value(elec_id)
            .ok()
            .map(ElectionState::from_i64);
        role == Some(ClusterRole::Leader) && elec == Some(ElectionState::Closed)
    }));

    let jcli_dir = tmp.sub("jcli_aeron");
    let _jcli_drv = launch_driver(&jcli_dir, |c| c.small_buffers());
    let ingress_endpoints = format!("0=127.0.0.1:{}", ports[0]);
    let egress_channel = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[6]);
    let done_file = tmp.path().join("jclus_cli.done");

    let mut j_cli = spawn_java_class(
        &jenv,
        &classes_dir,
        "InteropArchiveCluster",
        &[
            "cluster-client",
            &jcli_dir.to_string_lossy(),
            &ingress_endpoints,
            &egress_channel,
            "10",
            &done_file.to_string_lossy(),
        ],
    );
    j_cli.wait_success(Duration::from_secs(25), "Java cluster-client");
    assert!(done_file.is_file());

    svc.close();
    cmd.close();
}
