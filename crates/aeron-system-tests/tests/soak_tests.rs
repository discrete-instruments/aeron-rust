use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{
    AeronArchive, AllowAllAuthorisationService, Archive, ArchiveContext, ArchiveThreadingMode,
    ArchivingMediaDriver, Catalog, RecordingPos, SourceLocation, NULL_COUNTER_ID, NULL_POSITION,
};
use aeron_client::{
    Aeron, Context as ClientContext, ExclusivePublication, FragmentAssembler, Header, Image,
};
use aeron_cluster::{
    find_cluster_counter_id, AeronCluster, AeronClusterContext, CloseReason, Cluster, ClusterRole,
    ClusteredMediaDriver, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModuleContext, EgressEvent, ElectionState,
};
use aeron_common::clock::SystemEpochClock;
use aeron_common::counters::{
    CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID,
};
use aeron_common::protocol::HDR_TYPE_DATA;
use aeron_driver::{Context as DriverContext, LossGenerator, MediaDriver, ThreadingMode};
use aeron_sequencer::client::{SequencerClient, SequencerClientEvent};
use aeron_sequencer::codecs::SequencerEgressResponse;
use aeron_sequencer::{SequencerConfig, SequencerExtension, SequencerTelemetry};
use aeron_system_tests::{
    alloc_udp_ports, make_seq_payload, offer_retry_exclusive, verify_seq_payload, wait_until,
    ChildGuard, TestDir,
};

struct FaultSwitch {
    isolated: AtomicBool,
    loss_every_n: u64,
    min_offset: i32,
    counter: AtomicU64,
}

impl FaultSwitch {
    fn new(loss_every_n: u64, min_offset: i32) -> Self {
        Self {
            isolated: AtomicBool::new(false),
            loss_every_n,
            min_offset,
            counter: AtomicU64::new(0),
        }
    }
}

impl LossGenerator for FaultSwitch {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        header_type: i16,
        _term_id: i32,
        term_offset: i32,
        _length: usize,
    ) -> bool {
        if self.isolated.load(Ordering::Acquire) {
            return true;
        }
        if self.loss_every_n == 0 || header_type != HDR_TYPE_DATA || term_offset < self.min_offset {
            return false;
        }
        let idx = self.counter.fetch_add(1, Ordering::Relaxed);
        idx.wrapping_rem(self.loss_every_n) == 0
    }
}

#[derive(Default)]
struct CounterMetrics {
    total: AtomicI64,
}

struct CounterClusterService {
    metrics: Arc<CounterMetrics>,
}

impl CounterClusterService {
    fn offer_reply(cluster: &mut Cluster, session_id: i64, data: &[u8]) {
        if cluster.role() != ClusterRole::Leader {
            return;
        }
        let dl = Instant::now() + Duration::from_secs(2);
        while cluster.offer_session(session_id, data).is_err() && Instant::now() < dl {
            std::thread::sleep(Duration::from_micros(250));
        }
    }
}

impl ClusteredService for CounterClusterService {
    fn on_start(&mut self, _cluster: &mut Cluster, snapshot_image: Option<&Image>) {
        if let Some(img) = snapshot_image {
            let dl = Instant::now() + Duration::from_secs(5);
            while !img.is_end_of_stream() && !img.is_closed() && Instant::now() < dl {
                if img.poll(
                    |data, _| {
                        if data.len() >= 8 {
                            let val = i64::from_le_bytes(data[..8].try_into().unwrap());
                            self.metrics.total.store(val, Ordering::SeqCst);
                        }
                    },
                    16,
                ) == 0
                {
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
    }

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
        session_id: i64,
        _timestamp: i64,
        buffer: &[u8],
        _header: &Header,
    ) {
        let text = std::str::from_utf8(buffer).unwrap_or("");
        if let Some(rest) = text.strip_prefix("ADD:") {
            if let Ok(delta) = rest.trim().parse::<i64>() {
                let updated = self.metrics.total.fetch_add(delta, Ordering::SeqCst) + delta;
                Self::offer_reply(cluster, session_id, format!("TOTAL={updated}").as_bytes());
                return;
            }
        }
        Self::offer_reply(cluster, session_id, buffer);
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, _correlation_id: i64, _timestamp: i64) {}

    fn on_take_snapshot(&mut self, _cluster: &mut Cluster, snapshot_pub: &mut ExclusivePublication) {
        let val = self.metrics.total.load(Ordering::SeqCst).to_le_bytes();
        let dl = Instant::now() + Duration::from_secs(5);
        while snapshot_pub.offer(&val).is_err() && Instant::now() < dl {
            std::thread::yield_now();
        }
    }
}

struct ClusterDirs {
    aeron_dir: PathBuf,
    archive_dir: PathBuf,
    cluster_dir: PathBuf,
}

impl ClusterDirs {
    fn from_root(root: &Path, id: usize) -> Self {
        let base = root.join(format!("n{id}"));
        let aeron_dir = base.join("aeron");
        let archive_dir = base.join("archive");
        let cluster_dir = base.join("cluster");
        std::fs::create_dir_all(&aeron_dir).unwrap();
        std::fs::create_dir_all(&archive_dir).unwrap();
        std::fs::create_dir_all(&cluster_dir).unwrap();
        Self {
            aeron_dir,
            archive_dir,
            cluster_dir,
        }
    }
}

struct ManagedClusterNode {
    svc: Option<ClusteredServiceContainer>,
    cmd: Option<ClusteredMediaDriver>,
    metrics: Arc<CounterMetrics>,
}

impl ManagedClusterNode {
    fn launch(
        id: usize,
        dirs: ClusterDirs,
        members_str: &str,
        ports: [u16; 3],
        delete_on_start: bool,
        fault: Arc<FaultSwitch>,
    ) -> Self {
        let [archive_port, repl_port, src_resp_port] = ports;
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&dirs.aeron_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared)
            .set_publication_term_buffer_length(64 * 1024)
            .set_ipc_term_buffer_length(64 * 1024)
            .set_send_loss_generator(Arc::clone(&fault) as Arc<dyn LossGenerator>)
            .set_receive_loss_generator(fault);

        let a_ctx = ArchiveContext::new()
            .aeron_directory_name(&dirs.aeron_dir)
            .archive_dir(&dirs.archive_dir)
            .delete_archive_on_start(delete_on_start)
            .recording_events_enabled(false)
            .threading_mode(ArchiveThreadingMode::Shared)
            .segment_file_length(128 * 1024)
            .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{archive_port}"))
            .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{repl_port}"));

        let cm_ctx = ConsensusModuleContext::new()
            .member_id(id as i32)
            .cluster_members(members_str)
            .cluster_dir(&dirs.cluster_dir)
            .authorisation_service(Arc::new(AllowAllAuthorisationService))
            .delete_dir_on_start(delete_on_start)
            .leader_heartbeat_timeout_ns(900_000_000)
            .election_timeout_ns(500_000_000)
            .startup_canvass_timeout_ns(350_000_000)
            .ingress_channel("aeron:udp")
            .log_channel("aeron:udp")
            .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{repl_port}"))
            .src_response_channel(format!("aeron:udp?endpoint=127.0.0.1:{src_resp_port}"));

        let cmd = ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch cluster node");
        let aeron_dir = cmd.aeron_dir().unwrap();
        let metrics = Arc::new(CounterMetrics::default());
        let svc_ctx = ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(aeron_dir)
            .cluster_dir(&dirs.cluster_dir);
        let svc = ClusteredServiceContainer::launch(
            svc_ctx,
            CounterClusterService {
                metrics: Arc::clone(&metrics),
            },
        )
        .expect("launch service container");

        Self {
            svc: Some(svc),
            cmd: Some(cmd),
            metrics,
        }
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

impl Drop for ManagedClusterNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn read_cluster_status_from(aeron: &Aeron) -> Option<(ClusterRole, ElectionState)> {
    let reader = aeron.counters_reader();
    let role_id = find_cluster_counter_id(&reader, CLUSTER_NODE_ROLE_TYPE_ID, 0);
    let elec_id = find_cluster_counter_id(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, 0);
    if role_id == NULL_COUNTER_ID || elec_id == NULL_COUNTER_ID {
        return None;
    }
    let role = reader
        .get_counter_value(role_id)
        .ok()
        .map(ClusterRole::from_i64)?;
    let elec = reader
        .get_counter_value(elec_id)
        .ok()
        .map(ElectionState::from_i64)?;
    Some((role, elec))
}

fn read_cluster_status(aeron_dir: &Path) -> Option<(ClusterRole, ElectionState)> {
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).ok()?;
    read_cluster_status_from(&aeron)
}

fn wait_for_quorum_leader(
    aeron_dirs: &[PathBuf],
    expected_closed: usize,
    skip_idx: Option<usize>,
    timeout: Duration,
) -> usize {
    let mut clients: Vec<Option<Aeron>> = (0..aeron_dirs.len()).map(|_| None).collect();
    let mut last_statuses: Vec<Option<(ClusterRole, ElectionState)>> =
        vec![None; aeron_dirs.len()];
    let mut found = None;
    assert!(
        wait_until(timeout, || {
            let mut leaders = Vec::new();
            let mut closed = 0usize;
            for (idx, dir) in aeron_dirs.iter().enumerate() {
                if Some(idx) == skip_idx {
                    last_statuses[idx] = None;
                    continue;
                }
                if clients[idx].is_none() {
                    clients[idx] = Aeron::connect(ClientContext::new().set_aeron_dir(dir)).ok();
                }
                let status = clients[idx].as_ref().and_then(read_cluster_status_from);
                last_statuses[idx] = status;
                if let Some((role, ElectionState::Closed)) = status {
                    closed += 1;
                    if role == ClusterRole::Leader {
                        leaders.push(idx);
                    }
                }
            }
            if leaders.len() == 1 && closed >= expected_closed {
                found = Some(leaders[0]);
                true
            } else {
                false
            }
        }),
        "timed out waiting for quorum leader (expected_closed={expected_closed}, last={last_statuses:?})"
    );
    found.unwrap()
}

fn cluster_send_add(client: &mut AeronCluster, delta: i64, expected_total: i64) {
    let payload = format!("ADD:{delta}");
    assert!(wait_until(Duration::from_secs(5), || {
        let _ = client.poll_egress();
        client.offer(payload.as_bytes()).is_ok()
    }));
    let expected = format!("TOTAL={expected_total}");
    let mut got = false;
    assert!(wait_until(Duration::from_secs(8), || {
        for ev in client.poll_egress() {
            if let EgressEvent::Message { data, .. } = ev {
                if std::str::from_utf8(&data).unwrap_or("") == expected {
                    got = true;
                }
            }
        }
        got
    }));
}

fn seq_send_expect(
    client: &mut SequencerClient,
    client_id: i64,
    corr: i64,
    msg_id: i64,
    payload: &[u8],
) -> SequencerEgressResponse {
    assert!(wait_until(Duration::from_secs(5), || {
        let _ = client.poll_responses();
        client
            .send_message(client_id, corr, msg_id, 1, 1_000_000, payload)
            .is_ok()
    }));
    let mut reply = None;
    assert!(wait_until(Duration::from_secs(8), || {
        for ev in client.poll_responses() {
            if let SequencerClientEvent::Egress(r) = ev {
                if r.client_id == client_id && r.correlation_id == corr {
                    reply = Some(r);
                    return true;
                }
            }
        }
        false
    }));
    reply.unwrap()
}

#[test]
fn archive_restart_and_udp_loss_soak() {
    let tmp = TestDir::new("soak_arch");
    let d_dir = tmp.sub("aeron");
    let a_dir = tmp.sub("archive");
    let ports = alloc_udp_ports(3);
    let data_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let replay_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);

    // Drop every 9th UDP DATA packet after offset 64 while recording across restarts.
    let send_loss = Arc::new(FaultSwitch::new(9, 64));
    let mut driver = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_send_loss_generator(send_loss)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
    )
    .expect("launch driver");

    let mut recorded: Vec<(i64, i64, u64)> = Vec::new();
    let msg_len = 512usize;
    let per_cycle = 150u64;

    for cycle in 0..3u64 {
        let archive = Archive::launch(
            ArchiveContext::new()
                .small_buffers()
                .aeron_directory_name(&d_dir)
                .archive_dir(&a_dir)
                .archive_id(7788)
                .segment_file_length(128 * 1024)
                .threading_mode(ArchiveThreadingMode::Shared)
                .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[2]))
                .delete_archive_on_start(cycle == 0),
        )
        .expect("launch archive cycle");

        let mut client = AeronArchive::connect_local(&d_dir.to_string_lossy()).unwrap();
        let stream_id = 5100 + cycle as i32;
        let sub_id = client
            .start_recording(&data_ch, stream_id, SourceLocation::Remote)
            .unwrap();
        let mut pub_ = client
            .aeron()
            .add_exclusive_publication(&data_ch, stream_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(8), || pub_.is_connected()));

        let mut rec_id = 0i64;
        assert!(wait_until(Duration::from_secs(8), || {
            let reader = client.aeron().counters_reader();
            let cid = RecordingPos::find_counter_id_by_session(
                &reader,
                pub_.session_id(),
                client.archive_id(),
            );
            if cid != NULL_COUNTER_ID {
                let id = RecordingPos::get_recording_id(&reader, cid);
                if id >= 0 {
                    rec_id = id;
                    return true;
                }
            }
            false
        }));

        let base_seq = cycle * 1_000;
        let mut last_pos = 0i64;
        for i in 0..per_cycle {
            last_pos = offer_retry_exclusive(
                &mut pub_,
                &make_seq_payload(base_seq + i, msg_len),
                Duration::from_secs(5),
            );
        }

        assert!(wait_until(Duration::from_secs(12), || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= last_pos
        }));
        drop(pub_);
        assert!(wait_until(Duration::from_secs(8), || {
            client.get_stop_position(rec_id).unwrap_or(-1) >= last_pos
        }));
        client.stop_recording_subscription(sub_id).unwrap();
        client.close();
        archive.close();

        if cycle == 0 {
            let mut cat = Catalog::open(&a_dir, 64 * 1024, 0, None, Arc::new(SystemEpochClock))
                .expect("open catalog");
            cat.update_stop_position(rec_id, NULL_POSITION).unwrap();
        }
        recorded.push((rec_id, last_pos, base_seq));
    }

    let archive = Archive::launch(
        ArchiveContext::new()
            .small_buffers()
            .aeron_directory_name(&d_dir)
            .archive_dir(&a_dir)
            .archive_id(7788)
            .segment_file_length(128 * 1024)
            .threading_mode(ArchiveThreadingMode::Shared)
            .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", ports[2])),
    )
    .expect("reopen persisted archive");

    let mut client = AeronArchive::connect_local(&d_dir.to_string_lossy()).unwrap();
    for (idx, (rec_id, end_pos, base_seq)) in recorded.into_iter().enumerate() {
        let desc = client.list_recording(rec_id).unwrap().expect("recording");
        assert_eq!(desc.stop_position, end_pos);
        let (_replay_id, sub) = client
            .replay(rec_id, 0, end_pos, &replay_ch, 5200 + idx as i32)
            .unwrap();
        let recv = std::cell::Cell::new(0u64);
        let mut asm = FragmentAssembler::new(|data, _| {
            let cur = recv.get();
            verify_seq_payload(data, base_seq + cur, msg_len);
            recv.set(cur + 1);
        });
        assert!(wait_until(Duration::from_secs(10), || {
            sub.poll(|d, h| asm.on_fragment(d, h), 16);
            recv.get() == per_cycle
        }));
    }
    client.close();
    archive.close();
    driver.close();
}

#[test]
fn cluster_three_node_partition_and_rolling_restart_soak() {
    let tmp = TestDir::new("soak_cluster");
    let p = alloc_udp_ports(21);
    let members_str = (0..3)
        .map(|i| {
            format!(
                "{i},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
                p[i],
                p[3 + i],
                p[6 + i],
                p[9 + i],
                p[12 + i]
            )
        })
        .collect::<Vec<_>>()
        .join("|");
    let ingress_eps = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", p[i]))
        .collect::<Vec<_>>()
        .join(",");

    let switches: Vec<Arc<FaultSwitch>> = (0..3)
        .map(|_| Arc::new(FaultSwitch::new(0, 0)))
        .collect();
    let dirs: Vec<ClusterDirs> = (0..3)
        .map(|i| ClusterDirs::from_root(tmp.path(), i))
        .collect();
    let aeron_dirs: Vec<PathBuf> = dirs.iter().map(|d| d.aeron_dir.clone()).collect();

    let mut nodes: Vec<Option<ManagedClusterNode>> = dirs
        .into_iter()
        .enumerate()
        .map(|(i, node_dirs)| {
            Some(ManagedClusterNode::launch(
                i,
                node_dirs,
                &members_str,
                [p[12 + i], p[15 + i], p[18 + i]],
                true,
                Arc::clone(&switches[i]),
            ))
        })
        .collect();

    let l1 = wait_for_quorum_leader(&aeron_dirs, 3, None, Duration::from_secs(30));
    let c_dir = tmp.sub("cli_aeron");
    let _c_drv = aeron_system_tests::launch_driver(&c_dir, |c| c.small_buffers());

    let mut running_total = 0i64;
    let mut cli1 = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&c_dir)
            .ingress_channel("aeron:udp")
            .ingress_endpoints(&ingress_eps)
            .egress_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", alloc_udp_ports(1)[0])),
    )
    .expect("connect initial cluster client");
    let term1 = cli1.leadership_term_id();
    for n in 1..=40i64 {
        running_total += n;
        cluster_send_add(&mut cli1, n, running_total);
    }
    cli1.close();

    // Partition L1 without closing it; remaining 2 nodes elect L2 in a higher term.
    switches[l1].isolated.store(true, Ordering::Release);
    let l2 = wait_for_quorum_leader(&aeron_dirs, 2, Some(l1), Duration::from_secs(30));
    assert_ne!(l2, l1);

    let mut cli2 = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&c_dir)
            .ingress_channel("aeron:udp")
            .ingress_endpoints(&ingress_eps)
            .egress_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", alloc_udp_ports(1)[0])),
    )
    .expect("reconnect during L1 partition");
    assert!(cli2.leadership_term_id() > term1);
    for n in 41..=80i64 {
        running_total += n;
        cluster_send_add(&mut cli2, n, running_total);
    }
    cli2.close();

    // Heal L1 and verify it rejoins as Follower without split-brain.
    switches[l1].isolated.store(false, Ordering::Release);
    assert!(wait_until(Duration::from_secs(12), || {
        read_cluster_status(&aeron_dirs[l1]) == Some((ClusterRole::Follower, ElectionState::Closed))
    }));

    // Shut down L2 cleanly -> remaining pair elects L3 and finishes 81..=120.
    if let Some(mut node) = nodes[l2].take() {
        node.shutdown();
    }
    let l3 = wait_for_quorum_leader(&aeron_dirs, 2, Some(l2), Duration::from_secs(30));
    assert_ne!(l3, l2);

    let mut cli3 = AeronCluster::connect(
        AeronClusterContext::new()
            .aeron_dir(&c_dir)
            .ingress_channel("aeron:udp")
            .ingress_endpoints(&ingress_eps)
            .egress_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", alloc_udp_ports(1)[0])),
    )
    .expect("reconnect after L2 shutdown");
    for n in 81..=120i64 {
        running_total += n;
        cluster_send_add(&mut cli3, n, running_total);
    }
    cli3.close();

    // Restart L2 with persisted storage and confirm catch-up convergence on both L1 and L2.
    nodes[l2] = Some(ManagedClusterNode::launch(
        l2,
        ClusterDirs::from_root(tmp.path(), l2),
        &members_str,
        [p[12 + l2], p[15 + l2], p[18 + l2]],
        false,
        Arc::clone(&switches[l2]),
    ));
    assert!(wait_until(Duration::from_secs(12), || {
        read_cluster_status(&aeron_dirs[l2]) == Some((ClusterRole::Follower, ElectionState::Closed))
    }));
    assert!(wait_until(Duration::from_secs(10), || {
        nodes[l1]
            .as_ref()
            .is_some_and(|n| n.metrics.total.load(Ordering::Acquire) == running_total)
            && nodes[l2]
                .as_ref()
                .is_some_and(|n| n.metrics.total.load(Ordering::Acquire) == running_total)
    }));
}

#[test]
fn sequencer_three_node_loss_failover_and_dedup_soak() {
    let tmp = TestDir::new("soak_seq");
    let p = alloc_udp_ports(21);
    let members_str = (0..3)
        .map(|i| {
            format!(
                "{i},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{},127.0.0.1:{}",
                p[i],
                p[3 + i],
                p[6 + i],
                p[9 + i],
                p[12 + i]
            )
        })
        .collect::<Vec<_>>()
        .join("|");
    let ingress_eps = (0..3)
        .map(|i| format!("{i}=127.0.0.1:{}", p[i]))
        .collect::<Vec<_>>()
        .join(",");

    let switches: Vec<Arc<FaultSwitch>> = (0..3)
        .map(|_| Arc::new(FaultSwitch::new(19, 64)))
        .collect();
    let tels: Vec<Arc<SequencerTelemetry>> = (0..3)
        .map(|_| Arc::new(SequencerTelemetry::default()))
        .collect();
    let aeron_dirs: Vec<PathBuf> = (0..3)
        .map(|i| tmp.path().join(format!("n{i}")).join("aeron"))
        .collect();

    let launch_seq = |i: usize, delete_on_start: bool| -> ClusteredMediaDriver {
        let base = tmp.path().join(format!("n{i}"));
        let d_ctx = DriverContext::new()
            .set_aeron_dir(base.join("aeron"))
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared)
            .set_publication_term_buffer_length(64 * 1024)
            .set_ipc_term_buffer_length(64 * 1024)
            .set_send_loss_generator(Arc::clone(&switches[i]) as Arc<dyn LossGenerator>);
        let a_ctx = ArchiveContext::new()
            .aeron_directory_name(base.join("aeron"))
            .archive_dir(base.join("archive"))
            .delete_archive_on_start(delete_on_start)
            .recording_events_enabled(false)
            .threading_mode(ArchiveThreadingMode::Shared)
            .control_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[12 + i]))
            .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[15 + i]));
        let t = Arc::clone(&tels[i]);
        let cm_ctx = ConsensusModuleContext::new()
            .member_id(i as i32)
            .cluster_members(&members_str)
            .cluster_dir(base.join("cluster"))
            .delete_dir_on_start(delete_on_start)
            .service_count(0)
            .leader_heartbeat_timeout_ns(900_000_000)
            .election_timeout_ns(500_000_000)
            .startup_canvass_timeout_ns(350_000_000)
            .ingress_channel("aeron:udp")
            .log_channel("aeron:udp?control-mode=manual")
            .replication_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[15 + i]))
            .src_response_channel(format!("aeron:udp?endpoint=127.0.0.1:{}", p[18 + i]))
            .consensus_module_extension(Arc::new(move || {
                Box::new(SequencerExtension::new(SequencerConfig::default()).with_telemetry(t.clone()))
            }));
        ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx).expect("launch sequencer node")
    };

    let mut nodes: Vec<Option<ClusteredMediaDriver>> =
        (0..3).map(|i| Some(launch_seq(i, true))).collect();

    let l1 = wait_for_quorum_leader(&aeron_dirs, 3, None, Duration::from_secs(30));
    let c_dir = tmp.sub("cli_aeron");
    let _c_drv = aeron_system_tests::launch_driver(&c_dir, |c| c.small_buffers());

    let connect_seq = || {
        SequencerClient::new(
            AeronCluster::connect(
                AeronClusterContext::new()
                    .aeron_dir(&c_dir)
                    .ingress_channel("aeron:udp")
                    .ingress_endpoints(&ingress_eps)
                    .egress_channel(format!(
                        "aeron:udp?endpoint=127.0.0.1:{}",
                        alloc_udp_ports(1)[0]
                    )),
            )
            .expect("connect sequencer client"),
        )
    };

    let msgs_per_phase: i64 = std::env::var("AERON_SOAK_MSGS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .map(|n| n.max(1))
        .unwrap_or(40);
    let mut recorded_seqs = Vec::new();
    let mut cli = connect_seq();
    for m in 0..msgs_per_phase {
        let r = seq_send_expect(&mut cli, 77, m + 1, m, format!("soak-{m}").as_bytes());
        assert!(!r.is_duplicate);
        assert_eq!(r.sequence_index, m);
        recorded_seqs.push((m + 1, m, r.sequence_index));
    }
    cli.close();

    // Ensure at least one follower replicated up to the phase 1 end before killing L1.
    assert!(wait_until(Duration::from_secs(15), || {
        (0..3).any(|i| {
            i != l1
                && tels[i].committed_sequence_index.load(Ordering::Acquire) >= msgs_per_phase - 1
        })
    }));

    // Round 1 failover: shut down L1, verify dedup on L2, commit second phase.
    if let Some(mut node) = nodes[l1].take() {
        node.close();
    }
    let l2 = wait_for_quorum_leader(&aeron_dirs, 2, Some(l1), Duration::from_secs(30));
    assert_ne!(l2, l1);

    let mut cli2 = connect_seq();
    for &(corr, msg_id, exp_seq) in &recorded_seqs[..recorded_seqs.len().min(10)] {
        let dup = seq_send_expect(&mut cli2, 77, corr, msg_id, b"dup-retry");
        assert!(dup.is_duplicate);
        assert_eq!(dup.sequence_index, exp_seq);
    }
    for m in msgs_per_phase..(2 * msgs_per_phase) {
        let msg_id = m - msgs_per_phase;
        let r = seq_send_expect(&mut cli2, 77, m + 1, msg_id, format!("soak-{m}").as_bytes());
        assert!(!r.is_duplicate);
        assert_eq!(r.sequence_index, m);
        recorded_seqs.push((m + 1, msg_id, r.sequence_index));
    }
    cli2.close();

    // Restart L1 with persisted cluster storage, then fail over L2 and commit third phase.
    nodes[l1] = Some(launch_seq(l1, false));
    assert!(wait_until(Duration::from_secs(15), || {
        read_cluster_status(&aeron_dirs[l1]) == Some((ClusterRole::Follower, ElectionState::Closed))
    }));
    assert!(wait_until(Duration::from_secs(15), || {
        (0..3).any(|i| {
            i != l2
                && tels[i].committed_sequence_index.load(Ordering::Acquire)
                    >= 2 * msgs_per_phase - 1
        })
    }));

    if let Some(mut node) = nodes[l2].take() {
        node.close();
    }
    let l3 = wait_for_quorum_leader(&aeron_dirs, 2, Some(l2), Duration::from_secs(30));
    assert_ne!(l3, l2);

    let mut cli3 = connect_seq();
    let phase2_start = msgs_per_phase as usize;
    let phase2_end = (phase2_start + 10).min(recorded_seqs.len());
    for &(corr, msg_id, exp_seq) in &recorded_seqs[phase2_start..phase2_end] {
        let dup = seq_send_expect(&mut cli3, 77, corr, msg_id, b"dup-retry-2");
        assert!(dup.is_duplicate);
        assert_eq!(dup.sequence_index, exp_seq);
    }
    for m in (2 * msgs_per_phase)..(3 * msgs_per_phase) {
        let r = seq_send_expect(
            &mut cli3,
            77,
            m + 1,
            m - 2 * msgs_per_phase,
            format!("soak-{m}").as_bytes(),
        );
        assert!(!r.is_duplicate);
        assert_eq!(r.sequence_index, m);
    }

    cli3.send_linearizable_read(9001)
        .expect("send linearizable read");
    let mut read_idx = None;
    assert!(wait_until(Duration::from_secs(8), || {
        for ev in cli3.poll_responses() {
            if let SequencerClientEvent::LinearizableRead(rr) = ev {
                if rr.correlation_id == 9001 {
                    read_idx = Some(rr.sequence_index);
                    return true;
                }
            }
        }
        false
    }));
    assert_eq!(read_idx, Some(3 * msgs_per_phase));
    cli3.close();

    for node in nodes.into_iter().flatten() {
        drop(node);
    }
}

#[test]
fn sigkill_archive_recovery_worker() {
    let Ok(archive_dir) = std::env::var("AERON_SIGKILL_ARCHIVE_DIR") else {
        return;
    };
    let aeron_dir = PathBuf::from(
        std::env::var("AERON_SIGKILL_AERON_DIR").expect("AERON_SIGKILL_AERON_DIR"),
    );
    let ready_file = PathBuf::from(
        std::env::var("AERON_SIGKILL_READY_FILE").expect("AERON_SIGKILL_READY_FILE"),
    );

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_threading_mode(ThreadingMode::Shared)
        .small_buffers();
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&aeron_dir)
        .archive_dir(&archive_dir)
        .delete_archive_on_start(false)
        .recording_events_enabled(false)
        .control_channel_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024)
        .file_sync_level(1)
        .small_buffers();
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).expect("launch worker ArchivingMediaDriver");

    let mut client = AeronArchive::connect_local(&aeron_dir.to_string_lossy()).unwrap();
    let ch = "aeron:ipc?term-length=64k";
    let _sub_id = client
        .start_recording(ch, 6101, SourceLocation::Local)
        .unwrap();
    let mut pub_ = client.aeron().add_exclusive_publication(ch, 6101).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pub_.is_connected()));

    let counters = client.aeron().counters_reader();
    let archive_id = client.archive_id();
    let mut rec_cid = NULL_COUNTER_ID;
    assert!(wait_until(Duration::from_secs(5), || {
        rec_cid = RecordingPos::find_counter_id_by_session(&counters, pub_.session_id(), archive_id);
        rec_cid != NULL_COUNTER_ID
    }));
    let rec_id = RecordingPos::get_recording_id(&counters, rec_cid);
    assert!(rec_id >= 0);

    let mut target_pos = 0i64;
    for i in 0..25u64 {
        target_pos = offer_retry_exclusive(
            &mut pub_,
            &make_seq_payload(i, 256),
            Duration::from_secs(5),
        );
    }
    assert!(wait_until(Duration::from_secs(5), || {
        counters.get_counter_value(rec_cid).unwrap_or(-1) >= target_pos
    }));

    let tmp_ready = ready_file.with_extension("tmp");
    std::fs::write(&tmp_ready, format!("{rec_id}:{target_pos}")).expect("write worker ready");
    std::fs::rename(&tmp_ready, &ready_file).expect("publish worker ready");

    // Hold open without graceful shutdown until killed with SIGKILL / TerminateProcess.
    loop {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sigkill_archive_and_driver_recovery() {
    let tmp = TestDir::new("soak_sigkill");
    let worker_aeron = tmp.sub("worker_aeron");
    let archive_dir = tmp.sub("archive");
    let ready_file = tmp.path().join("worker.ready");

    let exe = std::env::current_exe().expect("current_exe");
    let child = std::process::Command::new(exe)
        .args(["--exact", "sigkill_archive_recovery_worker", "--nocapture"])
        .env("AERON_SIGKILL_AERON_DIR", &worker_aeron)
        .env("AERON_SIGKILL_ARCHIVE_DIR", &archive_dir)
        .env("AERON_SIGKILL_READY_FILE", &ready_file)
        .spawn()
        .expect("spawn sigkill recovery worker");
    let mut guard = ChildGuard::new(child);

    assert!(wait_until(Duration::from_secs(15), || ready_file.exists()));
    let ready_txt = std::fs::read_to_string(&ready_file).expect("read ready marker");
    let (rec_s, pos_s) = ready_txt.trim().split_once(':').expect("rec_id:pos format");
    let rec_id: i64 = rec_s.parse().expect("parse rec_id");
    let target_pos: i64 = pos_s.parse().expect("parse target_pos");

    // Hard kill (SIGKILL on Unix, TerminateProcess on Windows) while active.
    guard.terminate();

    // Wait past the configured recovery mark-file liveness timeout.
    std::thread::sleep(Duration::from_millis(350));

    let rec_aeron = tmp.sub("recover_aeron");
    let d_ctx = DriverContext::new()
        .set_aeron_dir(&rec_aeron)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .small_buffers();
    let a_ctx = ArchiveContext::new()
        .aeron_directory_name(&rec_aeron)
        .archive_dir(&archive_dir)
        .delete_archive_on_start(false)
        .liveness_timeout_ms(150)
        .recording_events_enabled(false)
        .control_channel_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024)
        .file_sync_level(1)
        .small_buffers();
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).expect("launch recovery ArchivingMediaDriver");

    let mut client = AeronArchive::connect_local(&rec_aeron.to_string_lossy()).unwrap();
    let desc = client
        .list_recording(rec_id)
        .unwrap()
        .expect("recovered recording descriptor");
    assert!(
        desc.stop_position >= target_pos,
        "recovered stop_position={} < target_pos={}",
        desc.stop_position,
        target_pos
    );

    let (replay_id, sub) = client
        .replay(rec_id, 0, target_pos, "aeron:ipc", 6201)
        .unwrap();
    let seq = std::cell::Cell::new(0u64);
    let mut asm = FragmentAssembler::new(|data, _| {
        verify_seq_payload(data, seq.get(), 256);
        seq.set(seq.get() + 1);
    });
    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(|d, h| asm.on_fragment(d, h), 32);
        seq.get() == 25
    }));
    let _ = client.stop_replay(replay_id);
    drop(sub);

    // Continue recording new data after crash recovery and replay it back.
    let ch2 = "aeron:ipc?term-length=64k";
    let sub_id2 = client
        .start_recording(ch2, 6102, SourceLocation::Local)
        .unwrap();
    let mut pub2 = client.aeron().add_exclusive_publication(ch2, 6102).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pub2.is_connected()));
    let counters2 = client.aeron().counters_reader();
    let archive_id = client.archive_id();
    let mut rec_cid2 = NULL_COUNTER_ID;
    assert!(wait_until(Duration::from_secs(5), || {
        rec_cid2 = RecordingPos::find_counter_id_by_session(&counters2, pub2.session_id(), archive_id);
        rec_cid2 != NULL_COUNTER_ID
    }));
    let rec_id2 = RecordingPos::get_recording_id(&counters2, rec_cid2);
    let mut target_pos2 = 0i64;
    for i in 1000..1010u64 {
        target_pos2 = offer_retry_exclusive(
            &mut pub2,
            &make_seq_payload(i, 256),
            Duration::from_secs(5),
        );
    }
    assert!(wait_until(Duration::from_secs(5), || {
        counters2.get_counter_value(rec_cid2).unwrap_or(-1) >= target_pos2
    }));
    drop(pub2);
    let _ = client.stop_recording_subscription(sub_id2);

    let (replay_id2, sub2) = client
        .replay(rec_id2, 0, target_pos2, "aeron:ipc", 6202)
        .unwrap();
    let seq2 = std::cell::Cell::new(1000u64);
    let mut asm2 = FragmentAssembler::new(|data, _| {
        verify_seq_payload(data, seq2.get(), 256);
        seq2.set(seq2.get() + 1);
    });
    assert!(wait_until(Duration::from_secs(5), || {
        sub2.poll(|d, h| asm2.on_fragment(d, h), 32);
        seq2.get() == 1010
    }));
    let _ = client.stop_replay(replay_id2);
}
