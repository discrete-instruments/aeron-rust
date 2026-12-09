use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{
    AllowAllAuthorisationService, ArchiveContext, ArchiveThreadingMode, NULL_COUNTER_ID,
};
use aeron_client::{Aeron, Context as ClientContext, ExclusivePublication, Image};
use aeron_cluster::{
    find_cluster_counter_id, AeronCluster, CloseReason, Cluster, ClusterRole,
    ClusteredMediaDriver, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModuleContext, EgressEvent, ElectionState,
};
use aeron_common::counters::{
    CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID,
};
use aeron_common::logbuffer::Header;
use aeron_driver::{Context as DriverContext, ThreadingMode};
use aeron_samples::{
    has_flag, install_shutdown_handler, parse_flag, unique_sample_dir, wait_until,
};

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EchoState {
    count: Arc<AtomicI64>,
    terminated: Arc<AtomicBool>,
}

impl ClusteredService for EchoState {
    fn on_start(&mut self, _cluster: &mut Cluster, snapshot_image: Option<&Image>) {
        if let Some(img) = snapshot_image {
            let count = &self.count;
            let dl = Instant::now() + Duration::from_secs(5);
            while !img.is_end_of_stream() && !img.is_closed() && Instant::now() < dl {
                if img.poll(
                    |data, _| {
                        if data.len() >= 8 {
                            count.store(
                                i64::from_le_bytes(data[..8].try_into().unwrap()),
                                Ordering::SeqCst,
                            );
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

    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _timestamp: i64) {}

    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _session_id: i64,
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
        if cluster.role() != ClusterRole::Leader {
            return;
        }
        let seq = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        let msg = std::str::from_utf8(buffer).unwrap_or("<bin>");
        let reply = format!("echo#{seq}:{msg}");
        let dl = Instant::now() + Duration::from_secs(2);
        while cluster.offer_session(session_id, reply.as_bytes()).is_err() && Instant::now() < dl {
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn on_timer_event(&mut self, _cluster: &mut Cluster, _correlation_id: i64, _timestamp: i64) {}

    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        snapshot_publication: &mut ExclusivePublication,
    ) {
        let bytes = self.count.load(Ordering::SeqCst).to_le_bytes();
        let dl = Instant::now() + Duration::from_secs(5);
        while snapshot_publication.offer(&bytes).is_err() && Instant::now() < dl {
            std::thread::yield_now();
        }
    }

    fn on_terminate(&mut self, _cluster: &mut Cluster) {
        self.terminated.store(true, Ordering::SeqCst);
    }
}

fn is_leader_ready(aeron_dir: &Path) -> bool {
    let Ok(aeron) = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)) else {
        return false;
    };
    let reader = aeron.counters_reader();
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
}

fn print_help() {
    println!("Usage: cluster-sample [--messages N] [--timeout-secs S]");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("cluster-sample {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(10).max(1),
        Err(e) => {
            eprintln!("cluster-sample: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("cluster-sample: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let root = CleanupDir(unique_sample_dir("cluster"));
    let aeron_dir = root.0.join("aeron");
    let archive_dir = root.0.join("archive");
    let cluster_dir = root.0.join("cluster");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_ipc_term_buffer_length(64 * 1024)
        .set_publication_term_buffer_length(64 * 1024);
    let a_ctx = ArchiveContext::new()
        .small_buffers()
        .archive_dir(&archive_dir)
        .delete_archive_on_start(true)
        .recording_events_enabled(false)
        .control_channel_enabled(false)
        .threading_mode(ArchiveThreadingMode::Shared)
        .segment_file_length(128 * 1024);
    let cm_ctx = ConsensusModuleContext::new()
        .member_id(0)
        .appointed_leader_id(0)
        .cluster_dir(&cluster_dir)
        .authorisation_service(Arc::new(AllowAllAuthorisationService))
        .delete_dir_on_start(true);

    let mut cmd = match ClusteredMediaDriver::launch(d_ctx, a_ctx, cm_ctx) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cluster-sample: failed to launch ClusteredMediaDriver: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(cmd_aeron_dir) = cmd.aeron_dir() else {
        eprintln!("cluster-sample: missing cluster aeron_dir");
        cmd.close();
        return ExitCode::from(1);
    };

    let svc_ctx = ClusteredServiceContainerContext::new()
        .service_id(0)
        .aeron_dir(&cmd_aeron_dir)
        .cluster_dir(&cluster_dir);
    let service = EchoState {
        count: Arc::new(AtomicI64::new(0)),
        terminated: Arc::new(AtomicBool::new(false)),
    };
    let mut svc = match ClusteredServiceContainer::launch(svc_ctx, service) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cluster-sample: failed to launch ClusteredServiceContainer: {e}");
            cmd.close();
            return ExitCode::from(1);
        }
    };

    let timeout = Duration::from_secs(timeout_secs);
    let result = (|| -> Result<(), String> {
        if !wait_until(timeout, shutdown, || is_leader_ready(&cmd_aeron_dir)) {
            return Err("timed out waiting for single-node cluster leader".into());
        }
        let mut client = AeronCluster::connect_ipc(&cmd_aeron_dir).map_err(|e| e.to_string())?;
        for i in 1..=messages {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let req = format!("hello-{i}");
            let expected = format!("echo#{i}:{req}");
            let dl = Instant::now() + timeout;
            while client.offer(req.as_bytes()).is_err() {
                for _ in client.poll_egress() {}
                if shutdown.load(Ordering::Acquire) || Instant::now() >= dl {
                    return Err(format!("timed out offering cluster message {i}"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut reply = None;
            while reply.is_none() {
                for ev in client.poll_egress() {
                    if let EgressEvent::Message { data, .. } = ev {
                        reply = Some(String::from_utf8_lossy(&data).into_owned());
                        break;
                    }
                }
                if reply.is_some() {
                    break;
                }
                if shutdown.load(Ordering::Acquire) || Instant::now() >= dl {
                    return Err(format!("timed out waiting for cluster echo {i}"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let got = reply.unwrap();
            if got != expected {
                return Err(format!("expected '{expected}', got '{got}'"));
            }
            println!("[cluster-sample] {req} -> {got}");
        }
        Ok(())
    })();

    svc.close();
    cmd.close();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cluster-sample: {e}");
            ExitCode::from(1)
        }
    }
}
