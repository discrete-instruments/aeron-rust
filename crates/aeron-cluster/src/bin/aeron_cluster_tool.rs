use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aeron_archive::codecs::{LOCAL_CONTROL_STREAM_ID_DEFAULT, CONTROL_RESPONSE_STREAM_ID_DEFAULT};
use aeron_archive::{AeronArchive, AeronArchiveContext};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_cluster::standby::transition::TRANSITION_REQUEST_FILE_NAME;
use aeron_cluster::standby::transition::TRANSITION_STATE_FILE_NAME;
use aeron_cluster::{
    find_cluster_counter_id, replicate_standby_snapshots, ClusterMarkFileReader, ClusterRole,
    NodeStateFile, RecordingLog, ToggleState, TRANSITION_MARK_FILE_NAME,
};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::counters::{
    CLUSTER_CONTROL_TOGGLE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID, CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID,
};
use aeron_common::properties::PropertyStore;

fn usage() -> ! {
    eprintln!(
        "Usage: aeron-cluster-tool [-D<prop>=<val> ...] <cluster-dir> <command> [args...]\n\
         Commands:\n  \
           describe                             Describe mark file, node state, and recording.log\n  \
           describe-transition                  Describe standby/transition dir and active state\n  \
           errors                               Print errors from cluster, service, and transition mark files\n  \
           snapshot                             Trigger online cluster snapshot toggle\n  \
           standby-snapshot                     Trigger standby snapshot toggle (must target leader)\n  \
           replicate-standby-snapshot           Pre-replicate standby snapshot into local archive\n  \
           transition [delay]                   Transition standby into new cluster\n  \
           transition-as-member <id> [delay]    Transition standby into existing member <id>\n  \
           reset-standby                        Move recording.log aside to reset standby\n  \
           suspend                              Trigger cluster suspend toggle\n  \
           resume                               Trigger cluster resume toggle\n  \
           shutdown                             Trigger graceful cluster shutdown toggle\n  \
           abort                                Trigger immediate cluster abort toggle"
    );
    std::process::exit(1);
}

fn trigger_toggle(cluster_dir: &Path, target: ToggleState, require_leader: bool) -> Result<(), String> {
    let mark_path = cluster_dir.join("cluster-mark.dat");
    let reader = ClusterMarkFileReader::open(&mark_path)
        .map_err(|e| format!("failed to open {}: {e}", mark_path.display()))?;
    let aeron_dir = reader.header().aeron_directory.clone();
    let cluster_id = reader.header().cluster_id;

    let ctx = ClientContext::new().set_aeron_dir(aeron_dir);
    let aeron = Aeron::connect(ctx).map_err(|e| format!("aeron connect failed: {e}"))?;
    let counters = aeron.counters_reader();

    if require_leader {
        let role_cid = find_cluster_counter_id(&counters, CLUSTER_NODE_ROLE_TYPE_ID, cluster_id);
        if role_cid == aeron_archive::NULL_COUNTER_ID {
            return Err(format!("node role counter not found for cluster_id={cluster_id}"));
        }
        let role = ClusterRole::from_i64(counters.get_counter_value(role_cid).unwrap_or(0));
        if role != ClusterRole::Leader {
            return Err(format!(
                "standby-snapshot must be run against cluster leader (current role={role:?})"
            ));
        }
    }

    let mut cid = find_cluster_counter_id(&counters, CLUSTER_CONTROL_TOGGLE_TYPE_ID, cluster_id);
    if cid == aeron_archive::NULL_COUNTER_ID {
        cid = find_cluster_counter_id(&counters, CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID, cluster_id);
    }
    if cid == aeron_archive::NULL_COUNTER_ID {
        return Err(format!(
            "control toggle counter not found for cluster_id={cluster_id}"
        ));
    }

    let atomic = aeron_common::concurrent::AtomicCounter::new(counters.values_buffer(), cid)
        .map_err(|e| format!("counter access failed: {e}"))?;
    if !target.toggle(&atomic) {
        return Err(format!(
            "failed to transition toggle to {target:?} (current={})",
            atomic.get()
        ));
    }
    println!("Triggered cluster toggle: {target:?} (cluster_id={cluster_id})");
    Ok(())
}

fn describe_dir(label: &str, dir: &Path) {
    println!("=== {label}: {} ===", dir.display());
    for name in ["cluster-mark.dat", TRANSITION_MARK_FILE_NAME] {
        let p = dir.join(name);
        if p.exists() {
            if let Ok(mark) = ClusterMarkFileReader::open(&p) {
                let hdr = mark.header();
                println!(
                    "  MarkFile: {name} member_id={} cluster_id={} pid={} component={:?} aeron_dir={}",
                    hdr.member_id, hdr.cluster_id, hdr.pid, hdr.component_type, hdr.aeron_directory
                );
            }
        }
    }
    if let Ok(ns) = NodeStateFile::open(dir, false, 0) {
        println!("  NodeState: candidate_term_id={}", ns.candidate_term_id());
    }
    if let Ok(state) = std::fs::read_to_string(dir.join(TRANSITION_STATE_FILE_NAME)) {
        println!("  TransitionState: {}", state.trim());
    }
    if let Ok(log) = RecordingLog::open_read_only(dir) {
        println!("  RecordingLog ({} entries):", log.entries().len());
        for e in log.entries() {
            println!(
                "    idx={} rec_id={} term={} base={} pos={} ts={} type={} svc={} valid={} ep={}",
                e.entry_index,
                e.recording_id,
                e.leadership_term_id,
                e.term_base_log_position,
                e.log_position,
                e.timestamp,
                e.entry_type,
                e.service_id,
                e.is_valid,
                e.archive_endpoint
            );
        }
    } else {
        println!("  RecordingLog: not found");
    }
}

fn print_errors_from(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    match ClusterMarkFileReader::open(path) {
        Ok(mark) => {
            let entries = mark.read_errors(0);
            println!(
                "Error log for {} ({} entries):",
                path.display(),
                entries.len()
            );
            for (count, first_ts, _last_ts, desc) in entries {
                println!("  [count={count} ts={first_ts}] {desc}");
            }
            true
        }
        Err(e) => {
            eprintln!("Error opening {}: {e}", path.display());
            false
        }
    }
}

fn write_transition_request(dir: &Path, member_id: i32, delay_ns: i64) -> Result<(), String> {
    let req_path = dir.join(TRANSITION_REQUEST_FILE_NAME);
    std::fs::write(&req_path, format!("{member_id} {delay_ns}"))
        .map_err(|e| format!("failed to write {}: {e}", req_path.display()))?;
    println!(
        "Scheduled transition request at {} (member_id={member_id}, delay_ns={delay_ns})",
        req_path.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (store, rest) = match PropertyStore::from_cli_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid arguments: {e}");
            return ExitCode::from(1);
        }
    };
    if rest.len() < 2 {
        usage();
    }

    let cluster_dir = PathBuf::from(&rest[0]);
    let cmd = rest[1].as_str();
    let default_delay_ns = store
        .get_duration_ns("aeron.cluster.tool.delay", 0)
        .unwrap_or(0);
    let _timeout_ns = store
        .get_duration_ns("aeron.cluster.tool.timeout", 5_000_000_000)
        .unwrap_or(5_000_000_000);
    let replay_channel = store.get_or("aeron.cluster.tool.replay.channel", IPC_CHANNEL);
    let replay_stream_id = store
        .get_i32("aeron.cluster.tool.replay.stream.id", 103)
        .unwrap_or(103);

    match cmd {
        "describe" => {
            describe_dir("Cluster", &cluster_dir);
            ExitCode::SUCCESS
        }
        "describe-transition" => {
            describe_dir("Transition/Standby", &cluster_dir);
            ExitCode::SUCCESS
        }
        "errors" => {
            let mut found_any = print_errors_from(&cluster_dir.join("cluster-mark.dat"));
            found_any |= print_errors_from(&cluster_dir.join(TRANSITION_MARK_FILE_NAME));
            if let Ok(rd) = std::fs::read_dir(&cluster_dir) {
                for ent in rd.flatten() {
                    let name = ent.file_name();
                    let s = name.to_string_lossy();
                    if s.starts_with("cluster-mark-service-") && s.ends_with(".dat") {
                        found_any |= print_errors_from(&ent.path());
                    }
                }
            }
            if !found_any {
                eprintln!("No mark files found in {}", cluster_dir.display());
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        "snapshot" => match trigger_toggle(&cluster_dir, ToggleState::Snapshot, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "standby-snapshot" => match trigger_toggle(&cluster_dir, ToggleState::StandbySnapshot, true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "replicate-standby-snapshot" => {
            let mark_path = cluster_dir.join("cluster-mark.dat");
            let reader = match ClusterMarkFileReader::open(&mark_path) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("failed to open {}: {e}", mark_path.display());
                    return ExitCode::from(1);
                }
            };
            let aeron_dir = reader.header().aeron_directory.clone();
            let arch_ctx = AeronArchiveContext::new()
                .aeron_directory_name(&aeron_dir)
                .control_request_channel(IPC_CHANNEL)
                .control_request_stream_id(LOCAL_CONTROL_STREAM_ID_DEFAULT)
                .control_response_channel(IPC_CHANNEL)
                .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT + 60);
            let mut archive = match AeronArchive::connect(arch_ctx) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("failed to connect to local archive: {e}");
                    return ExitCode::from(1);
                }
            };
            let svc_count = store.get_i32("aeron.cluster.service.count", 1).unwrap_or(1) as usize;
            let _ = replay_stream_id;
            match replicate_standby_snapshots(
                &cluster_dir,
                &mut archive,
                svc_count,
                &replay_channel,
                "",
            ) {
                Ok(n) => {
                    println!("Replicated {n} standby snapshot entries into local archive");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("replicate-standby-snapshot failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "transition" => {
            let delay_ns = match rest.get(2) {
                Some(raw) => match agrona::SystemUtil::parse_duration("delay", raw) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid transition delay '{raw}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => default_delay_ns,
            };
            match write_transition_request(&cluster_dir, NULL_VALUE, delay_ns) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "transition-as-member" => {
            if rest.len() < 3 {
                eprintln!("transition-as-member requires <memberId>");
                return ExitCode::from(1);
            }
            let member_id = match rest[2].parse::<i32>() {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("invalid memberId '{}': {e}", rest[2]);
                    return ExitCode::from(1);
                }
            };
            let delay_ns = match rest.get(3) {
                Some(raw) => match agrona::SystemUtil::parse_duration("delay", raw) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid transition delay '{raw}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => default_delay_ns,
            };
            match write_transition_request(&cluster_dir, member_id, delay_ns) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "reset-standby" => match RecordingLog::reset_by_renaming(&cluster_dir) {
            Ok(Some(backup)) => {
                println!("Reset standby recording.log -> {}", backup.display());
                ExitCode::SUCCESS
            }
            Ok(None) => {
                println!("No recording.log present in {}", cluster_dir.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("reset-standby failed: {e}");
                ExitCode::from(1)
            }
        },
        "suspend" => match trigger_toggle(&cluster_dir, ToggleState::Suspend, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "resume" => match trigger_toggle(&cluster_dir, ToggleState::Resume, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "shutdown" => match trigger_toggle(&cluster_dir, ToggleState::Shutdown, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "abort" => match trigger_toggle(&cluster_dir, ToggleState::Abort, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        _ => usage(),
    }
}
