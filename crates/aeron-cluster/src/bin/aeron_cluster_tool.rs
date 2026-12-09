use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aeron_archive::codecs::{LOCAL_CONTROL_STREAM_ID_DEFAULT, CONTROL_RESPONSE_STREAM_ID_DEFAULT};
use aeron_archive::{AeronArchive, AeronArchiveContext};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_cluster::standby::transition::TRANSITION_REQUEST_FILE_NAME;
use aeron_cluster::standby::transition::TRANSITION_STATE_FILE_NAME;
use aeron_cluster::state_files::{ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_TERM};
use aeron_cluster::{
    find_cluster_counter_id, replicate_standby_snapshots, ClusterMarkFileReader, ClusterMember,
    ClusterRole, NodeStateFile, RecordingLog, ToggleState, TRANSITION_MARK_FILE_NAME,
};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::counters::{
    CLUSTER_CONTROL_TOGGLE_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID, CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID,
};
use aeron_common::properties::PropertyStore;

fn print_usage() {
    eprintln!(
        "Usage: aeron-cluster-tool [-v|--version] [-h|--help] [-D<prop>=<val> ...] <cluster-dir> <command> [args...]\n\
         Commands:\n  \
           pid                                  Print PID from cluster-mark.dat\n  \
           describe                             Describe mark file, node state, and recording.log\n  \
           describe-transition                  Describe standby/transition dir and active state\n  \
           recording-log                        Print recording.log entries\n  \
           node-state                           Print node-state.dat fields\n  \
           seed-node-state <term> [pos] [ts]    Seed node-state.dat candidate term\n  \
           recovery-plan [service-count]        Compute and print cluster recovery plan\n  \
           invalidate-latest-snapshot           Invalidate latest snapshot entry in recording.log\n  \
           list-members                         Print configured or mark-file cluster member info\n  \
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
}

fn usage() -> ! {
    print_usage();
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
    use std::io::Write;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
    let req_path = dir.join(TRANSITION_REQUEST_FILE_NAME);
    let tmp_path = dir.join(format!("{TRANSITION_REQUEST_FILE_NAME}.tmp.{}", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        f.write_all(format!("{member_id} {delay_ns}").as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
    }
    std::fs::rename(&tmp_path, &req_path)
        .map_err(|e| format!("failed to rename into {}: {e}", req_path.display()))?;
    println!(
        "Scheduled transition request at {} (member_id={member_id}, delay_ns={delay_ns})",
        req_path.display()
    );
    Ok(())
}

fn print_recording_log(dir: &Path) -> Result<(), String> {
    let log = RecordingLog::open_read_only(dir)
        .map_err(|e| format!("failed to open recording.log in {}: {e}", dir.display()))?;
    println!("RecordingLog ({} entries):", log.entries().len());
    for e in log.entries() {
        let kind = match e.entry_type {
            ENTRY_TYPE_TERM => "TERM",
            ENTRY_TYPE_SNAPSHOT => "SNAPSHOT",
            _ => "STANDBY_SNAPSHOT",
        };
        println!(
            "  idx={} rec_id={} term={} base={} pos={} ts={} type={} svc={} valid={} ep={}",
            e.entry_index,
            e.recording_id,
            e.leadership_term_id,
            e.term_base_log_position,
            e.log_position,
            e.timestamp,
            kind,
            e.service_id,
            e.is_valid,
            e.archive_endpoint
        );
    }
    Ok(())
}

enum TopFlag {
    Version,
    Help,
    Run,
}

fn classify_top_args(args: &[String]) -> TopFlag {
    if args.iter().any(|a| a == "-v" || a == "--version") {
        TopFlag::Version
    } else if args.iter().any(|a| a == "-h" || a == "--help") {
        TopFlag::Help
    } else {
        TopFlag::Run
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match classify_top_args(&args) {
        TopFlag::Version => {
            println!("aeron-cluster-tool {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        TopFlag::Help => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        TopFlag::Run => {}
    }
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
        "pid" => {
            let mark_path = cluster_dir.join("cluster-mark.dat");
            match ClusterMarkFileReader::open(&mark_path) {
                Ok(mark) => {
                    println!("{}", mark.header().pid);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to open {}: {e}", mark_path.display());
                    ExitCode::from(1)
                }
            }
        }
        "describe" => {
            describe_dir("Cluster", &cluster_dir);
            ExitCode::SUCCESS
        }
        "describe-transition" => {
            describe_dir("Transition/Standby", &cluster_dir);
            ExitCode::SUCCESS
        }
        "recording-log" => match print_recording_log(&cluster_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "node-state" => match NodeStateFile::open(&cluster_dir, false, 0) {
            Ok(ns) => {
                println!(
                    "NodeState: candidate_term_id={} timestamp={} log_position={}",
                    ns.candidate_term_id(),
                    ns.candidate_term_timestamp(),
                    ns.candidate_term_log_position()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("failed to open node-state.dat: {e}");
                ExitCode::from(1)
            }
        },
        "seed-node-state" => {
            if rest.len() < 3 {
                eprintln!("seed-node-state requires <term-id> [log-position] [timestamp-ms]");
                return ExitCode::from(1);
            }
            let term_id = match rest[2].parse::<i64>() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("invalid term-id '{}': {e}", rest[2]);
                    return ExitCode::from(1);
                }
            };
            let log_pos = match rest.get(3) {
                Some(s) => match s.parse::<i64>() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid log-position '{s}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => 0,
            };
            let ts_ms = match rest.get(4) {
                Some(s) => match s.parse::<i64>() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid timestamp-ms '{s}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => 0,
            };
            match NodeStateFile::open(&cluster_dir, true, 0) {
                Ok(ns) => {
                    if let Err(e) = ns.update_candidate_term_id(term_id, log_pos, ts_ms) {
                        eprintln!("failed to persist candidateTermId in node-state.dat: {e}");
                        return ExitCode::from(1);
                    }
                    println!(
                        "Seeded node-state.dat: candidate_term_id={} log_position={} timestamp={}",
                        ns.candidate_term_id(),
                        ns.candidate_term_log_position(),
                        ns.candidate_term_timestamp()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to open/create node-state.dat: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "recovery-plan" => {
            let service_count = match rest.get(2) {
                Some(s) => match s.parse::<usize>() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid service-count '{s}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => 1,
            };
            match RecordingLog::open_read_only(&cluster_dir)
                .map(|log| log.create_offline_recovery_plan(service_count))
            {
                Ok(plan) => {
                    println!(
                        "RecoveryPlan: last_term={} last_base={} appended_pos={} committed_pos={} snapshots={}",
                        plan.last_leadership_term_id,
                        plan.last_term_base_log_position,
                        plan.appended_log_position,
                        plan.committed_log_position,
                        plan.snapshots.len(),
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("recovery-plan failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "invalidate-latest-snapshot" => {
            match RecordingLog::open(&cluster_dir, false, 0) {
                Ok(mut log) => {
                    let latest_idx = log
                        .entries()
                        .iter()
                        .filter(|e| e.is_valid && e.entry_type == ENTRY_TYPE_SNAPSHOT)
                        .map(|e| e.entry_index)
                        .max();
                    let Some(idx) = latest_idx else {
                        eprintln!("no valid snapshot entry found in recording.log");
                        return ExitCode::from(1);
                    };
                    if let Err(e) = log.invalidate_entry(idx) {
                        eprintln!("failed to invalidate entry {idx}: {e}");
                        return ExitCode::from(1);
                    }
                    println!("Invalidated latest snapshot entry_index={idx}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to open recording.log: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "list-members" => {
            if let Some(raw) = store.get("aeron.cluster.members") {
                match ClusterMember::parse(raw.as_str()) {
                    Ok(members) => {
                        println!("Configured cluster members ({}):", members.len());
                        for m in members {
                            println!(
                                "  id={} ingress={} consensus={} log={} catchup={} archive={}",
                                m.id,
                                m.ingress_endpoint,
                                m.consensus_endpoint,
                                m.log_endpoint,
                                m.catchup_endpoint,
                                m.archive_endpoint
                            );
                        }
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("invalid aeron.cluster.members: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            let mark_path = cluster_dir.join("cluster-mark.dat");
            match ClusterMarkFileReader::open(&mark_path) {
                Ok(mark) => {
                    let h = mark.header();
                    println!(
                        "Local member_id={} cluster_id={} pid={} aeron_dir={}",
                        h.member_id, h.cluster_id, h.pid, h.aeron_directory
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to open {}: {e}", mark_path.display());
                    ExitCode::from(1)
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_version_help_and_run_flags() {
        assert!(matches!(
            classify_top_args(&["--version".to_string()]),
            TopFlag::Version
        ));
        assert!(matches!(
            classify_top_args(&["-v".to_string()]),
            TopFlag::Version
        ));
        assert!(matches!(
            classify_top_args(&["--help".to_string()]),
            TopFlag::Help
        ));
        assert!(matches!(
            classify_top_args(&["-h".to_string()]),
            TopFlag::Help
        ));
        assert!(matches!(
            classify_top_args(&["/tmp/cluster".to_string(), "pid".to_string()]),
            TopFlag::Run
        ));
    }
}
