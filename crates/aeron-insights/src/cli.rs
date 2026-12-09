use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aeron_archive::{ArchiveMarkFileReader, Catalog};
use aeron_cluster::counters::{
    find_cluster_counter_id, ClusterRole, ConsensusModuleState, ElectionState,
};
use aeron_cluster::{
    ClusterMarkFileReader, NodeStateFile, RecordingLog, ENTRY_TYPE_SNAPSHOT,
    ENTRY_TYPE_STANDBY_SNAPSHOT, ENTRY_TYPE_TERM,
};
use aeron_common::cnc::{self, cnc_file_path};
use aeron_common::concurrent::counters::{
    metadata_offset, CountersReader, COUNTER_KEY_OFFSET, RECORD_ALLOCATED, RECORD_UNUSED,
};
use aeron_common::concurrent::error_log::read_error_log;
use aeron_common::counters::{
    ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID, ARCHIVE_MAX_CYCLE_TIME_TYPE_ID,
    ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID, ARCHIVE_RECORDER_TOTAL_WRITE_BYTES_TYPE_ID,
    ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID, ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID,
    ARCHIVE_REPLAYER_TOTAL_READ_BYTES_TYPE_ID, ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID,
    CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID,
    CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID, CLUSTER_COMMIT_POSITION_TYPE_ID,
    CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID, CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID, CLUSTER_MAX_CYCLE_TIME_TYPE_ID,
    CLUSTER_NODE_ROLE_TYPE_ID, CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID, CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID,
    CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID, DRIVER_PUBLISHER_LIMIT_TYPE_ID,
    DRIVER_PUBLISHER_POSITION_TYPE_ID, DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
    DRIVER_SYSTEM_COUNTER_TYPE_ID, SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED,
    SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME, SYSTEM_COUNTER_ID_ERRORS,
    SYSTEM_COUNTER_ID_LOSS_GAP_FILLS, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED,
    SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT, SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME,
    SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED,
    SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED,
    SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME,
    SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED,
    SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS, SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME,
    TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID,
};
use aeron_common::properties::PropertyStore;
use aeron_common::MappedFile;

use crate::metrics::{collect_crypto_inventory, open_cnc_counters};
use crate::observable::{load_observable_sources, InsightsError, ObservableSource, Result};

/// Returns the CLI usage banner for `aeron-insights`.
pub fn usage() -> &'static str {
    "\
Usage: aeron-insights [-Daeron.observable.sources=<path(s)>] <command> [args]

Commands:
  processing-time         Report driver, archive, and cluster cycle/snapshot times
  loss                    Report packet loss observations from loss-report.dat
  cluster-log             Dump cluster recording.log term and snapshot entries
  backpressure            Report publisher/subscriber flow control & backpressure counters
  hardware-sanity-check   Inspect OS, CPU, memory, and Aeron directory sanity checks
  diagnostic              Run combined diagnostic report across all observable sources
  describe-file <path>    Describe cnc.dat, archive.catalog, recording.log, or mark files
  log-buffers             Inspect active log-buffer counters and files
  directory               List Aeron, archive, and cluster directories and sizes
  cluster-status          Display cluster leadership, state, role, election, and position
  errors                  Display distinct errors from driver, archive, and cluster mark files
  crypto-inventory        Display CNSA 2.0 / PQC and transport security readiness
"
}

/// Executes an `aeron-insights` CLI command and writes output to `out`.
pub fn run_command(props: &PropertyStore, args: &[String], out: &mut dyn Write) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        writeln!(out, "{}", usage())?;
        return Ok(());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    if cmd == "describe-file" {
        let path = rest.first().ok_or_else(|| {
            InsightsError::Configuration("describe-file requires a <path> argument".into())
        })?;
        return cmd_describe_file(Path::new(path), out);
    }

    let sources_spec = props.get("aeron.observable.sources").ok_or_else(|| {
        InsightsError::Configuration("aeron.observable.sources property is required".into())
    })?;
    let sources = load_observable_sources(&sources_spec)?;

    match cmd {
        "processing-time" => cmd_processing_time(&sources, out),
        "loss" => cmd_loss(&sources, out),
        "cluster-log" => cmd_cluster_log(&sources, out),
        "backpressure" => cmd_backpressure(&sources, out),
        "hardware-sanity-check" => cmd_hardware_sanity_check(&sources, out),
        "diagnostic" => cmd_diagnostic(&sources, out),
        "log-buffers" => cmd_log_buffers(&sources, out),
        "directory" => cmd_directory(&sources, out),
        "cluster-status" => cmd_cluster_status(&sources, out),
        "errors" => cmd_errors(&sources, out),
        "crypto-inventory" => cmd_crypto_inventory(&sources, out),
        other => Err(InsightsError::Configuration(format!(
            "unknown command '{other}'\n{}",
            usage()
        ))),
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Formats an epoch millisecond timestamp as `YYYY-MM-DD HH:MM:SS+0000 (GMT)` (or `N/A` if `< 0`).
pub fn format_utc_timestamp(ms: i64) -> String {
    if ms < 0 {
        return "N/A".to_string();
    }
    let total_secs = ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}+0000 (GMT)")
}

/// Formats an integer with ASCII thousands separators (e.g. `4576` -> `"4,576"`).
pub fn format_with_commas(n: i64) -> String {
    let negative = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if negative {
        out.push('-');
    }
    out.chars().rev().collect()
}

fn format_timestamp_with_age(ts_ms: i64, now_ms: i64) -> String {
    if ts_ms <= 0 {
        return "N/A".to_string();
    }
    let age_ms = (now_ms - ts_ms).max(0);
    format!(
        "{} - {} ms ago",
        format_utc_timestamp(ts_ms),
        format_with_commas(age_ms)
    )
}

fn find_system_counter(reader: &CountersReader, sys_id: i32) -> Option<i64> {
    let meta = reader.metadata_buffer();
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_UNUSED {
            break;
        }
        if state == RECORD_ALLOCATED
            && reader.get_counter_type_id(id).ok() == Some(DRIVER_SYSTEM_COUNTER_TYPE_ID)
        {
            let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
            if meta.get_int(key_off) == sys_id {
                return reader.get_counter_value(id).ok();
            }
        }
    }
    None
}

fn source_dir(src: &ObservableSource) -> &Path {
    match src {
        ObservableSource::Driver { directory, .. }
        | ObservableSource::Archive { directory, .. }
        | ObservableSource::Cluster { directory, .. } => directory.as_path(),
    }
}

fn cmd_processing_time(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    const ARCHIVE_TIME_TYPES: &[i32] = &[
        ARCHIVE_MAX_CYCLE_TIME_TYPE_ID,
        ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
        ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID,
        ARCHIVE_RECORDER_TOTAL_WRITE_BYTES_TYPE_ID,
        ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID,
        ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID,
        ARCHIVE_REPLAYER_TOTAL_READ_BYTES_TYPE_ID,
        ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID,
    ];
    const CLUSTER_TIME_TYPES: &[i32] = &[
        CLUSTER_MAX_CYCLE_TIME_TYPE_ID,
        CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
        CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID,
        CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
        CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID,
        CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
        TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID,
        TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
        CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID,
        CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
        CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID,
        CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
    ];

    for src in sources {
        match src {
            ObservableSource::Driver { directory, .. } => {
                writeln!(out, "===== Processing times for the Media Driver =====")?;
                writeln!(out, "Aeron directory: {}", directory.display())?;
                let (_cnc, reader, _hb, _errs) = open_cnc_counters(directory)?;
                let pairs = [
                    (
                        "conductor",
                        SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME,
                        SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED,
                    ),
                    (
                        "sender",
                        SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME,
                        SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED,
                    ),
                    (
                        "receiver",
                        SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME,
                        SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED,
                    ),
                    (
                        "name-resolver",
                        SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME,
                        SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED,
                    ),
                ];
                for (agent, max_id, thresh_id) in pairs {
                    let max_ns = find_system_counter(&reader, max_id).unwrap_or(0);
                    let exceeded = find_system_counter(&reader, thresh_id).unwrap_or(0);
                    let prefix = if exceeded > 0 { "! " } else { "  " };
                    writeln!(
                        out,
                        "{prefix}{agent}: max={} ns, thresholdExceeded={exceeded}",
                        format_with_commas(max_ns)
                    )?;
                }
            }
            ObservableSource::Archive { id, directory, .. } => {
                writeln!(out, "===== Processing times for the Archive =====")?;
                writeln!(out, "Archive directory: {}", directory.display())?;
                let mark = ArchiveMarkFileReader::open(directory)?;
                let archive_id = if mark.header().archive_id >= 0 {
                    mark.header().archive_id
                } else {
                    *id
                };
                let (_cnc, reader, _hb, _errs) =
                    open_cnc_counters(Path::new(&mark.header().aeron_directory))?;
                print_counters_matching(
                    &reader,
                    ARCHIVE_TIME_TYPES,
                    CounterOwnerFilter::Archive(archive_id),
                    out,
                )?;
            }
            ObservableSource::Cluster { id, directory, .. } => {
                writeln!(out, "===== Processing times for the Cluster =====")?;
                writeln!(out, "Cluster directory: {}", directory.display())?;
                let mark = find_consensus_mark(directory)?;
                let cluster_id = if mark.header().cluster_id >= 0 {
                    mark.header().cluster_id
                } else {
                    *id
                };
                let (_cnc, reader, _hb, _errs) =
                    open_cnc_counters(Path::new(&mark.header().aeron_directory))?;
                print_counters_matching(
                    &reader,
                    CLUSTER_TIME_TYPES,
                    CounterOwnerFilter::Cluster(cluster_id),
                    out,
                )?;
            }
        }
    }
    Ok(())
}

fn threshold_pair_for(type_id: i32) -> Option<i32> {
    match type_id {
        ARCHIVE_MAX_CYCLE_TIME_TYPE_ID => Some(ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID),
        CLUSTER_MAX_CYCLE_TIME_TYPE_ID => Some(CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID),
        CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID => {
            Some(CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID)
        }
        CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID => {
            Some(CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID)
        }
        TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID => {
            Some(TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID)
        }
        CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID => {
            Some(CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID)
        }
        CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID => {
            Some(CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID)
        }
        _ => None,
    }
}

fn is_threshold_counter(type_id: i32) -> bool {
    matches!(
        type_id,
        ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            | CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            | CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            | CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            | TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            | CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID
            | CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID
    )
}

enum CounterOwnerFilter {
    Archive(i64),
    Cluster(i32),
}

fn print_counters_matching(
    reader: &CountersReader,
    type_ids: &[i32],
    owner: CounterOwnerFilter,
    out: &mut dyn Write,
) -> Result<()> {
    let meta = reader.metadata_buffer();
    let mut breached_by_type: BTreeMap<i32, bool> = BTreeMap::new();
    let mut rows = Vec::new();
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_UNUSED {
            break;
        }
        if state != RECORD_ALLOCATED {
            continue;
        }
        let type_id = reader.get_counter_type_id(id).unwrap_or(-1);
        if !type_ids.contains(&type_id) {
            continue;
        }
        let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
        let owner_match = match owner {
            CounterOwnerFilter::Archive(archive_id) => meta.get_long(key_off) == archive_id,
            CounterOwnerFilter::Cluster(cluster_id) => meta.get_int(key_off) == cluster_id,
        };
        if !owner_match {
            continue;
        }
        let val = reader.get_counter_value(id).unwrap_or(0);
        let label = reader.get_counter_label(id).unwrap_or_default();
        if val > 0 {
            breached_by_type.insert(type_id, true);
        } else {
            breached_by_type.entry(type_id).or_insert(false);
        }
        rows.push((type_id, val, label));
    }

    for (type_id, val, label) in rows {
        let threshold_breached = if let Some(thresh_tid) = threshold_pair_for(type_id) {
            breached_by_type.get(&thresh_tid).copied().unwrap_or(false)
        } else if is_threshold_counter(type_id) {
            val > 0
        } else {
            false
        };
        let prefix = if threshold_breached { "! " } else { "  " };
        writeln!(out, "{prefix}[typeId={type_id}] {label}: {val}")?;
    }
    Ok(())
}

fn cmd_loss(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let mut visited_aeron_dirs = Vec::new();
    for src in sources {
        if let ObservableSource::Driver { directory, .. } = src {
            if visited_aeron_dirs.contains(directory) {
                continue;
            }
            visited_aeron_dirs.push(directory.clone());
            writeln!(out, "Loss report for Aeron directory: {}", directory.display())?;
            writeln!(
                out,
                "! #OBSERVATION_COUNT,TOTAL_BYTES_LOST,FIRST_OBSERVATION,LAST_OBSERVATION,SESSION_ID,STREAM_ID,CHANNEL,SOURCE"
            )?;
            let mapped = MappedFile::map_existing(directory.join("loss-report.dat"), true)?;
            // SAFETY: mapped outlives buf, the file is mapped read-only, and read_loss_report_buffer only performs reads.
            let buf = unsafe { mapped.as_atomic_buffer() };
            let mut total_obs = 0i64;
            let mut total_bytes = 0i64;
            let mut write_err: Option<std::io::Error> = None;
            aeron_common::cnc::read_loss_report_buffer(
                buf,
                |obs_count, total_bytes_lost, first_ts, last_ts, session_id, stream_id, channel, source| {
                    if write_err.is_some() {
                        return;
                    }
                    total_obs += obs_count;
                    total_bytes += total_bytes_lost;
                    if let Err(e) = writeln!(
                        out,
                        "! {},{},{},{},{},{},{},{}",
                        obs_count,
                        total_bytes_lost,
                        format_utc_timestamp(first_ts),
                        format_utc_timestamp(last_ts),
                        session_id,
                        stream_id,
                        channel,
                        source
                    ) {
                        write_err = Some(e);
                    }
                },
            );
            if let Some(e) = write_err {
                return Err(e.into());
            }
            writeln!(
                out,
                "Total observations: {}, Total bytes lost: {}",
                format_with_commas(total_obs),
                format_with_commas(total_bytes)
            )?;

            if let Ok((_cnc, reader, _hb, _errs)) = open_cnc_counters(directory) {
                let naks_recv =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED)
                        .unwrap_or(0);
                let naks_sent =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT).unwrap_or(0);
                let gap_fills =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS).unwrap_or(0);
                let recv_prefix = if naks_recv > 0 { "! " } else { "  " };
                let sent_prefix = if naks_sent > 0 { "! " } else { "  " };
                let gap_prefix = if gap_fills > 0 { "! " } else { "  " };
                writeln!(out, "{recv_prefix}Total number of NAKs received: {naks_recv}")?;
                writeln!(out, "{sent_prefix}Total number of NAKs sent:     {naks_sent}")?;
                writeln!(out, "{gap_prefix}Loss gaps filled:              {gap_fills}")?;
            }
        }
    }
    Ok(())
}

fn cmd_cluster_log(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        if let ObservableSource::Cluster { directory, .. } = src {
            writeln!(out, "Recording log for {}", directory.display())?;
            let log = RecordingLog::open_read_only(directory)?;
            for entry in log.entries() {
                let kind = match entry.entry_type {
                    ENTRY_TYPE_TERM => "TERM",
                    ENTRY_TYPE_SNAPSHOT => "SNAPSHOT",
                    ENTRY_TYPE_STANDBY_SNAPSHOT => "STANDBY_SNAPSHOT",
                    _ => "UNKNOWN",
                };
                let valid = if entry.is_valid { "VALID" } else { "INVALID" };
                writeln!(
                    out,
                    "  index={} type={} state={} term={} termBase={} logPos={} timestamp={} recId={} serviceId={} endpoint={}",
                    entry.entry_index,
                    kind,
                    valid,
                    entry.leadership_term_id,
                    entry.term_base_log_position,
                    entry.log_position,
                    format_utc_timestamp(entry.timestamp),
                    entry.recording_id,
                    entry.service_id,
                    entry.archive_endpoint
                )?;
            }
        }
    }
    Ok(())
}

fn cmd_backpressure(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        if let ObservableSource::Driver { directory, .. } = src {
            writeln!(out, "Backpressure report for {}", directory.display())?;
            let (_cnc, reader, _hb, _errs) = open_cnc_counters(directory)?;
            let fc_limits =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS)
                    .unwrap_or(0);
            let naks_sent =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT).unwrap_or(0);
            let naks_recv =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED).unwrap_or(0);
            let gap_fills =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS).unwrap_or(0);
            writeln!(out, "  Sender flow control limits hit: {fc_limits}")?;
            writeln!(out, "  NAKs sent: {naks_sent}")?;
            writeln!(out, "  NAKs received: {naks_recv}")?;
            writeln!(out, "  Loss gap fills: {gap_fills}")?;

            for id in 0..=reader.max_counter_id() {
                let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
                if state == RECORD_UNUSED {
                    break;
                }
                if state != RECORD_ALLOCATED {
                    continue;
                }
                let type_id = reader.get_counter_type_id(id).unwrap_or(-1);
                if type_id == DRIVER_PUBLISHER_LIMIT_TYPE_ID
                    || type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID
                    || type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID
                {
                    let val = reader.get_counter_value(id).unwrap_or(0);
                    let label = reader.get_counter_label(id).unwrap_or_default();
                    writeln!(out, "  [{type_id}] {label} = {val}")?;
                }
            }
        }
    }
    Ok(())
}

fn cmd_hardware_sanity_check(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    writeln!(out, "Hardware Sanity Check")?;
    writeln!(out, "  OS: {}", std::env::consts::OS)?;
    writeln!(out, "  Arch: {}", std::env::consts::ARCH)?;
    writeln!(out, "  Available CPUs: {cpus}")?;
    if cpus < 2 {
        writeln!(
            out,
            "  ! WARNING: Fewer than 2 CPUs available for low-latency operation"
        )?;
    }
    for src in sources {
        let dir = source_dir(src);
        writeln!(out, "  Source {}: exists={}", dir.display(), dir.exists())?;
        if let ObservableSource::Driver { directory, .. } = src {
            let cnc_path = cnc_file_path(directory);
            if let Ok(meta) = fs::metadata(&cnc_path) {
                writeln!(
                    out,
                    "    cnc.dat size: {} bytes",
                    format_with_commas(meta.len() as i64)
                )?;
            }
        }
    }
    Ok(())
}

fn cmd_diagnostic(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    cmd_cluster_status(sources, out)?;
    writeln!(out)?;
    cmd_processing_time(sources, out)?;
    writeln!(out)?;
    cmd_backpressure(sources, out)?;
    writeln!(out)?;
    cmd_loss(sources, out)?;
    writeln!(out)?;
    cmd_errors(sources, out)?;
    Ok(())
}

fn cmd_describe_file(path: &Path, out: &mut dyn Write) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let now_ms = now_epoch_ms();

    if file_name == "cnc.dat" {
        let aeron_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!("invalid cnc.dat path: {}", path.display()))
        })?;
        let (cnc, reader, heartbeat_opt, _errs) = open_cnc_counters(aeron_dir)?;
        let meta = unsafe { cnc.as_atomic_buffer() };
        let pid = cnc::pid(meta);
        let start_ts = cnc::start_timestamp_ms(meta);
        let heartbeat = heartbeat_opt.unwrap_or(-1);
        let hb_age_ms = if heartbeat > 0 {
            (now_ms - heartbeat).max(0)
        } else {
            0
        };
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Media Driver Command and Control file")?;
        writeln!(out, "PID: {pid}")?;
        writeln!(out, "Start timestamp: {}", format_utc_timestamp(start_ts))?;
        writeln!(out, "Last heartbeat was {hb_age_ms} milliseconds ago")?;

        let mut pub_count = 0usize;
        let mut sub_count = 0usize;
        let mut total_counters = 0usize;
        for id in 0..=reader.max_counter_id() {
            let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
            if state == RECORD_UNUSED {
                break;
            }
            if state == RECORD_ALLOCATED {
                total_counters += 1;
                let type_id = reader.get_counter_type_id(id).unwrap_or(-1);
                if type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID {
                    pub_count += 1;
                } else if type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID {
                    sub_count += 1;
                }
            }
        }
        writeln!(out, "Found {total_counters} counters")?;
        writeln!(out, "Found {pub_count} publications")?;
        writeln!(out, "Found {sub_count} subscriptions")?;
        let err_buf = cnc::create_error_log_buffer(meta);
        let mut err_entries = Vec::new();
        read_error_log(err_buf, 0, |obs, _first, _last, msg| {
            err_entries.push((obs, msg.to_string()));
        });
        writeln!(out, "Found {} errors", err_entries.len())?;
        for (obs, msg) in err_entries {
            writeln!(out, "  Error ({obs}x): {msg}")?;
        }
        return Ok(());
    }

    if file_name == "archive.catalog" {
        let archive_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!(
                "invalid archive.catalog path: {}",
                path.display()
            ))
        })?;
        let catalog = Catalog::open_read_only(archive_dir)?;
        let count = catalog.count();
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Archive Catalog File")?;
        writeln!(out, "Found {count} recording(s)")?;
        let descriptors = catalog.list_recordings(0, count.max(1))?;
        for desc in descriptors {
            writeln!(
                out,
                "  recordingId={} sessionId={} streamId={} startPos={} stopPos={} channel={}",
                desc.recording_id,
                desc.session_id,
                desc.stream_id,
                desc.start_position,
                desc.stop_position,
                desc.original_channel
            )?;
        }
        return Ok(());
    }

    if file_name == "recording.log" {
        let cluster_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!("invalid recording.log path: {}", path.display()))
        })?;
        let log = RecordingLog::open_read_only(cluster_dir)?;
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Cluster Recording Log")?;
        writeln!(out, "Entries: {}", log.entries().len())?;
        for entry in log.entries() {
            writeln!(
                out,
                "  idx={} term={} recId={} serviceId={} valid={} type={}",
                entry.entry_index,
                entry.leadership_term_id,
                entry.recording_id,
                entry.service_id,
                entry.is_valid,
                entry.entry_type
            )?;
        }
        return Ok(());
    }

    if file_name.starts_with("cluster-mark") && file_name.ends_with(".dat") {
        let mark = ClusterMarkFileReader::open(path)?;
        let hdr = mark.header();
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Cluster Mark File")?;
        writeln!(out, "Cluster ID: {}", hdr.cluster_id)?;
        writeln!(out, "Member ID: {}", hdr.member_id)?;
        writeln!(out, "PID: {}", hdr.pid)?;
        writeln!(out, "Component type: {:?}", hdr.component_type)?;
        writeln!(out, "Aeron dir: {}", hdr.aeron_directory)?;
        writeln!(
            out,
            "Last activity: {}",
            format_timestamp_with_age(mark.activity_timestamp(), now_ms)
        )?;
        return Ok(());
    }

    Err(InsightsError::Configuration(format!(
        "unsupported file type for describe-file: {}",
        path.display()
    )))
}

fn cmd_log_buffers(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        if let ObservableSource::Driver { directory, .. } = src {
            writeln!(out, "Log buffers for {}", directory.display())?;
            let (_cnc, reader, _hb, _errs) = open_cnc_counters(directory)?;
            for id in 0..=reader.max_counter_id() {
                let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
                if state == RECORD_UNUSED {
                    break;
                }
                if state == RECORD_ALLOCATED {
                    let type_id = reader.get_counter_type_id(id).unwrap_or(-1);
                    if type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID
                        || type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID
                    {
                        let val = reader.get_counter_value(id).unwrap_or(0);
                        let label = reader.get_counter_label(id).unwrap_or_default();
                        writeln!(out, "  counterId={id} pos={val} {label}")?;
                    }
                }
            }
            for sub_name in ["publications", "images"] {
                let sub_dir = directory.join(sub_name);
                if sub_dir.is_dir() {
                    if let Ok(entries) = fs::read_dir(&sub_dir) {
                        for entry in entries.flatten() {
                            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            writeln!(
                                out,
                                "  {sub_name}/{} ({len} bytes)",
                                entry.file_name().to_string_lossy()
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn cmd_directory(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        let dir = source_dir(src);
        writeln!(out, "Directory: {}", dir.display())?;
        if let Ok(entries) = fs::read_dir(dir) {
            let mut items: Vec<_> = entries.flatten().collect();
            items.sort_by_key(|e| e.file_name());
            for entry in items {
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                writeln!(
                    out,
                    "  {} ({} bytes)",
                    entry.file_name().to_string_lossy(),
                    format_with_commas(len as i64)
                )?;
            }
        }
    }
    Ok(())
}

fn cmd_cluster_status(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let now_ms = now_epoch_ms();
    let mut found = false;
    for src in sources {
        if let ObservableSource::Cluster { directory, .. } = src {
            found = true;
            let mark = find_consensus_mark(directory)?;
            let hdr = mark.header();
            let aeron_dir = Path::new(&hdr.aeron_directory);
            let (_cnc, reader, heartbeat_opt, _errs) = open_cnc_counters(aeron_dir)?;
            let heartbeat = heartbeat_opt.unwrap_or(-1);

            let term_id = read_cluster_counter(
                &reader,
                CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID,
                hdr.cluster_id,
            )
            .unwrap_or_else(|| {
                NodeStateFile::open_read_only(directory)
                    .map(|n| n.candidate_term_id())
                    .unwrap_or(-1)
            });
            let state = read_cluster_counter(
                &reader,
                CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID,
                hdr.cluster_id,
            )
            .map(ConsensusModuleState::from_i64)
            .unwrap_or(ConsensusModuleState::Init);
            let role = read_cluster_counter(&reader, CLUSTER_NODE_ROLE_TYPE_ID, hdr.cluster_id)
                .map(ClusterRole::from_i64)
                .unwrap_or(ClusterRole::Follower);
            let election =
                read_cluster_counter(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, hdr.cluster_id)
                    .map(ElectionState::from_i64)
                    .unwrap_or(ElectionState::Init);
            let commit_pos =
                read_cluster_counter(&reader, CLUSTER_COMMIT_POSITION_TYPE_ID, hdr.cluster_id)
                    .unwrap_or(0);

            let state_str = format!("{state:?}").to_ascii_uppercase();
            let role_str = format!("{role:?}").to_ascii_uppercase();
            let election_str = format!("{election:?}").to_ascii_uppercase();

            writeln!(out, "Cluster ID: {}", hdr.cluster_id)?;
            writeln!(
                out,
                "Last driver heartbeat: {}",
                format_timestamp_with_age(heartbeat, now_ms)
            )?;
            writeln!(
                out,
                "Last cluster activity: {}",
                format_timestamp_with_age(mark.activity_timestamp(), now_ms)
            )?;
            writeln!(out, "Member ID: {}", hdr.member_id)?;
            writeln!(out, "Leadership term ID: {term_id}")?;
            writeln!(out, "Consensus module state: {state_str}")?;
            writeln!(out, "Cluster node role: {role_str}")?;
            writeln!(out, "Cluster election state: {election_str}")?;
            writeln!(out, "Log position: {}", format_with_commas(commit_pos))?;
        }
    }
    if !found {
        writeln!(out, "No cluster observable sources configured.")?;
    }
    Ok(())
}

fn cmd_errors(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        match src {
            ObservableSource::Driver { directory, .. } => {
                let comp = format!("Media Driver ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                let cnc_file = MappedFile::map_existing(cnc_file_path(directory), true)?;
                let cnc_buf = unsafe { cnc_file.as_atomic_buffer() };
                if cnc_buf.len() < cnc::META_DATA_LENGTH || cnc::cnc_version_volatile(cnc_buf) == 0 {
                    return Err(InsightsError::Configuration(format!(
                        "invalid or uninitialized cnc.dat at {}",
                        cnc_file_path(directory).display()
                    )));
                }
                let err_slice = cnc::error_log_slice(&cnc_file)?;
                let err_buf = cnc_buf.sub_buffer(err_slice.offset(), err_slice.len());
                let mut count = 0usize;
                read_error_log(err_buf, 0, |obs, first, last, msg| {
                    count += 1;
                    let _ = writeln!(
                        out,
                        "  [{obs} observations, {} .. {}]\n  {msg}",
                        format_utc_timestamp(first),
                        format_utc_timestamp(last)
                    );
                });
                let driver_errors_counter = open_cnc_counters(directory)
                    .ok()
                    .and_then(|(_, r, _, _)| find_system_counter(&r, SYSTEM_COUNTER_ID_ERRORS))
                    .unwrap_or(0);
                if count == 0 && driver_errors_counter == 0 {
                    writeln!(out, "No errors recorded for: {comp}")?;
                } else if count == 0 {
                    writeln!(
                        out,
                        "No distinct error entries recorded for: {comp} (error counter={driver_errors_counter})"
                    )?;
                }
            }
            ObservableSource::Archive { directory, .. } => {
                let comp = format!("Archive ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                let mark = ArchiveMarkFileReader::open(directory)?;
                let mut count = 0usize;
                mark.read_errors(0, |obs, first, last, msg| {
                    count += 1;
                    let _ = writeln!(
                        out,
                        "  [{obs} observations, {} .. {}]\n  {msg}",
                        format_utc_timestamp(first),
                        format_utc_timestamp(last)
                    );
                });
                if count == 0 {
                    writeln!(out, "No errors recorded for: {comp}")?;
                }
            }
            ObservableSource::Cluster { directory, .. } => {
                let comp = format!("Cluster ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                let mark = find_consensus_mark(directory)?;
                let errs = mark.read_errors(0);
                if errs.is_empty() {
                    writeln!(out, "No errors recorded for: {comp}")?;
                } else {
                    for (obs, first, last, msg) in errs {
                        writeln!(
                            out,
                            "  [{obs} observations, {} .. {}]\n  {msg}",
                            format_utc_timestamp(first),
                            format_utc_timestamp(last)
                        )?;
                    }
                }

                if let Ok(rd) = fs::read_dir(directory) {
                    let mut svc_paths: Vec<_> = rd
                        .flatten()
                        .filter_map(|ent| {
                            let name = ent.file_name();
                            let s = name.to_string_lossy();
                            if s.starts_with("cluster-mark-service-") && s.ends_with(".dat") {
                                Some(ent.path())
                            } else {
                                None
                            }
                        })
                        .collect();
                    svc_paths.sort();

                    for svc_path in svc_paths {
                        if let Ok(svc_mark) = ClusterMarkFileReader::open(&svc_path) {
                            let svc_comp =
                                format!("Clustered Service {}", svc_mark.header().service_id);
                            writeln!(out, "Error report for {svc_comp}")?;
                            let svc_errs = svc_mark.read_errors(0);
                            if svc_errs.is_empty() {
                                writeln!(out, "No errors recorded for: {svc_comp}")?;
                            } else {
                                for (obs, first, last, msg) in svc_errs {
                                    writeln!(
                                        out,
                                        "  [{obs} observations, {} .. {}]\n  {msg}",
                                        format_utc_timestamp(first),
                                        format_utc_timestamp(last)
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn cmd_crypto_inventory(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let report = collect_crypto_inventory(sources)?;
    let pqc_suites_ok = !report.active_suites.iter().any(|s| {
        let lower = s.to_ascii_lowercase();
        lower.contains("mode=classical") || lower.contains("kem=p-384")
    }) && (report.active_suites.is_empty()
        || report.active_suites.iter().all(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("ml-kem")
                || lower.contains("mlkem")
                || lower.contains("cnsa2")
                || lower.contains("hybrid")
                || !lower.contains("kem=")
        }));
    let pqc_active =
        report.ats_transports > 0 && report.legacy_counter_ids_seen.is_empty() && pqc_suites_ok;
    writeln!(out, "Crypto Inventory Report (CNSA 2.0 / PP-26-4956)")?;
    writeln!(out, "  ATS transports active: {}", report.ats_transports)?;
    writeln!(out, "  Discards (non-ATS): {}", report.ats_discards_non_ats)?;
    writeln!(out, "  Bytes encrypted: {}", report.ats_bytes_encrypted)?;
    writeln!(out, "  Bytes decrypted: {}", report.ats_bytes_decrypted)?;
    writeln!(out, "  AEAD errors: {}", report.ats_aead_errors)?;
    writeln!(out, "  RSA key unknown: {}", report.ats_rsa_key_unknown)?;
    writeln!(out, "  EC key/sig errors: {}", report.ats_ec_key_sig_errors)?;
    writeln!(out, "  Unicast rekeyings: {}", report.ats_rekeyings)?;
    writeln!(
        out,
        "  Re-keying identity mismatches: {}",
        report.ats_rekeying_rsa_key_mismatch
    )?;
    writeln!(out, "  Dropped SMs: {}", report.ats_dropped_sm)?;
    writeln!(out, "  Active suites: {:?}", report.active_suites)?;
    writeln!(
        out,
        "  Legacy counter IDs (75..=79) seen: {:?}",
        report.legacy_counter_ids_seen
    )?;
    writeln!(out, "  PQC/CNSA 2.0 ready: {pqc_active}")?;
    Ok(())
}

fn find_consensus_mark(cluster_dir: &Path) -> Result<ClusterMarkFileReader> {
    let primary = cluster_dir.join("cluster-mark.dat");
    if primary.exists() {
        return Ok(ClusterMarkFileReader::open(&primary)?);
    }
    let standby = cluster_dir.join("cluster-mark-standby.dat");
    if standby.exists() {
        return Ok(ClusterMarkFileReader::open(&standby)?);
    }
    Ok(ClusterMarkFileReader::open(&primary)?)
}

fn read_cluster_counter(reader: &CountersReader, type_id: i32, cluster_id: i32) -> Option<i64> {
    let id = find_cluster_counter_id(reader, type_id, cluster_id);
    if id >= 0 {
        reader.get_counter_value(id).ok()
    } else {
        None
    }
}
