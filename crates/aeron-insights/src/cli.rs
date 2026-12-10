use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aeron_archive::{ArchiveMarkFileReader, Catalog};
use aeron_cluster::counters::{
    find_cluster_counter_id, ClusterRole, ConsensusModuleState, ElectionState,
};
use aeron_cluster::{
    ClusterMarkFileReader, NodeStateFile, RecordingLog, CLUSTER_MARK_FILE_NAME,
    ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_STANDBY_SNAPSHOT, ENTRY_TYPE_TERM, TRANSITION_MARK_FILE_NAME,
};
use aeron_common::cnc::{self, cnc_file_path};
use aeron_common::concurrent::counters::CountersReader;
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
    DRIVER_PUBLISHER_POSITION_TYPE_ID, DRIVER_SENDER_BPE_TYPE_ID,
    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID, DRIVER_SYSTEM_COUNTER_TYPE_ID,
    SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED,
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
use aeron_common::logbuffer::descriptor::{
    LOG_INITIAL_TERM_ID_OFFSET, LOG_META_DATA_LENGTH, LOG_MTU_LENGTH_OFFSET, LOG_PAGE_SIZE_OFFSET,
    LOG_TERM_LENGTH_OFFSET,
};
use aeron_common::mapped_file::read_exact_at;
use aeron_common::properties::PropertyStore;
use aeron_common::MappedFile;

use crate::metrics::{
    collect_crypto_inventory, infer_archive_agent, key_i32_le, key_i64_le, open_cnc_counters,
};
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

fn format_utc(ms: i64, with_millis: bool) -> String {
    if ms < 0 {
        return "N/A".to_string();
    }
    let millis = ms.rem_euclid(1000);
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

    if with_millis {
        format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}.{millis:03}+0000")
    } else {
        format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}+0000 (GMT)")
    }
}

/// Formats an epoch millisecond timestamp as `YYYY-MM-DD HH:MM:SS+0000 (GMT)` (or `N/A` if `< 0`).
pub fn format_utc_timestamp(ms: i64) -> String {
    format_utc(ms, false)
}

/// Formats an epoch millisecond timestamp with millisecond precision as `YYYY-MM-DD HH:MM:SS.mmm+0000`.
pub fn format_utc_timestamp_millis(ms: i64) -> String {
    format_utc(ms, true)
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
    let age_ms = now_ms.saturating_sub(ts_ms).max(0);
    format!(
        "{} - {} ms ago",
        format_utc_timestamp(ts_ms),
        format_with_commas(age_ms)
    )
}

fn find_system_counter(reader: &CountersReader, sys_id: i32) -> Option<i64> {
    let mut found = None;
    reader.for_each(|id, type_id, key_buf, _label| {
        if found.is_none()
            && type_id == DRIVER_SYSTEM_COUNTER_TYPE_ID
            && key_i32_le(key_buf, 0) == Some(sys_id)
        {
            found = reader.get_counter_value(id).ok();
        }
    });
    found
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
                if let Err(e) = (|| -> Result<()> {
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
                    Ok(())
                })() {
                    writeln!(out, "  ! ERROR: {e}")?;
                }
            }
            ObservableSource::Archive { id, directory, .. } => {
                writeln!(out, "===== Processing times for the Archive =====")?;
                writeln!(out, "Archive directory: {}", directory.display())?;
                if let Err(e) = (|| -> Result<()> {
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
                    )
                })() {
                    writeln!(out, "  ! ERROR: {e}")?;
                }
            }
            ObservableSource::Cluster { id, directory, .. } => {
                writeln!(out, "===== Processing times for the Cluster =====")?;
                writeln!(out, "Cluster directory: {}", directory.display())?;
                if let Err(e) = (|| -> Result<()> {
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
                    )
                })() {
                    writeln!(out, "  ! ERROR: {e}")?;
                }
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

fn is_nanosecond_duration_counter(type_id: i32) -> bool {
    matches!(
        type_id,
        ARCHIVE_MAX_CYCLE_TIME_TYPE_ID
            | ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID
            | ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID
            | ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID
            | ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID
            | CLUSTER_MAX_CYCLE_TIME_TYPE_ID
            | CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID
            | CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID
            | TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID
            | CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID
            | CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID
    )
}

enum CounterOwnerFilter {
    Archive(i64),
    Cluster(i32),
}

fn counter_sub_owner(type_id: i32, key_buf: &[u8], label: &str, owner: &CounterOwnerFilter) -> String {
    match owner {
        CounterOwnerFilter::Archive(_) => {
            if matches!(
                type_id,
                ARCHIVE_MAX_CYCLE_TIME_TYPE_ID | ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
            ) {
                infer_archive_agent(label).to_string()
            } else {
                String::new()
            }
        }
        CounterOwnerFilter::Cluster(_) => {
            if matches!(
                type_id,
                CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID
                    | CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID
                    | CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID
                    | CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID
            ) {
                key_i32_le(key_buf, 4)
                    .map(|sid| sid.to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        }
    }
}

fn print_counters_matching(
    reader: &CountersReader,
    type_ids: &[i32],
    owner: CounterOwnerFilter,
    out: &mut dyn Write,
) -> Result<()> {
    let mut breached_by_type: BTreeMap<(i32, String), bool> = BTreeMap::new();
    let mut rows = Vec::new();
    reader.for_each(|id, type_id, key_buf, label| {
        if !type_ids.contains(&type_id) {
            return;
        }
        let owner_match = match owner {
            CounterOwnerFilter::Archive(archive_id) => key_i64_le(key_buf, 0) == Some(archive_id),
            CounterOwnerFilter::Cluster(cluster_id) => key_i32_le(key_buf, 0) == Some(cluster_id),
        };
        if !owner_match {
            return;
        }
        let val = reader.get_counter_value(id).unwrap_or(0);
        let sub_owner = counter_sub_owner(type_id, key_buf, label, &owner);
        if val > 0 {
            breached_by_type.insert((type_id, sub_owner.clone()), true);
        } else {
            breached_by_type
                .entry((type_id, sub_owner.clone()))
                .or_insert(false);
        }
        rows.push((type_id, sub_owner, val, label.to_string()));
    });

    for (type_id, sub_owner, val, label) in rows {
        let threshold_breached = if let Some(thresh_tid) = threshold_pair_for(type_id) {
            breached_by_type
                .get(&(thresh_tid, sub_owner))
                .copied()
                .unwrap_or(false)
        } else if is_threshold_counter(type_id) {
            val > 0
        } else {
            false
        };
        let prefix = if threshold_breached { "! " } else { "  " };
        if is_nanosecond_duration_counter(type_id) {
            writeln!(
                out,
                "{prefix}[typeId={type_id}] {label}: {} ns",
                format_with_commas(val)
            )?;
        } else {
            writeln!(
                out,
                "{prefix}[typeId={type_id}] {label}: {}",
                format_with_commas(val)
            )?;
        }
    }
    Ok(())
}

fn cmd_loss(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let mut visited_aeron_dirs: Vec<PathBuf> = Vec::new();
    for src in sources {
        let ObservableSource::Driver { directory, .. } = src else {
            continue;
        };
        let canon = fs::canonicalize(directory).unwrap_or_else(|_| directory.clone());
        if visited_aeron_dirs.contains(&canon) {
            continue;
        }
        visited_aeron_dirs.push(canon);
        writeln!(out, "Loss report for Aeron directory: {}", directory.display())?;

        let loss_path = directory.join("loss-report.dat");
        let mut rows = Vec::new();
        let mut total_obs = 0i64;
        let mut total_bytes = 0i64;
        let mut min_first_ts: Option<i64> = None;
        let mut max_last_ts: Option<i64> = None;
        let mut loss_file_missing = false;

        if !loss_path.exists() {
            loss_file_missing = true;
        } else if let Err(e) = MappedFile::map_existing(&loss_path, true).map(|mapped| {
            // SAFETY: mapped outlives buf, mapped read-only, read_loss_report_buffer only reads.
            let buf = unsafe { mapped.as_atomic_buffer() };
            aeron_common::cnc::read_loss_report_buffer(
                buf,
                |obs_count, total_bytes_lost, first_ts, last_ts, session_id, stream_id, channel, source| {
                    total_obs = total_obs.saturating_add(obs_count);
                    total_bytes = total_bytes.saturating_add(total_bytes_lost);
                    if first_ts >= 0 {
                        min_first_ts = Some(min_first_ts.map_or(first_ts, |cur| cur.min(first_ts)));
                    }
                    if last_ts >= 0 {
                        max_last_ts = Some(max_last_ts.map_or(last_ts, |cur| cur.max(last_ts)));
                    }
                    rows.push(format!(
                        "{obs_count},{total_bytes_lost},{},{},{session_id},{stream_id},{channel},{source}",
                        format_utc_timestamp_millis(first_ts),
                        format_utc_timestamp_millis(last_ts),
                    ));
                },
            );
        }) {
            writeln!(out, "  ! ERROR reading loss-report.dat: {e}")?;
        }

        let obs_prefix = if total_obs > 0 { "! " } else { "  " };
        writeln!(
            out,
            "{obs_prefix}#OBSERVATION_COUNT,TOTAL_BYTES_LOST,FIRST_OBSERVATION,LAST_OBSERVATION,SESSION_ID,STREAM_ID,CHANNEL,SOURCE"
        )?;
        for row in rows {
            writeln!(out, "{obs_prefix}{row}")?;
        }
        if loss_file_missing {
            writeln!(out, "  No loss-report.dat present.")?;
        }
        writeln!(
            out,
            "Total observations: {}, Total bytes lost: {}",
            format_with_commas(total_obs),
            format_with_commas(total_bytes)
        )?;
        writeln!(
            out,
            "  First NAK sent: {}",
            min_first_ts.map_or_else(|| "N/A".to_string(), format_utc_timestamp_millis)
        )?;
        writeln!(
            out,
            "  Last NAK sent:  {}",
            max_last_ts.map_or_else(|| "N/A".to_string(), format_utc_timestamp_millis)
        )?;

        match open_cnc_counters(directory) {
            Ok((_cnc, reader, _hb, _errs)) => {
                let naks_recv =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED)
                        .unwrap_or(0);
                let naks_sent =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT)
                        .unwrap_or(0);
                let gap_fills =
                    find_system_counter(&reader, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS)
                        .unwrap_or(0);
                let recv_prefix = if naks_recv > 0 { "! " } else { "  " };
                let sent_prefix = if naks_sent > 0 { "! " } else { "  " };
                let gap_prefix = if gap_fills > 0 { "! " } else { "  " };
                writeln!(out, "{recv_prefix}Total number of NAKs received: {naks_recv}")?;
                writeln!(out, "{sent_prefix}Total number of NAKs sent:     {naks_sent}")?;
                writeln!(out, "{gap_prefix}Loss gaps filled:              {gap_fills}")?;
            }
            Err(e) => {
                writeln!(out, "  ! ERROR opening cnc.dat counters: {e}")?;
            }
        }
    }
    Ok(())
}

fn cmd_cluster_log(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        if let ObservableSource::Cluster { directory, .. } = src {
            writeln!(out, "Recording log for {}", directory.display())?;
            let log = match RecordingLog::open_read_only(directory) {
                Ok(l) => l,
                Err(e) => {
                    writeln!(out, "  ! ERROR: {e}")?;
                    continue;
                }
            };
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
            let (_cnc, reader, _hb, _errs) = match open_cnc_counters(directory) {
                Ok(v) => v,
                Err(e) => {
                    writeln!(out, "  ! ERROR: {e}")?;
                    continue;
                }
            };
            let fc_limits =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS)
                    .unwrap_or(0);
            let naks_sent =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT).unwrap_or(0);
            let naks_recv =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED).unwrap_or(0);
            let gap_fills =
                find_system_counter(&reader, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS).unwrap_or(0);
            let pfx = |v: i64| if v > 0 { "! " } else { "  " };
            writeln!(out, "{}Sender flow control limits hit: {fc_limits}", pfx(fc_limits))?;
            writeln!(out, "{}NAKs sent: {naks_sent}", pfx(naks_sent))?;
            writeln!(out, "{}NAKs received: {naks_recv}", pfx(naks_recv))?;
            writeln!(out, "{}Loss gap fills: {gap_fills}", pfx(gap_fills))?;

            let mut bpe_by_stream: BTreeMap<i32, i64> = BTreeMap::new();
            let mut pub_limits: BTreeMap<i64, i64> = BTreeMap::new();
            let mut pub_positions: Vec<(i64, i64, String)> = Vec::new();
            let mut other_positions: Vec<(i32, i64, String)> = Vec::new();

            reader.for_each(|id, type_id, key_buf, label| {
                let val = reader.get_counter_value(id).unwrap_or(0);
                if type_id == DRIVER_SENDER_BPE_TYPE_ID {
                    if let Some(stream_id) = key_i32_le(key_buf, 12) {
                        let entry = bpe_by_stream.entry(stream_id).or_insert(0);
                        *entry = entry.saturating_add(val);
                    }
                } else if type_id == DRIVER_PUBLISHER_LIMIT_TYPE_ID {
                    if let Some(reg_id) = key_i64_le(key_buf, 0) {
                        pub_limits.insert(reg_id, val);
                    }
                    other_positions.push((type_id, val, label.to_string()));
                } else if type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID {
                    if let Some(reg_id) = key_i64_le(key_buf, 0) {
                        pub_positions.push((reg_id, val, label.to_string()));
                    }
                    other_positions.push((type_id, val, label.to_string()));
                } else if type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID {
                    other_positions.push((type_id, val, label.to_string()));
                }
            });

            for (stream_id, bpe) in bpe_by_stream {
                writeln!(
                    out,
                    "{}Stream {stream_id} sender BPE count: {bpe}",
                    pfx(bpe)
                )?;
            }
            for (reg_id, pos, label) in pub_positions {
                if let Some(limit) = pub_limits.get(&reg_id) {
                    let headroom = limit.saturating_sub(pos);
                    let marker = if headroom <= 0 { "! " } else { "  " };
                    writeln!(
                        out,
                        "{marker}Publication regId={reg_id} pos={pos} limit={limit} headroom={headroom} ({label})"
                    )?;
                }
            }
            for (type_id, val, label) in other_positions {
                writeln!(out, "  [{type_id}] {label} = {val}")?;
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

    #[cfg(unix)]
    write_unix_system_limits(out)?;

    for src in sources {
        let dir = source_dir(src);
        writeln!(out, "  Source {}: exists={}", dir.display(), dir.exists())?;
        #[cfg(unix)]
        if dir.exists() {
            if let Some((avail_bytes, total_bytes)) = unix_statvfs(dir) {
                writeln!(
                    out,
                    "    filesystem space: {} avail / {} total bytes",
                    format_with_commas(avail_bytes as i64),
                    format_with_commas(total_bytes as i64)
                )?;
            }
        }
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

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn unix_statvfs(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some((
        (stat.f_bavail as u64).saturating_mul(frsize),
        (stat.f_blocks as u64).saturating_mul(frsize),
    ))
}

#[cfg(unix)]
fn format_rlimit_pair(lim: &libc::rlimit) -> String {
    let fmt_val = |v: libc::rlim_t| {
        if v == libc::RLIM_INFINITY {
            "unlimited".to_string()
        } else {
            format_with_commas(v.min(i64::MAX as libc::rlim_t) as i64)
        }
    };
    format!("soft={}, hard={}", fmt_val(lim.rlim_cur), fmt_val(lim.rlim_max))
}

#[cfg(unix)]
fn write_unix_system_limits(out: &mut dyn Write) -> Result<()> {
    let mut nofile: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut nofile) } == 0 {
        let warn = if nofile.rlim_cur != libc::RLIM_INFINITY && nofile.rlim_cur < 4096 {
            "! "
        } else {
            "  "
        };
        writeln!(out, "{warn}RLIMIT_NOFILE: {}", format_rlimit_pair(&nofile))?;
    }
    let mut memlock: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut memlock) } == 0 {
        writeln!(out, "  RLIMIT_MEMLOCK: {}", format_rlimit_pair(&memlock))?;
    }
    #[cfg(target_os = "macos")]
    {
        for (label, name) in [
            ("Total RAM bytes", "hw.memsize"),
            ("UDP recvspace bytes", "net.inet.udp.recvspace"),
            ("Max sockbuf bytes", "kern.ipc.maxsockbuf"),
        ] {
            if let Some(v) = macos_sysctl_u64(name) {
                writeln!(out, "  {label} ({name}): {}", format_with_commas(v as i64))?;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if line.starts_with("MemTotal:") || line.starts_with("SwapTotal:") {
                    writeln!(out, "  {line}")?;
                }
            }
        }
        for (label, p) in [
            ("Socket rmem_max", "/proc/sys/net/core/rmem_max"),
            ("Socket wmem_max", "/proc/sys/net/core/wmem_max"),
        ] {
            if let Ok(v) = fs::read_to_string(p) {
                writeln!(out, "  {label}: {}", v.trim())?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut raw = [0u8; 8];
    let mut size = raw.len();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            raw.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    match size {
        4 => Some(u32::from_ne_bytes(raw[..4].try_into().ok()?) as u64),
        8 => Some(u64::from_ne_bytes(raw)),
        _ => None,
    }
}

type DiagnosticSection = (
    &'static str,
    fn(&[ObservableSource], &mut dyn Write) -> Result<()>,
);

fn cmd_diagnostic(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let sections: [DiagnosticSection; 5] = [
        ("cluster-status", cmd_cluster_status),
        ("processing-time", cmd_processing_time),
        ("backpressure", cmd_backpressure),
        ("loss", cmd_loss),
        ("errors", cmd_errors),
    ];
    for (idx, (name, func)) in sections.into_iter().enumerate() {
        if idx > 0 {
            writeln!(out)?;
        }
        if let Err(e) = func(sources, out) {
            writeln!(out, "! ERROR in section '{name}': {e}")?;
        }
    }
    Ok(())
}

fn cmd_describe_file(path: &Path, out: &mut dyn Write) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let now_ms = now_epoch_ms();

    if path.is_dir() {
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Directory")?;
        writeln!(out, "Description: Observable Aeron component directory")?;
        let mut present = Vec::new();
        for candidate in [
            "cnc.dat",
            "loss-report.dat",
            "archive-mark.dat",
            "archive.catalog",
            CLUSTER_MARK_FILE_NAME,
            TRANSITION_MARK_FILE_NAME,
            "node-state.dat",
            "recording.log",
        ] {
            if path.join(candidate).exists() {
                present.push(candidate);
            }
        }
        writeln!(out, "Recognized files: {}", present.join(", "))?;
        return Ok(());
    }

    if file_name == "cnc.dat" {
        let aeron_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!("invalid cnc.dat path: {}", path.display()))
        })?;
        let (cnc, reader, heartbeat_opt, _errs) = open_cnc_counters(aeron_dir)?;
        let meta = unsafe { cnc.as_atomic_buffer() };
        let pid = cnc::pid(meta);
        let start_ts = cnc::start_timestamp_ms(meta);
        let heartbeat = heartbeat_opt.unwrap_or(-1);
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Media Driver Command and Control file")?;
        writeln!(
            out,
            "Description: Shared memory IPC file for Aeron Media Driver control rings, counters, and error log"
        )?;
        writeln!(out, "PID: {pid}")?;
        writeln!(out, "Start timestamp: {}", format_utc_timestamp(start_ts))?;
        if heartbeat > 0 {
            let hb_age_ms = now_ms.saturating_sub(heartbeat).max(0);
            writeln!(out, "Last heartbeat was {hb_age_ms} milliseconds ago")?;
        } else {
            writeln!(out, "Last heartbeat: N/A")?;
        }

        let mut pub_count = 0usize;
        let mut sub_count = 0usize;
        let mut total_counters = 0usize;
        reader.for_each(|_id, type_id, _key_buf, _label| {
            total_counters += 1;
            if type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID {
                pub_count += 1;
            } else if type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID {
                sub_count += 1;
            }
        });
        writeln!(out, "Found {total_counters} counters")?;
        writeln!(out, "Found {pub_count} publications")?;
        writeln!(out, "Found {sub_count} subscriptions")?;
        let err_slice = cnc::error_log_slice(&cnc)?;
        let err_buf = meta.sub_buffer(err_slice.offset(), err_slice.len());
        let mut err_entries = Vec::new();
        let mut total_err_obs = 0usize;
        read_error_log(err_buf, i64::MIN, |obs, _first, _last, msg| {
            total_err_obs = total_err_obs.saturating_add(obs.max(0) as usize);
            err_entries.push((obs, msg.to_string()));
        });
        writeln!(
            out,
            "Found {} distinct errors ({total_err_obs} total observations)",
            err_entries.len()
        )?;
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
        writeln!(out, "Description: Aeron Archive recording catalog index")?;
        let noun = if count == 1 { "recording" } else { "recordings" };
        writeln!(out, "Found {count} {noun}")?;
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
        writeln!(out, "Description: Cluster Raft term and snapshot log")?;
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

    if file_name == "archive-mark.dat" {
        let archive_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!("invalid archive-mark.dat path: {}", path.display()))
        })?;
        let mark = ArchiveMarkFileReader::open(archive_dir)?;
        let hdr = mark.header();
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Archive Mark File")?;
        writeln!(out, "Description: Aeron Archive liveness and distinct error log mark file")?;
        writeln!(out, "Archive ID: {}", hdr.archive_id)?;
        writeln!(out, "PID: {}", hdr.pid)?;
        writeln!(out, "Control channel: {} (streamId={})", hdr.control_channel, hdr.control_stream_id)?;
        writeln!(
            out,
            "Local control channel: {} (streamId={})",
            hdr.local_control_channel, hdr.local_control_stream_id
        )?;
        writeln!(out, "Aeron dir: {}", hdr.aeron_directory)?;
        let mut distinct = 0usize;
        let mut total_obs = 0usize;
        mark.read_errors(i64::MIN, |c, _, _, _| {
            distinct += 1;
            total_obs = total_obs.saturating_add(c.max(0) as usize);
        });
        writeln!(out, "Errors: {distinct} distinct ({total_obs} observations)")?;
        return Ok(());
    }

    if (file_name.starts_with("cluster-mark") || file_name == TRANSITION_MARK_FILE_NAME)
        && file_name.ends_with(".dat")
    {
        let mark = ClusterMarkFileReader::open(path)?;
        let hdr = mark.header();
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Cluster Mark File")?;
        writeln!(out, "Description: Aeron Cluster component mark file and distinct error log")?;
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

    if file_name == "node-state.dat" {
        let cluster_dir = path.parent().ok_or_else(|| {
            InsightsError::Configuration(format!("invalid node-state.dat path: {}", path.display()))
        })?;
        let ns = NodeStateFile::open_read_only(cluster_dir)?;
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Cluster Node State File")?;
        writeln!(out, "Description: Persistent Raft candidate term and vote state file")?;
        writeln!(out, "Candidate term ID: {}", ns.candidate_term_id())?;
        return Ok(());
    }

    if file_name == "loss-report.dat" {
        let mapped = MappedFile::map_existing(path, true)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        let mut entries = 0usize;
        let mut total_obs = 0i64;
        let mut total_bytes = 0i64;
        aeron_common::cnc::read_loss_report_buffer(buf, |obs, bytes, _, _, _, _, _, _| {
            entries += 1;
            total_obs = total_obs.saturating_add(obs);
            total_bytes = total_bytes.saturating_add(bytes);
        });
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Media Driver Loss Report")?;
        writeln!(out, "Description: Binary packet loss observations recorded by receiver")?;
        writeln!(
            out,
            "Entries: {entries}, Observations: {}, Bytes lost: {}",
            format_with_commas(total_obs),
            format_with_commas(total_bytes)
        )?;
        return Ok(());
    }

    if file_name.ends_with(".logbuffer") {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Aeron Log Buffer File")?;
        writeln!(out, "Description: Shared-memory 3-term ring log buffer + metadata trailer")?;
        writeln!(out, "Size: {} bytes", format_with_commas(len as i64))?;
        if let Some((init_term, mtu, tlen, psize)) = read_logbuffer_trailer(&file, len) {
            writeln!(
                out,
                "Metadata: termLength={}, pageSize={}, mtuLength={}, initialTermId={init_term}",
                format_with_commas(tlen as i64),
                format_with_commas(psize as i64),
                format_with_commas(mtu as i64)
            )?;
        }
        return Ok(());
    }

    if file_name.ends_with(".rec") {
        let meta = fs::metadata(path)?;
        writeln!(out, "Describe File: {}", path.display())?;
        writeln!(out, "Type: Archive Recording Segment File")?;
        writeln!(out, "Description: Recorded Aeron stream segment data file")?;
        writeln!(
            out,
            "Size: {} bytes",
            format_with_commas(meta.len() as i64)
        )?;
        return Ok(());
    }

    Err(InsightsError::Configuration(format!(
        "unsupported file type for describe-file: {}",
        path.display()
    )))
}

fn read_logbuffer_trailer(file: &File, total_len: u64) -> Option<(i32, i32, i32, i32)> {
    if total_len < LOG_META_DATA_LENGTH as u64 {
        return None;
    }
    let mut trailer = vec![0u8; LOG_META_DATA_LENGTH];
    read_exact_at(file, &mut trailer, total_len - LOG_META_DATA_LENGTH as u64).ok()?;
    let read_i32 = |off: usize| -> i32 {
        i32::from_le_bytes(trailer[off..off + 4].try_into().expect("4 bytes"))
    };
    Some((
        read_i32(LOG_INITIAL_TERM_ID_OFFSET),
        read_i32(LOG_MTU_LENGTH_OFFSET),
        read_i32(LOG_TERM_LENGTH_OFFSET),
        read_i32(LOG_PAGE_SIZE_OFFSET),
    ))
}

fn cmd_log_buffers(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        if let ObservableSource::Driver { directory, .. } = src {
            writeln!(out, "Log buffers for {}", directory.display())?;
            let (_cnc, reader, _hb, _errs) = match open_cnc_counters(directory) {
                Ok(v) => v,
                Err(e) => {
                    writeln!(out, "  ! ERROR: {e}")?;
                    continue;
                }
            };
            let mut entries = Vec::new();
            reader.for_each(|id, type_id, _key_buf, label| {
                if type_id == DRIVER_PUBLISHER_POSITION_TYPE_ID
                    || type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID
                {
                    let val = reader.get_counter_value(id).unwrap_or(0);
                    entries.push((id, val, label.to_string()));
                }
            });
            for (id, val, label) in entries {
                writeln!(out, "  counterId={id} pos={val} {label}")?;
            }
            for sub_name in ["publications", "images"] {
                let sub_dir = directory.join(sub_name);
                if sub_dir.is_dir() {
                    if let Ok(entries) = fs::read_dir(&sub_dir) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            if let Some((init_term, _mtu, tlen, psize)) =
                                File::open(&path).ok().and_then(|f| read_logbuffer_trailer(&f, len))
                            {
                                writeln!(
                                    out,
                                    "  {sub_name}/{} ({} bytes, termLength={}, pageSize={}, initialTermId={init_term})",
                                    entry.file_name().to_string_lossy(),
                                    format_with_commas(len as i64),
                                    format_with_commas(tlen as i64),
                                    format_with_commas(psize as i64)
                                )?;
                            } else {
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
    }
    Ok(())
}

fn dir_size_recursive(dir: &Path) -> std::io::Result<u64> {
    let mut sum = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            sum = sum.saturating_add(dir_size_recursive(&entry.path())?);
        } else {
            sum = sum.saturating_add(meta.len());
        }
    }
    Ok(sum)
}

fn cmd_directory(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    for src in sources {
        let dir = source_dir(src);
        writeln!(out, "Directory: {}", dir.display())?;
        #[cfg(unix)]
        if let Some((avail, total)) = unix_statvfs(dir) {
            writeln!(
                out,
                "  Disk space: {} avail / {} total bytes",
                format_with_commas(avail as i64),
                format_with_commas(total as i64)
            )?;
        }
        match fs::read_dir(dir) {
            Ok(entries) => {
                let mut items: Vec<_> = entries.flatten().collect();
                items.sort_by_key(|e| e.file_name());
                let mut total_bytes = 0u64;
                for entry in items {
                    let path = entry.path();
                    let is_dir = path.is_dir();
                    let len = if is_dir {
                        dir_size_recursive(&path).unwrap_or(0)
                    } else {
                        entry.metadata().map(|m| m.len()).unwrap_or(0)
                    };
                    total_bytes = total_bytes.saturating_add(len);
                    let marker = if is_dir { "[DIR] " } else { "[FILE]" };
                    writeln!(
                        out,
                        "  {marker} {} ({} bytes)",
                        entry.file_name().to_string_lossy(),
                        format_with_commas(len as i64)
                    )?;
                }
                writeln!(
                    out,
                    "  Total directory bytes: {}",
                    format_with_commas(total_bytes as i64)
                )?;
            }
            Err(e) => {
                writeln!(out, "  ! ERROR reading directory: {e}")?;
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
            if let Err(e) = (|| -> Result<()> {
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
                let state_str = read_cluster_counter(
                    &reader,
                    CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID,
                    hdr.cluster_id,
                )
                .map(|v| ConsensusModuleState::from_i64(v).as_str())
                .unwrap_or("N/A");
                let role_str =
                    read_cluster_counter(&reader, CLUSTER_NODE_ROLE_TYPE_ID, hdr.cluster_id)
                        .map(|v| ClusterRole::from_i64(v).as_str())
                        .unwrap_or("N/A");
                let election_str =
                    read_cluster_counter(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, hdr.cluster_id)
                        .map(|v| ElectionState::from_i64(v).as_str())
                        .unwrap_or("N/A");
                let commit_pos =
                    read_cluster_counter(&reader, CLUSTER_COMMIT_POSITION_TYPE_ID, hdr.cluster_id)
                        .map(format_with_commas)
                        .unwrap_or_else(|| "N/A".to_string());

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
                writeln!(out, "Log position: {commit_pos}")?;
                Ok(())
            })() {
                writeln!(out, "! ERROR inspecting cluster {}: {e}", directory.display())?;
            }
        }
    }
    if !found {
        writeln!(out, "No cluster observable sources configured.")?;
    }
    Ok(())
}

fn write_error_entries(
    out: &mut dyn Write,
    entries: &[(i32, i64, i64, String)],
) -> Result<()> {
    let total_obs: usize = entries
        .iter()
        .map(|(c, _, _, _)| (*c).max(0) as usize)
        .fold(0usize, usize::saturating_add);
    let max_last_ts = entries.iter().map(|(_, _, l, _)| *l).max().unwrap_or(-1);
    writeln!(
        out,
        "  Summary: {} distinct entries, {} total observations, latest={}",
        entries.len(),
        total_obs,
        format_utc_timestamp(max_last_ts)
    )?;
    for (obs, first, last, msg) in entries {
        writeln!(
            out,
            "  [{obs} observations, {} .. {}]\n  {msg}",
            format_utc_timestamp(*first),
            format_utc_timestamp(*last)
        )?;
    }
    Ok(())
}

fn emit_mark_errors(
    out: &mut dyn Write,
    clean_components: &mut Vec<String>,
    comp: String,
    res: Result<ClusterMarkFileReader>,
) -> Result<()> {
    match res {
        Ok(mark) => {
            let errs = mark.read_errors(i64::MIN);
            if errs.is_empty() {
                clean_components.push(comp);
            } else {
                write_error_entries(out, &errs)?;
            }
        }
        Err(e) => writeln!(out, "  ! ERROR: {e}")?,
    }
    Ok(())
}

fn cmd_errors(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let mut clean_components: Vec<String> = Vec::new();
    for src in sources {
        match src {
            ObservableSource::Driver { directory, .. } => {
                let comp = format!("Media Driver ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                match open_cnc_counters(directory)
                    .and_then(|(cnc_file, reader, _hb, _errs)| {
                        cnc::error_log_slice(&cnc_file)
                            .map(|err_slice| (cnc_file, reader, err_slice))
                            .map_err(InsightsError::from)
                    }) {
                    Ok((cnc_file, reader, err_slice)) => {
                        let cnc_buf = unsafe { cnc_file.as_atomic_buffer() };
                        let err_buf = cnc_buf.sub_buffer(err_slice.offset(), err_slice.len());
                        let mut entries = Vec::new();
                        read_error_log(err_buf, i64::MIN, |obs, first, last, msg| {
                            entries.push((obs, first, last, msg.to_string()));
                        });
                        let driver_errors_counter =
                            find_system_counter(&reader, SYSTEM_COUNTER_ID_ERRORS).unwrap_or(0);
                        if entries.is_empty() && driver_errors_counter == 0 {
                            clean_components.push(comp);
                        } else if entries.is_empty() {
                            writeln!(
                                out,
                                "  No distinct error entries recorded (error counter={driver_errors_counter})"
                            )?;
                        } else {
                            write_error_entries(out, &entries)?;
                        }
                    }
                    Err(e) => {
                        writeln!(out, "  ! ERROR: {e}")?;
                    }
                }
            }
            ObservableSource::Archive { directory, .. } => {
                let comp = format!("Archive ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                match ArchiveMarkFileReader::open(directory) {
                    Ok(mark) => {
                        let mut entries = Vec::new();
                        mark.read_errors(i64::MIN, |obs, first, last, msg| {
                            entries.push((obs, first, last, msg.to_string()));
                        });
                        if entries.is_empty() {
                            clean_components.push(comp);
                        } else {
                            write_error_entries(out, &entries)?;
                        }
                    }
                    Err(e) => {
                        writeln!(out, "  ! ERROR: {e}")?;
                    }
                }
            }
            ObservableSource::Cluster { directory, .. } => {
                let comp = format!("Cluster ({})", directory.display());
                writeln!(out, "Error report for {comp}")?;
                emit_mark_errors(out, &mut clean_components, comp, find_consensus_mark(directory))?;

                let transition_path = directory.join(TRANSITION_MARK_FILE_NAME);
                if transition_path.exists() && directory.join(CLUSTER_MARK_FILE_NAME).exists() {
                    let tr_comp = format!("Transition Module ({})", directory.display());
                    writeln!(out, "Error report for {tr_comp}")?;
                    emit_mark_errors(
                        out,
                        &mut clean_components,
                        tr_comp,
                        ClusterMarkFileReader::open(&transition_path).map_err(InsightsError::from),
                    )?;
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
                        match ClusterMarkFileReader::open(&svc_path) {
                            Ok(svc_mark) => {
                                let svc_comp =
                                    format!("Clustered Service {}", svc_mark.header().service_id);
                                writeln!(out, "Error report for {svc_comp}")?;
                                emit_mark_errors(out, &mut clean_components, svc_comp, Ok(svc_mark))?;
                            }
                            Err(e) => {
                                writeln!(out, "  ! ERROR opening {}: {e}", svc_path.display())?;
                            }
                        }
                    }
                }
            }
        }
    }
    for comp in clean_components {
        writeln!(out, "No errors recorded for: {comp}")?;
    }
    Ok(())
}

fn is_pqc_suite_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    let has_classical = lower.contains("mode=classical")
        || lower.contains("kem=p-384")
        || lower.contains("sig=rsa");
    let has_pqc_kem =
        lower.contains("ml-kem") || lower.contains("mlkem") || lower.contains("cnsa2");
    let has_pqc_sig = lower.contains("sig=ml-dsa");
    !has_classical && has_pqc_kem && has_pqc_sig
}

fn cmd_crypto_inventory(sources: &[ObservableSource], out: &mut dyn Write) -> Result<()> {
    let report = collect_crypto_inventory(sources)?;
    let pqc_suites_ok = !report.active_suites.is_empty()
        && report.active_suites.iter().all(|s| is_pqc_suite_label(s));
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
        "  Legacy counter IDs (70..=79) seen: {:?}",
        report.legacy_counter_ids_seen
    )?;
    writeln!(out, "  PQC/CNSA 2.0 ready: {pqc_active}")?;
    Ok(())
}

fn find_consensus_mark(cluster_dir: &Path) -> Result<ClusterMarkFileReader> {
    let primary = cluster_dir.join(CLUSTER_MARK_FILE_NAME);
    if primary.exists() {
        return Ok(ClusterMarkFileReader::open(&primary)?);
    }
    let transition = cluster_dir.join(TRANSITION_MARK_FILE_NAME);
    if transition.exists() {
        return Ok(ClusterMarkFileReader::open(&transition)?);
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

#[cfg(test)]
mod tests {
    use super::is_pqc_suite_label;

    #[test]
    fn info_04_pqc_suite_label_requires_pqc_sig_and_kem() {
        assert!(is_pqc_suite_label(
            "ATS transports [mode=cnsa2, kem=ML-KEM-1024, sig=ML-DSA-87, aead=AES_256_GCM_SHA384]"
        ));
        assert!(is_pqc_suite_label(
            "ATS transports [mode=hybrid, kem=SecP384r1MLKEM1024, sig=ML-DSA-87, aead=AES_256_GCM_SHA384]"
        ));
        assert!(!is_pqc_suite_label(
            "ATS transports [mode=cnsa2, kem=ML-KEM-1024, sig=RSA, aead=AES_256_GCM_SHA384]"
        ));
        assert!(!is_pqc_suite_label(
            "ATS transports [mode=classical, kem=P-384, sig=ML-DSA-87, aead=AES_256_GCM_SHA384]"
        ));
    }
}
