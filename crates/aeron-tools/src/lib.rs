use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use agrona::buffer::BufferSlice;

use aeron_client::CncFile;
use aeron_common::channel_uri::default_aeron_dir;
use aeron_common::cnc::{
    client_liveness_timeout_ns, cnc_file_path, cnc_version_volatile, counters_meta_data_slice,
    counters_values_slice, error_log_slice, file_page_size, meta_data_slice, pid,
    read_loss_report_buffer, start_timestamp_ms, to_clients_slice, to_driver_slice,
};
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::counters::{
    DRIVER_PUBLISHER_LIMIT_TYPE_ID, DRIVER_PUBLISHER_POSITION_TYPE_ID,
    DRIVER_RECEIVER_HWM_TYPE_ID, DRIVER_RECEIVER_POSITION_TYPE_ID, DRIVER_SENDER_LIMIT_TYPE_ID,
    DRIVER_SENDER_POSITION_TYPE_ID, DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
};
use aeron_common::error::{AeronError, Result};
use aeron_common::mapped_file::MappedFile;

/// Parsed counter entry from `cnc.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterEntry {
    pub id: i32,
    pub type_id: i32,
    pub value: i64,
    pub label: String,
    pub registration_id: i64,
}

/// Parsed error record from `cnc.dat` distinct error log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEntry {
    pub observation_count: i32,
    pub first_timestamp_ms: i64,
    pub last_timestamp_ms: i64,
    pub message: String,
}

/// Parsed entry from `loss-report.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossEntryInfo {
    pub observation_count: i64,
    pub total_bytes_lost: i64,
    pub first_observation_ms: i64,
    pub last_observation_ms: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub channel: String,
    pub source: String,
}

/// Per-stream publisher/sender/subscriber backlog breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBacklog {
    pub session_id: i32,
    pub stream_id: i32,
    pub publisher_position: Option<i64>,
    pub publisher_limit: Option<i64>,
    pub sender_position: Option<i64>,
    pub sender_limit: Option<i64>,
    pub receiver_hwm: Option<i64>,
    pub receiver_position: Option<i64>,
    pub subscriber_positions: Vec<(i32, i64)>,
    pub sender_backlog: Option<i64>,
    pub subscriber_backlogs: Vec<(i32, i64)>,
}

/// Offset and byte size of one `cnc.dat` region via `agrona::buffer::BufferSlice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CncRegionInfo {
    pub name: &'static str,
    pub offset: usize,
    pub length: usize,
}

/// Full structural inspection report for `cnc.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CncLayoutReport {
    pub path: PathBuf,
    pub file_bytes: usize,
    pub cnc_version: i32,
    pub semantic_version: String,
    pub pid: i64,
    pub start_timestamp_ms: i64,
    pub client_liveness_timeout_ns: i64,
    pub file_page_size: i32,
    pub driver_heartbeat_ms: i64,
    pub allocated_counters: usize,
    pub distinct_errors: usize,
    pub regions: Vec<CncRegionInfo>,
}

/// Shared CLI options parsed for all `aeron-tools` inspection binaries.
#[derive(Debug, Clone)]
pub struct ToolCliOptions {
    pub aeron_dir: PathBuf,
    pub json: bool,
    pub type_filter: Option<i32>,
    pub counter_filter: Option<i32>,
    pub since_ms: i64,
    pub watch_ms: Option<u64>,
    pub count: Option<usize>,
    pub show_version: bool,
    pub show_help: bool,
}

impl Default for ToolCliOptions {
    fn default() -> Self {
        Self {
            aeron_dir: default_aeron_dir(),
            json: false,
            type_filter: None,
            counter_filter: None,
            since_ms: 0,
            watch_ms: None,
            count: None,
            show_version: false,
            show_help: false,
        }
    }
}

/// Parses common flags (`--dir`, `-Daeron.dir=`, `--json`, `--type`, `--counter`, `--since`, `--watch`, `--count`, `-v`/`--version`, `-h`/`--help`).
pub fn parse_tool_cli_args(args: &[String]) -> std::result::Result<ToolCliOptions, String> {
    let mut opts = ToolCliOptions::default();
    if let Ok(env_dir) = std::env::var("AERON_DIR") {
        if !env_dir.trim().is_empty() {
            opts.aeron_dir = PathBuf::from(env_dir);
        }
    }

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-v" | "--version" => opts.show_version = true,
            "-h" | "--help" => opts.show_help = true,
            "--json" => opts.json = true,
            "--dir" | "-d" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| "missing value for --dir".to_string())?;
                opts.aeron_dir = PathBuf::from(val);
            }
            "--type" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| "missing value for --type".to_string())?;
                opts.type_filter = Some(
                    val.parse::<i32>()
                        .map_err(|e| format!("invalid --type '{val}': {e}"))?,
                );
            }
            "--counter" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value for --counter".to_string())?;
                opts.counter_filter = Some(
                    val.parse::<i32>()
                        .map_err(|e| format!("invalid --counter '{val}': {e}"))?,
                );
            }
            "--since" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| "missing value for --since".to_string())?;
                opts.since_ms = val
                    .parse::<i64>()
                    .map_err(|e| format!("invalid --since '{val}': {e}"))?;
            }
            "--watch" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| "missing value for --watch".to_string())?;
                opts.watch_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --watch '{val}': {e}"))?,
                );
            }
            "--count" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| "missing value for --count".to_string())?;
                opts.count = Some(
                    val.parse::<usize>()
                        .map_err(|e| format!("invalid --count '{val}': {e}"))?,
                );
            }
            other if other.starts_with("-Daeron.dir=") => {
                opts.aeron_dir = PathBuf::from(&other["-Daeron.dir=".len()..]);
            }
            other if other.starts_with("--dir=") => {
                opts.aeron_dir = PathBuf::from(&other["--dir=".len()..]);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
        i += 1;
    }
    Ok(opts)
}

/// Reads all allocated counters from `cnc.dat` inside `aeron_dir`, optionally filtered by type and ID.
pub fn read_counters(
    aeron_dir: &Path,
    type_filter: Option<i32>,
    id_filter: Option<i32>,
) -> Result<Vec<CounterEntry>> {
    let cnc = CncFile::open(aeron_dir)?;
    let reader = cnc.counters_reader()?;
    let mut out = Vec::new();
    reader.for_each(|id, type_id, _key, label| {
        if type_filter.is_some_and(|t| t != type_id) {
            return;
        }
        if id_filter.is_some_and(|c| c != id) {
            return;
        }
        let value = reader.get_counter_value(id).unwrap_or(0);
        let registration_id = reader.get_counter_registration_id(id).unwrap_or(0);
        out.push(CounterEntry {
            id,
            type_id,
            value,
            label: label.to_string(),
            registration_id,
        });
    });
    Ok(out)
}

/// Reads error log entries observed strictly after or at `since_ms` from `cnc.dat`.
pub fn read_errors(aeron_dir: &Path, since_ms: i64) -> Result<Vec<ErrorEntry>> {
    let cnc = CncFile::open(aeron_dir)?;
    let mut out = Vec::new();
    cnc.read_errors(since_ms, |obs_count, first_ts, last_ts, msg| {
        out.push(ErrorEntry {
            observation_count: obs_count,
            first_timestamp_ms: first_ts,
            last_timestamp_ms: last_ts,
            message: msg.to_string(),
        });
    });
    Ok(out)
}

/// Reads loss records from `loss-report.dat` in `aeron_dir`. Returns empty if file does not exist.
pub fn read_loss_report(aeron_dir: &Path) -> Result<Vec<LossEntryInfo>> {
    let loss_path = aeron_dir.join("loss-report.dat");
    if !loss_path.exists() {
        return Ok(Vec::new());
    }
    let mapped = MappedFile::map_existing(&loss_path, true)?;
    let buf = unsafe { mapped.as_atomic_buffer() };
    let mut out = Vec::new();
    read_loss_report_buffer(
        buf,
        |obs_count, total_bytes, first_ts, last_ts, session_id, stream_id, channel, source| {
            out.push(LossEntryInfo {
                observation_count: obs_count,
                total_bytes_lost: total_bytes,
                first_observation_ms: first_ts,
                last_observation_ms: last_ts,
                session_id,
                stream_id,
                channel: channel.to_string(),
                source: source.to_string(),
            });
        },
    );
    Ok(out)
}

/// Computes publisher, sender, and subscriber backlogs grouped by `(session_id, stream_id)`.
pub fn compute_backlogs(aeron_dir: &Path) -> Result<Vec<StreamBacklog>> {
    let cnc = CncFile::open(aeron_dir)?;
    let reader = cnc.counters_reader()?;
    let mut map: BTreeMap<(i32, i32), StreamBacklog> = BTreeMap::new();

    reader.for_each(|id, type_id, key, _label| {
        if !matches!(
            type_id,
            DRIVER_PUBLISHER_POSITION_TYPE_ID
                | DRIVER_PUBLISHER_LIMIT_TYPE_ID
                | DRIVER_SENDER_POSITION_TYPE_ID
                | DRIVER_SENDER_LIMIT_TYPE_ID
                | DRIVER_RECEIVER_HWM_TYPE_ID
                | DRIVER_RECEIVER_POSITION_TYPE_ID
                | DRIVER_SUBSCRIPTION_POSITION_TYPE_ID
        ) || key.len() < 16
        {
            return;
        }
        let session_id = i32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let stream_id = i32::from_le_bytes([key[12], key[13], key[14], key[15]]);
        let value = reader.get_counter_value(id).unwrap_or(0);

        let entry = map
            .entry((session_id, stream_id))
            .or_insert_with(|| StreamBacklog {
                session_id,
                stream_id,
                publisher_position: None,
                publisher_limit: None,
                sender_position: None,
                sender_limit: None,
                receiver_hwm: None,
                receiver_position: None,
                subscriber_positions: Vec::new(),
                sender_backlog: None,
                subscriber_backlogs: Vec::new(),
            });

        match type_id {
            DRIVER_PUBLISHER_POSITION_TYPE_ID => entry.publisher_position = Some(value),
            DRIVER_PUBLISHER_LIMIT_TYPE_ID => entry.publisher_limit = Some(value),
            DRIVER_SENDER_POSITION_TYPE_ID => entry.sender_position = Some(value),
            DRIVER_SENDER_LIMIT_TYPE_ID => entry.sender_limit = Some(value),
            DRIVER_RECEIVER_HWM_TYPE_ID => entry.receiver_hwm = Some(value),
            DRIVER_RECEIVER_POSITION_TYPE_ID => entry.receiver_position = Some(value),
            DRIVER_SUBSCRIPTION_POSITION_TYPE_ID => entry.subscriber_positions.push((id, value)),
            _ => {}
        }
    });

    for entry in map.values_mut() {
        entry.sender_backlog = match (entry.publisher_position, entry.sender_position) {
            (Some(p), Some(s)) => Some(p.saturating_sub(s).max(0)),
            _ => None,
        };
        let high = entry
            .publisher_position
            .or(entry.receiver_hwm)
            .or(entry.sender_position);
        if let Some(hwm) = high {
            for &(sub_id, sub_pos) in &entry.subscriber_positions {
                entry
                    .subscriber_backlogs
                    .push((sub_id, hwm.saturating_sub(sub_pos).max(0)));
            }
        }
    }

    Ok(map.into_values().collect())
}

fn region_from_slice<B: agrona::buffer::AtomicBuffer>(
    name: &'static str,
    slice: &BufferSlice<B>,
) -> CncRegionInfo {
    CncRegionInfo {
        name,
        offset: slice.offset(),
        length: slice.len(),
    }
}

/// Inspects `cnc.dat` header metadata, `BufferSlice` section layout, counters, and error counts.
pub fn inspect_cnc(aeron_dir: &Path) -> Result<CncLayoutReport> {
    let path = cnc_file_path(aeron_dir);
    let mapped = MappedFile::map_existing(&path, true)?;
    let buf: AtomicBuffer = unsafe { mapped.as_atomic_buffer() };
    if buf.len() < aeron_common::cnc::META_DATA_LENGTH {
        return Err(AeronError::IllegalState(
            "cnc.dat truncated or version is 0".into(),
        ));
    }
    let cnc_ver = cnc_version_volatile(buf);
    if cnc_ver == 0 {
        return Err(AeronError::IllegalState(
            "cnc.dat truncated or version is 0".into(),
        ));
    }

    let meta_slice = meta_data_slice(&mapped)?;
    let to_driver = to_driver_slice(&mapped)?;
    let to_clients = to_clients_slice(&mapped)?;
    let counters_meta = counters_meta_data_slice(&mapped)?;
    let counters_vals = counters_values_slice(&mapped)?;
    let err_log = error_log_slice(&mapped)?;

    let meta_buf = buf.sub_buffer(meta_slice.offset(), meta_slice.len());
    let major = (cnc_ver >> 16) & 0xFF;
    let minor = (cnc_ver >> 8) & 0xFF;
    let patch = cnc_ver & 0xFF;

    let rb = ManyToOneRingBuffer::new(buf.sub_buffer(to_driver.offset(), to_driver.len()))?;
    let driver_hb = rb.consumer_heartbeat_time_value();

    let counters_reader = aeron_common::concurrent::CountersReader::with_owner(
        buf.sub_buffer(counters_meta.offset(), counters_meta.len()),
        buf.sub_buffer(counters_vals.offset(), counters_vals.len()),
        mapped.inner_arc(),
    )?;
    let mut allocated_counters = 0usize;
    counters_reader.for_each(|_, _, _, _| allocated_counters += 1);

    let mut distinct_errors = 0usize;
    aeron_common::concurrent::error_log::read_error_log(
        buf.sub_buffer(err_log.offset(), err_log.len()),
        0,
        |_, _, _, _| distinct_errors += 1,
    );

    Ok(CncLayoutReport {
        path,
        file_bytes: buf.len(),
        cnc_version: cnc_ver,
        semantic_version: format!("{major}.{minor}.{patch}"),
        pid: pid(meta_buf),
        start_timestamp_ms: start_timestamp_ms(meta_buf),
        client_liveness_timeout_ns: client_liveness_timeout_ns(meta_buf),
        file_page_size: file_page_size(meta_buf),
        driver_heartbeat_ms: driver_hb,
        allocated_counters,
        distinct_errors,
        regions: vec![
            region_from_slice("meta_data", &meta_slice),
            region_from_slice("to_driver", &to_driver),
            region_from_slice("to_clients", &to_clients),
            region_from_slice("counters_metadata", &counters_meta),
            region_from_slice("counters_values", &counters_vals),
            region_from_slice("error_log", &err_log),
        ],
    })
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn format_counters_json(entries: &[CounterEntry]) -> String {
    let mut out = String::from("[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":{},\"type_id\":{},\"value\":{},\"registration_id\":{},\"label\":",
            e.id, e.type_id, e.value, e.registration_id
        );
        push_json_str(&mut out, &e.label);
        out.push('}');
    }
    out.push(']');
    out
}

pub fn format_errors_json(entries: &[ErrorEntry]) -> String {
    let mut out = String::from("[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"count\":{},\"first_ms\":{},\"last_ms\":{},\"message\":",
            e.observation_count, e.first_timestamp_ms, e.last_timestamp_ms
        );
        push_json_str(&mut out, &e.message);
        out.push('}');
    }
    out.push(']');
    out
}

pub fn format_loss_json(entries: &[LossEntryInfo]) -> String {
    let mut out = String::from("[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"count\":{},\"total_bytes_lost\":{},\"first_ms\":{},\"last_ms\":{},\"session_id\":{},\"stream_id\":{},\"channel\":",
            e.observation_count,
            e.total_bytes_lost,
            e.first_observation_ms,
            e.last_observation_ms,
            e.session_id,
            e.stream_id
        );
        push_json_str(&mut out, &e.channel);
        out.push_str(",\"source\":");
        push_json_str(&mut out, &e.source);
        out.push('}');
    }
    out.push(']');
    out
}

pub fn format_backlogs_json(entries: &[StreamBacklog]) -> String {
    let mut out = String::from("[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"session_id\":{},\"stream_id\":{},\"publisher_position\":{},\"sender_position\":{},\"sender_backlog\":{},\"receiver_hwm\":{},\"subscriber_backlogs\":[",
            e.session_id,
            e.stream_id,
            opt_i64_json(e.publisher_position),
            opt_i64_json(e.sender_position),
            opt_i64_json(e.sender_backlog),
            opt_i64_json(e.receiver_hwm)
        );
        for (j, (cid, bl)) in e.subscriber_backlogs.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"counter_id\":{cid},\"backlog\":{bl}}}");
        }
        out.push_str("]}");
    }
    out.push(']');
    out
}

pub fn format_cnc_json(r: &CncLayoutReport) -> String {
    let mut out = String::from("{");
    out.push_str("\"path\":");
    push_json_str(&mut out, &r.path.to_string_lossy());
    let _ = write!(
        out,
        ",\"file_bytes\":{},\"cnc_version\":{},\"semantic_version\":",
        r.file_bytes, r.cnc_version
    );
    push_json_str(&mut out, &r.semantic_version);
    let _ = write!(
        out,
        ",\"pid\":{},\"start_timestamp_ms\":{},\"client_liveness_timeout_ns\":{},\"file_page_size\":{},\"driver_heartbeat_ms\":{},\"allocated_counters\":{},\"distinct_errors\":{},\"regions\":[",
        r.pid,
        r.start_timestamp_ms,
        r.client_liveness_timeout_ns,
        r.file_page_size,
        r.driver_heartbeat_ms,
        r.allocated_counters,
        r.distinct_errors
    );
    for (i, reg) in r.regions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"offset\":{},\"length\":{}}}",
            reg.name, reg.offset, reg.length
        );
    }
    out.push_str("]}");
    out
}

fn opt_i64_json(v: Option<i64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}
