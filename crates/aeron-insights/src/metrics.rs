use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aeron_archive::ArchiveMarkFileReader;
use aeron_cluster::{
    ClusterMarkFileReader, RecordingLog, CLUSTER_MARK_FILE_NAME, CONSENSUS_MODULE_SERVICE_ID,
    ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_STANDBY_SNAPSHOT, TRANSITION_MARK_FILE_NAME,
};
use aeron_common::cnc::{
    cnc_file_path, cnc_version_volatile, counters_meta_data_slice, counters_values_slice,
    error_log_slice, is_cnc_file_length_sufficient, to_driver_slice, META_DATA_LENGTH,
};
use aeron_common::concurrent::counters::CountersReader;
use aeron_common::concurrent::error_log::read_error_log;
use aeron_common::concurrent::ManyToOneRingBuffer;
use aeron_common::counters::*;
use aeron_common::MappedFile;

use crate::custom_counters::CustomCounterDef;
use crate::observable::{log_msg, LogLevel, ObservableSource, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricType {
    Counter,
    Gauge,
}

impl MetricType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MetricSample {
    pub labels: BTreeMap<&'static str, String>,
    pub value: f64,
}

#[derive(Debug, Clone)]
pub struct MetricFamily {
    pub name: String,
    pub help: String,
    pub metric_type: MetricType,
    pub samples: Vec<MetricSample>,
}

/// Summary of active cryptographic/ATS instrumentation discovered via CnC counters (NSA CSA PP-26-4956 Action #1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoInventoryReport {
    pub ats_transports: i64,
    pub ats_discards_non_ats: i64,
    pub ats_bytes_encrypted: i64,
    pub ats_bytes_decrypted: i64,
    pub ats_aead_errors: i64,
    pub ats_rsa_key_unknown: i64,
    pub ats_ec_key_sig_errors: i64,
    pub ats_rekeyings: i64,
    pub ats_rekeying_rsa_key_mismatch: i64,
    pub ats_dropped_sm: i64,
    pub legacy_counter_ids_seen: Vec<i32>,
    pub active_suites: Vec<String>,
}

struct MetricsBuilder {
    families: BTreeMap<String, MetricFamily>,
}

const SENDER_BPE_HELP: &str =
    "Backpressure events observed by the media driver sender (aggregate when unlabeled, or per Aeron stream).";

#[inline]
pub(crate) fn key_i32_le(key: &[u8], off: usize) -> Option<i32> {
    let bytes: [u8; 4] = key.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

#[inline]
pub(crate) fn key_i64_le(key: &[u8], off: usize) -> Option<i64> {
    let bytes: [u8; 8] = key.get(off..off + 8)?.try_into().ok()?;
    Some(i64::from_le_bytes(bytes))
}

impl MetricsBuilder {
    fn new() -> Self {
        Self {
            families: BTreeMap::new(),
        }
    }

    fn record(
        &mut self,
        name: &str,
        help: &str,
        metric_type: MetricType,
        labels: BTreeMap<&'static str, String>,
        value: f64,
    ) {
        let entry = self
            .families
            .entry(name.to_string())
            .or_insert_with(|| MetricFamily {
                name: name.to_string(),
                help: help.to_string(),
                metric_type,
                samples: Vec::new(),
            });
        if let Some(existing) = entry.samples.iter_mut().find(|s| s.labels == labels) {
            existing.value = value;
        } else {
            entry.samples.push(MetricSample { labels, value });
        }
    }

    fn finish(self) -> Vec<MetricFamily> {
        self.families.into_values().collect()
    }
}

fn record_scrape_error(
    b: &mut MetricsBuilder,
    scrape_errors: &mut BTreeMap<&'static str, u64>,
    source_kind: &'static str,
    dir: &Path,
    err: &dyn std::fmt::Display,
) {
    log_msg(
        LogLevel::Warn,
        &format!("scrape error on {source_kind} source {}: {err}", dir.display()),
    );
    let count = scrape_errors.entry(source_kind).or_insert(0);
    *count += 1;
    let mut l = BTreeMap::new();
    l.insert("source", source_kind.to_string());
    b.record(
        "insights_source_scrape_errors_total",
        "Total source open or parse errors encountered while scraping metrics.",
        MetricType::Counter,
        l,
        *count as f64,
    );
}

pub fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn collect_metrics(
    sources: &[ObservableSource],
    custom_counters: &[CustomCounterDef],
) -> Result<Vec<MetricFamily>> {
    collect_metrics_at(sources, custom_counters, now_epoch_seconds())
}

struct CachedCnc {
    _mapped: MappedFile,
    reader: CountersReader,
    heartbeat_ms: Option<i64>,
    error_count: usize,
    custom_emitted: bool,
}

fn get_or_open_cnc<'a>(
    cache: &'a mut HashMap<PathBuf, std::result::Result<CachedCnc, String>>,
    aeron_dir: &Path,
) -> std::result::Result<&'a mut CachedCnc, String> {
    let key = std::fs::canonicalize(aeron_dir).unwrap_or_else(|_| aeron_dir.to_path_buf());
    let entry = cache.entry(key).or_insert_with(|| {
        open_cnc_counters(aeron_dir)
            .map(|(mapped, reader, heartbeat_ms, error_count)| CachedCnc {
                _mapped: mapped,
                reader,
                heartbeat_ms,
                error_count,
                custom_emitted: false,
            })
            .map_err(|e| e.to_string())
    });
    match entry {
        Ok(c) => Ok(c),
        Err(e) => Err(e.clone()),
    }
}

fn emit_custom_counters_once(
    b: &mut MetricsBuilder,
    cached: &mut CachedCnc,
    custom_by_type: &HashMap<i32, &CustomCounterDef>,
) {
    if cached.custom_emitted || custom_by_type.is_empty() {
        return;
    }
    cached.custom_emitted = true;
    let mut best_by_type: BTreeMap<i32, (i32, &CustomCounterDef, i64)> = BTreeMap::new();
    let mut counts_by_type: HashMap<i32, usize> = HashMap::new();
    cached.reader.for_each(|id, type_id, _key, _label| {
        if let Some(&custom) = custom_by_type.get(&type_id) {
            *counts_by_type.entry(type_id).or_insert(0) += 1;
            let value = cached.reader.get_counter_value(id).unwrap_or(0);
            best_by_type
                .entry(type_id)
                .and_modify(|cur| {
                    if id < cur.0 {
                        *cur = (id, custom, value);
                    }
                })
                .or_insert((id, custom, value));
        }
    });
    for (type_id, (_lowest_id, custom, value)) in best_by_type {
        let count = counts_by_type.get(&type_id).copied().unwrap_or(1);
        if count > 1 {
            log_msg(
                LogLevel::Warn,
                &format!(
                    "multiple ({count}) counter instances found for custom typeId={type_id}; emitting lowest counterId sample unlabeled"
                ),
            );
        }
        let mt = match custom.kind {
            crate::custom_counters::CustomCounterKind::Counter => MetricType::Counter,
            crate::custom_counters::CustomCounterKind::Gauge => MetricType::Gauge,
        };
        b.record(
            &custom.prometheus_name,
            &custom.help,
            mt,
            BTreeMap::new(),
            value as f64,
        );
    }
}

pub fn collect_metrics_at(
    sources: &[ObservableSource],
    custom_counters: &[CustomCounterDef],
    collection_time_secs: f64,
) -> Result<Vec<MetricFamily>> {
    let mut b = MetricsBuilder::new();
    b.record(
        "insights_timestamp_seconds",
        "Time at which metrics were collected in epoch seconds.",
        MetricType::Gauge,
        BTreeMap::new(),
        collection_time_secs,
    );

    let now_ms = (collection_time_secs * 1000.0) as i64;
    let custom_by_type: HashMap<i32, &CustomCounterDef> =
        custom_counters.iter().map(|c| (c.type_id, c)).collect();
    let mut cnc_cache: HashMap<PathBuf, std::result::Result<CachedCnc, String>> = HashMap::new();
    let mut scrape_errors: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut seen_sources: HashSet<(u8, PathBuf)> = HashSet::new();

    for src in sources {
        match src {
            ObservableSource::Driver { directory, .. } => {
                let canon = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.clone());
                if !seen_sources.insert((0, canon)) {
                    continue;
                }
                collect_driver_metrics(
                    &mut b,
                    directory,
                    now_ms,
                    &custom_by_type,
                    &mut cnc_cache,
                    &mut scrape_errors,
                )?;
            }
            ObservableSource::Archive { id, directory, .. } => {
                let canon = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.clone());
                if !seen_sources.insert((1, canon)) {
                    continue;
                }
                collect_archive_metrics(
                    &mut b,
                    *id,
                    directory,
                    &custom_by_type,
                    &mut cnc_cache,
                    &mut scrape_errors,
                )?;
            }
            ObservableSource::Cluster {
                id,
                archive_id,
                directory,
                ..
            } => {
                let canon = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.clone());
                if !seen_sources.insert((2, canon)) {
                    continue;
                }
                if let Some(aid) = archive_id {
                    log_msg(
                        LogLevel::Debug,
                        &format!(
                            "cluster source {} specifies informational archiveId={aid}",
                            directory.display()
                        ),
                    );
                }
                collect_cluster_metrics(
                    &mut b,
                    *id,
                    directory,
                    now_ms,
                    &custom_by_type,
                    &mut cnc_cache,
                    &mut scrape_errors,
                )?;
            }
        }
    }

    Ok(b.finish())
}

pub fn open_cnc_counters(aeron_dir: &Path) -> Result<(MappedFile, CountersReader, Option<i64>, usize)> {
    let path = cnc_file_path(aeron_dir);
    let mapped = MappedFile::map_existing(&path, true)?;
    let cnc = unsafe { mapped.as_atomic_buffer() };
    if cnc.len() < META_DATA_LENGTH || cnc_version_volatile(cnc) == 0 || !is_cnc_file_length_sufficient(cnc) {
        return Err(crate::observable::InsightsError::Configuration(format!(
            "invalid cnc.dat at {}",
            path.display()
        )));
    }
    let meta_slice = counters_meta_data_slice(&mapped)?;
    let vals_slice = counters_values_slice(&mapped)?;
    let to_driver_slice_v = to_driver_slice(&mapped)?;
    let err_slice = error_log_slice(&mapped)?;

    let meta = cnc.sub_buffer(meta_slice.offset(), meta_slice.len());
    let vals = cnc.sub_buffer(vals_slice.offset(), vals_slice.len());
    let reader = CountersReader::with_owner(meta, vals, mapped.inner_arc())?;

    let to_driver_buf = cnc.sub_buffer(to_driver_slice_v.offset(), to_driver_slice_v.len());
    let heartbeat_ms = ManyToOneRingBuffer::new(to_driver_buf)
        .ok()
        .map(|rb| rb.consumer_heartbeat_time_value());

    let mut error_count = 0usize;
    let err_buf = cnc.sub_buffer(err_slice.offset(), err_slice.len());
    read_error_log(err_buf, i64::MIN, |count, _, _, _| {
        error_count = error_count.saturating_add(count.max(0) as usize);
    });

    Ok((mapped, reader, heartbeat_ms, error_count))
}

fn collect_driver_metrics(
    b: &mut MetricsBuilder,
    aeron_dir: &Path,
    now_ms: i64,
    custom_by_type: &HashMap<i32, &CustomCounterDef>,
    cnc_cache: &mut HashMap<PathBuf, std::result::Result<CachedCnc, String>>,
    scrape_errors: &mut BTreeMap<&'static str, u64>,
) -> Result<()> {
    let cached = match get_or_open_cnc(cnc_cache, aeron_dir) {
        Ok(c) => c,
        Err(err) => {
            record_scrape_error(b, scrape_errors, "driver", aeron_dir, &err);
            return Ok(());
        }
    };
    let heartbeat_ms = cached.heartbeat_ms;
    let total_error_obs = cached.error_count;

    if let Some(hb_ms) = heartbeat_ms.filter(|&v| v > 0) {
        let age_s = (now_ms.saturating_sub(hb_ms).max(0) as f64) / 1000.0;
        b.record(
            "driver_heartbeat_age_seconds",
            "How long it has been since the last media driver heartbeat.",
            MetricType::Gauge,
            BTreeMap::new(),
            age_s,
        );
    }

    b.record(
        "driver_errors_total",
        "Total error observations recorded in the media driver distinct error log.",
        MetricType::Counter,
        BTreeMap::new(),
        total_error_obs as f64,
    );

    emit_custom_counters_once(b, cached, custom_by_type);

    let reader = &cached.reader;
    let mut sender_bpe_by_stream: BTreeMap<i32, i64> = BTreeMap::new();
    reader.for_each(|id, type_id, key_buf, _label| {
        if custom_by_type.contains_key(&type_id) {
            return;
        }
        let value = reader.get_counter_value(id).unwrap_or(0);
        if type_id == DRIVER_SYSTEM_COUNTER_TYPE_ID {
            if let Some(sys_id) = key_i32_le(key_buf, 0) {
                record_system_counter(b, sys_id, value);
            }
        } else if type_id == DRIVER_SENDER_BPE_TYPE_ID {
            // Key layout (encode_stream_position_key): registration_id(8), session_id(4), stream_id(4).
            // Per-stream sums reset if a publisher closes and is re-registered; unlabeled sender BPE stays monotonic.
            if let Some(stream_id) = key_i32_le(key_buf, 12) {
                let entry = sender_bpe_by_stream.entry(stream_id).or_insert(0);
                *entry = entry.saturating_add(value);
            }
        }
    });
    for (stream_id, total_bpe) in sender_bpe_by_stream {
        let mut labels = BTreeMap::new();
        labels.insert("streamId", stream_id.to_string());
        b.record(
            "driver_sender_bpe_total",
            SENDER_BPE_HELP,
            MetricType::Counter,
            labels,
            total_bpe as f64,
        );
    }

    Ok(())
}

fn record_system_counter(b: &mut MetricsBuilder, sys_id: i32, value: i64) {
    let empty = BTreeMap::new();
    match sys_id {
        SYSTEM_COUNTER_ID_BYTES_SENT => b.record(
            "driver_bytes_sent_total",
            "Total bytes sent by media driver sender.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_BYTES_RECEIVED => b.record(
            "driver_bytes_received_total",
            "Total bytes received by media driver receiver.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT => b.record(
            "driver_nak_messages_sent_total",
            "Total NAK messages sent after detecting packet loss.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED => b.record(
            "driver_nak_messages_received_total",
            "Total NAK messages received requesting retransmissions.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_LOSS_GAP_FILLS => b.record(
            "driver_loss_gap_fills_total",
            "Total loss gaps filled when reliable transmission is disabled.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_RETRANSMITS_SENT => b.record(
            "driver_retransmits_sent_total",
            "Total packet retransmissions sent in response to NAKs.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS => b.record(
            "driver_sender_bpe_total",
            SENDER_BPE_HELP,
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_INVALID_PACKETS => b.record(
            "driver_invalid_packets_total",
            "Total unparseable or malformed UDP frames received.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_SHORT_SENDS => b.record(
            "driver_short_sends_total",
            "Total socket send attempts shorter than packet length.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_FREE_FAILS => b.record(
            "driver_free_fails_total",
            "Total failures freeing unused log buffers or resources.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS => b.record(
            "driver_unblocked_publications_total",
            "Total uncommitted publication claims unblocked.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS => b.record(
            "driver_unblocked_commands_total",
            "Total uncommitted client-to-driver ring buffer commands unblocked.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_CLIENT_TIMEOUTS => b.record(
            "driver_client_timeouts_total",
            "Total Aeron clients timed out for missing liveness heartbeats.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_ERROR_FRAMES_SENT => b.record(
            "driver_error_frames_sent_total",
            "Total protocol error frames sent to peers.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED => b.record(
            "driver_error_frames_received_total",
            "Total protocol error frames received from peers.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS => b.record(
            "driver_flow_control_over_runs_total",
            "Total packets arriving beyond the flow-control window.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME => {
            let mut l = BTreeMap::new();
            l.insert("agent", "conductor".to_string());
            b.record(
                "driver_max_cycle_time_seconds",
                "Worst observed media driver agent duty cycle time in seconds.",
                MetricType::Gauge,
                l,
                (value as f64) / 1e9,
            );
        }
        SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED => {
            let mut l = BTreeMap::new();
            l.insert("agent", "conductor".to_string());
            b.record(
                "driver_cycle_time_threshold_exceeded_total",
                "Count of media driver agent duty cycles exceeding slow threshold.",
                MetricType::Counter,
                l,
                value as f64,
            );
        }
        SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME => {
            let mut l = BTreeMap::new();
            l.insert("agent", "sender".to_string());
            b.record(
                "driver_max_cycle_time_seconds",
                "Worst observed media driver agent duty cycle time in seconds.",
                MetricType::Gauge,
                l,
                (value as f64) / 1e9,
            );
        }
        SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED => {
            let mut l = BTreeMap::new();
            l.insert("agent", "sender".to_string());
            b.record(
                "driver_cycle_time_threshold_exceeded_total",
                "Count of media driver agent duty cycles exceeding slow threshold.",
                MetricType::Counter,
                l,
                value as f64,
            );
        }
        SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME => {
            let mut l = BTreeMap::new();
            l.insert("agent", "receiver".to_string());
            b.record(
                "driver_max_cycle_time_seconds",
                "Worst observed media driver agent duty cycle time in seconds.",
                MetricType::Gauge,
                l,
                (value as f64) / 1e9,
            );
        }
        SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED => {
            let mut l = BTreeMap::new();
            l.insert("agent", "receiver".to_string());
            b.record(
                "driver_cycle_time_threshold_exceeded_total",
                "Count of media driver agent duty cycles exceeding slow threshold.",
                MetricType::Counter,
                l,
                value as f64,
            );
        }
        SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME => b.record(
            "driver_name_resolver_max_time_seconds",
            "Worst observed driver name resolution duration in seconds.",
            MetricType::Gauge,
            empty,
            (value as f64) / 1e9,
        ),
        SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED => b.record(
            "driver_name_resolver_time_threshold_exceeded_total",
            "Count of driver name resolution calls exceeding slow threshold.",
            MetricType::Counter,
            empty,
            value as f64,
        ),
        _ => {}
    }
}

fn collect_archive_metrics(
    b: &mut MetricsBuilder,
    archive_id_hint: i64,
    archive_dir: &Path,
    custom_by_type: &HashMap<i32, &CustomCounterDef>,
    cnc_cache: &mut HashMap<PathBuf, std::result::Result<CachedCnc, String>>,
    scrape_errors: &mut BTreeMap<&'static str, u64>,
) -> Result<()> {
    let mark = match ArchiveMarkFileReader::open(archive_dir) {
        Ok(m) => m,
        Err(err) => {
            record_scrape_error(b, scrape_errors, "archive", archive_dir, &err);
            return Ok(());
        }
    };
    let archive_id = if mark.header().archive_id >= 0 {
        mark.header().archive_id
    } else {
        archive_id_hint
    };
    let aeron_dir = Path::new(&mark.header().aeron_directory);
    let mut error_obs = 0usize;
    mark.read_errors(i64::MIN, |count, _, _, _| {
        error_obs = error_obs.saturating_add(count.max(0) as usize);
    });

    let mut arch_labels = BTreeMap::new();
    arch_labels.insert("archiveId", archive_id.to_string());
    b.record(
        "archive_errors_total",
        "Total error observations recorded in the archive mark file distinct error log.",
        MetricType::Counter,
        arch_labels,
        error_obs as f64,
    );

    let cached = match get_or_open_cnc(cnc_cache, aeron_dir) {
        Ok(c) => c,
        Err(err) => {
            record_scrape_error(b, scrape_errors, "archive", aeron_dir, &err);
            return Ok(());
        }
    };
    emit_custom_counters_once(b, cached, custom_by_type);
    let reader = &cached.reader;

    reader.for_each(|id, type_id, key_buf, label| {
        if custom_by_type.contains_key(&type_id) {
            return; // Already emitted in driver pass cleanly without duplicates.
        }
        if key_i64_le(key_buf, 0) != Some(archive_id) {
            return;
        }
        let value = reader.get_counter_value(id).unwrap_or(0);
        let mut base = BTreeMap::new();
        base.insert("archiveId", archive_id.to_string());

        match type_id {
            ARCHIVE_CONTROL_SESSIONS_TYPE_ID => b.record(
                "archive_control_sessions",
                "Active archive control connections.",
                MetricType::Gauge,
                base,
                value as f64,
            ),
            ARCHIVE_RECORDING_SESSION_COUNT_TYPE_ID => b.record(
                "archive_recording_sessions",
                "Active archive recording sessions.",
                MetricType::Gauge,
                base,
                value as f64,
            ),
            ARCHIVE_MAX_CYCLE_TIME_TYPE_ID => {
                let mut l = base;
                let agent = infer_archive_agent(label);
                l.insert("agent", agent.to_string());
                b.record(
                    "archive_max_cycle_time_seconds",
                    "Worst observed archive agent duty cycle duration in seconds.",
                    MetricType::Gauge,
                    l,
                    (value as f64) / 1e9,
                );
            }
            ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID => {
                let mut l = base;
                let agent = infer_archive_agent(label);
                l.insert("agent", agent.to_string());
                b.record(
                    "archive_cycle_time_threshold_exceeded_total",
                    "Count of archive agent duty cycles exceeding threshold.",
                    MetricType::Counter,
                    l,
                    value as f64,
                );
            }
            ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID => b.record(
                "archive_recorder_max_write_time_seconds",
                "Worst observed archive recorder segment write time in seconds.",
                MetricType::Gauge,
                base,
                (value as f64) / 1e9,
            ),
            ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID => b.record(
                "archive_replayer_max_read_time_seconds",
                "Worst observed archive replayer segment read time in seconds.",
                MetricType::Gauge,
                base,
                (value as f64) / 1e9,
            ),
            _ => {}
        }
    });

    Ok(())
}

pub(crate) fn infer_archive_agent(label: &str) -> &'static str {
    let lower = label.to_ascii_lowercase();
    if lower.contains("archive-recorder") || lower.contains("archive recorder") {
        "archive-recorder"
    } else if lower.contains("archive-replayer") || lower.contains("archive replayer") {
        "archive-replayer"
    } else {
        "archive-conductor"
    }
}

fn collect_cluster_metrics(
    b: &mut MetricsBuilder,
    cluster_id_hint: i32,
    cluster_dir: &Path,
    now_ms: i64,
    custom_by_type: &HashMap<i32, &CustomCounterDef>,
    cnc_cache: &mut HashMap<PathBuf, std::result::Result<CachedCnc, String>>,
    scrape_errors: &mut BTreeMap<&'static str, u64>,
) -> Result<()> {
    let mut cluster_id = cluster_id_hint;
    let mut aeron_dir_opt = None;

    let cm_mark_path = if cluster_dir.join(CLUSTER_MARK_FILE_NAME).exists() {
        cluster_dir.join(CLUSTER_MARK_FILE_NAME)
    } else {
        cluster_dir.join(TRANSITION_MARK_FILE_NAME)
    };
    if cm_mark_path.exists() {
        match ClusterMarkFileReader::open(&cm_mark_path) {
            Ok(mark) => {
                if mark.header().cluster_id >= 0 {
                    cluster_id = mark.header().cluster_id;
                }
                aeron_dir_opt = Some(PathBuf::from(&mark.header().aeron_directory));
                let act_ms = mark.activity_timestamp();
                if act_ms > 0 {
                    let mut l = BTreeMap::new();
                    l.insert("clusterId", cluster_id.to_string());
                    b.record(
                        "cluster_activity_age_seconds",
                        "Age of cluster activity timestamp refresh in seconds.",
                        MetricType::Gauge,
                        l,
                        (now_ms.saturating_sub(act_ms).max(0) as f64) / 1000.0,
                    );
                }

                let err_count: usize = mark
                    .read_errors(i64::MIN)
                    .into_iter()
                    .map(|(c, _, _, _)| c.max(0) as usize)
                    .fold(0usize, usize::saturating_add);
                let mut l = BTreeMap::new();
                l.insert("clusterId", cluster_id.to_string());
                b.record(
                    "cluster_errors_total",
                    "Total error observations recorded in the cluster mark file distinct error log.",
                    MetricType::Counter,
                    l,
                    err_count as f64,
                );
            }
            Err(err) => {
                record_scrape_error(b, scrape_errors, "cluster", &cm_mark_path, &err);
            }
        }
    } else {
        record_scrape_error(
            b,
            scrape_errors,
            "cluster",
            cluster_dir,
            &"neither cluster-mark.dat nor transition-mark.dat found",
        );
    }

    // Collect per-service mark file error counts (`cluster-mark-service-<id>.dat`).
    match std::fs::read_dir(cluster_dir) {
        Ok(rd) => {
            let mut paths: Vec<_> = rd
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
            paths.sort();

            for path in paths {
                match ClusterMarkFileReader::open(&path) {
                    Ok(svc_mark) => {
                        let svc_err_sum: usize = svc_mark
                            .read_errors(i64::MIN)
                            .into_iter()
                            .map(|(c, _, _, _)| c.max(0) as usize)
                            .fold(0usize, usize::saturating_add);
                        let mut l = BTreeMap::new();
                        l.insert("clusterId", cluster_id.to_string());
                        l.insert("serviceId", svc_mark.header().service_id.to_string());
                        b.record(
                            "cluster_service_errors_total",
                            "Total error observations recorded in clustered service mark file distinct error logs.",
                            MetricType::Counter,
                            l,
                            svc_err_sum as f64,
                        );
                    }
                    Err(err) => {
                        record_scrape_error(b, scrape_errors, "cluster", &path, &err);
                    }
                }
            }
        }
        Err(err) => {
            record_scrape_error(b, scrape_errors, "cluster", cluster_dir, &err);
        }
    }

    // Read valid snapshots from RecordingLog (spec §5.2 & §10: drops on any member invalidation).
    if cluster_dir.join("recording.log").exists() {
        match RecordingLog::open_read_only(cluster_dir) {
            Ok(rlog) => {
                struct SnapGroup {
                    cm_ts: Option<i64>,
                    has_invalid_service: bool,
                }
                let mut groups: HashMap<(i64, i64, i32), SnapGroup> = HashMap::new();
                for e in rlog.entries() {
                    if e.entry_type != ENTRY_TYPE_SNAPSHOT
                        && e.entry_type != ENTRY_TYPE_STANDBY_SNAPSHOT
                    {
                        continue;
                    }
                    let grp = groups
                        .entry((e.leadership_term_id, e.log_position, e.entry_type))
                        .or_insert(SnapGroup {
                            cm_ts: None,
                            has_invalid_service: false,
                        });
                    if e.is_valid {
                        if e.service_id == CONSENSUS_MODULE_SERVICE_ID {
                            grp.cm_ts = Some(e.timestamp);
                        }
                    } else if e.service_id >= 0 {
                        grp.has_invalid_service = true;
                    }
                }
                let valid_timestamps: Vec<i64> = groups
                    .into_values()
                    .filter(|g| !g.has_invalid_service)
                    .filter_map(|g| g.cm_ts)
                    .collect();
                let mut l1 = BTreeMap::new();
                l1.insert("clusterId", cluster_id.to_string());
                b.record(
                    "cluster_valid_snapshots",
                    "Count of currently valid consensus module snapshot sets in recording.log.",
                    MetricType::Gauge,
                    l1,
                    valid_timestamps.len() as f64,
                );
                if let Some(latest_ts_ms) = valid_timestamps.into_iter().max() {
                    let mut l2 = BTreeMap::new();
                    l2.insert("clusterId", cluster_id.to_string());
                    b.record(
                        "cluster_last_snapshot_timestamp_seconds",
                        "Timestamp of the newest valid snapshot in epoch seconds.",
                        MetricType::Gauge,
                        l2,
                        (latest_ts_ms as f64) / 1000.0,
                    );
                }
            }
            Err(err) => {
                record_scrape_error(b, scrape_errors, "cluster", cluster_dir, &err);
            }
        }
    }

    let Some(aeron_dir) = aeron_dir_opt else {
        return Ok(());
    };
    let cached = match get_or_open_cnc(cnc_cache, &aeron_dir) {
        Ok(c) => c,
        Err(err) => {
            record_scrape_error(b, scrape_errors, "cluster", &aeron_dir, &err);
            return Ok(());
        }
    };
    emit_custom_counters_once(b, cached, custom_by_type);
    let reader = &cached.reader;

    reader.for_each(|id, type_id, key_buf, _label| {
        if custom_by_type.contains_key(&type_id) {
            return;
        }
        if key_i32_le(key_buf, 0) != Some(cluster_id) {
            return;
        }
        let value = reader.get_counter_value(id).unwrap_or(0);
        let mut base = BTreeMap::new();
        base.insert("clusterId", cluster_id.to_string());

        match type_id {
            CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID => b.record(
                "cluster_consensus_module_state",
                "Consensus module lifecycle state code (0=INIT..6=CLOSED).",
                MetricType::Gauge,
                base,
                value as f64,
            ),
            CLUSTER_ELECTION_STATE_TYPE_ID => b.record(
                "cluster_election_state",
                "Raft election state code (17=CLOSED when steady state).",
                MetricType::Gauge,
                base,
                value as f64,
            ),
            CLUSTER_NODE_ROLE_TYPE_ID => b.record(
                "cluster_node_role",
                "Cluster member Raft role (0=FOLLOWER, 1=CANDIDATE, 2=LEADER).",
                MetricType::Gauge,
                base,
                value as f64,
            ),
            CLUSTER_COMMIT_POSITION_TYPE_ID => b.record(
                "cluster_commit_position_total",
                "Quorum committed log position in bytes.",
                MetricType::Counter,
                base,
                value as f64,
            ),
            CLUSTER_MAX_CYCLE_TIME_TYPE_ID => b.record(
                "cluster_max_cycle_time_seconds",
                "Worst observed consensus module duty cycle duration in seconds.",
                MetricType::Gauge,
                base,
                (value as f64) / 1e9,
            ),
            CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID => b.record(
                "cluster_cycle_time_threshold_exceeded_total",
                "Count of consensus module duty cycles exceeding threshold.",
                MetricType::Counter,
                base,
                value as f64,
            ),
            CLUSTER_CLIENT_TIMEOUT_COUNT_TYPE_ID => b.record(
                "cluster_timed_out_clients_total",
                "Count of cluster client sessions timed out for inactivity.",
                MetricType::Counter,
                base,
                value as f64,
            ),
            CLUSTER_SNAPSHOT_COUNTER_TYPE_ID => b.record(
                "cluster_snapshots_taken_total",
                "Snapshots taken by the consensus module (resets on restart and ignores invalidation).",
                MetricType::Counter,
                base,
                value as f64,
            ),
            CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID => b.record(
                "cluster_max_snapshot_duration_seconds",
                "Worst observed cluster snapshot duration in seconds.",
                MetricType::Gauge,
                base,
                (value as f64) / 1e9,
            ),
            CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID => b.record(
                "cluster_snapshot_duration_threshold_exceeded_total",
                "Count of cluster snapshot durations exceeding threshold.",
                MetricType::Counter,
                base,
                value as f64,
            ),
            CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID => {
                if let Some(svc_id) = key_i32_le(key_buf, 4) {
                    let mut l = base;
                    l.insert("serviceId", svc_id.to_string());
                    b.record(
                        "cluster_service_max_cycle_time_seconds",
                        "Worst observed clustered service duty cycle duration in seconds.",
                        MetricType::Gauge,
                        l,
                        (value as f64) / 1e9,
                    );
                }
            }
            CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID => {
                if let Some(svc_id) = key_i32_le(key_buf, 4) {
                    let mut l = base;
                    l.insert("serviceId", svc_id.to_string());
                    b.record(
                        "cluster_service_cycle_time_threshold_exceeded_total",
                        "Count of clustered service duty cycles exceeding threshold.",
                        MetricType::Counter,
                        l,
                        value as f64,
                    );
                }
            }
            CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID => {
                if let Some(svc_id) = key_i32_le(key_buf, 4) {
                    let mut l = base;
                    l.insert("serviceId", svc_id.to_string());
                    b.record(
                        "cluster_service_max_snapshot_duration_seconds",
                        "Worst observed clustered service snapshot duration in seconds.",
                        MetricType::Gauge,
                        l,
                        (value as f64) / 1e9,
                    );
                }
            }
            CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID => {
                if let Some(svc_id) = key_i32_le(key_buf, 4) {
                    let mut l_svc = base;
                    l_svc.insert("serviceId", svc_id.to_string());
                    // Spec §5.5: emit both cluster_snapshot_duration_threshold_exceeded_total and
                    // cluster_service_snapshot_duration_threshold_exceeded_total with serviceId.
                    b.record(
                        "cluster_service_snapshot_duration_threshold_exceeded_total",
                        "Count of clustered service snapshot durations exceeding threshold.",
                        MetricType::Counter,
                        l_svc.clone(),
                        value as f64,
                    );
                    b.record(
                        "cluster_snapshot_duration_threshold_exceeded_total",
                        "Count of cluster snapshot durations exceeding threshold.",
                        MetricType::Counter,
                        l_svc,
                        value as f64,
                    );
                }
            }
            _ => {}
        }
    });

    Ok(())
}

/// Scans CnC counters for ATS transport telemetry (`65..=74` plus pre-`1.49.2` `70..=79`).
pub fn collect_crypto_inventory(sources: &[ObservableSource]) -> Result<CryptoInventoryReport> {
    let mut report = CryptoInventoryReport::default();
    for src in sources {
        if let ObservableSource::Driver { directory, .. } = src {
            let (_mapped, reader, _, _) = match open_cnc_counters(directory) {
                Ok(opened) => opened,
                Err(err) => {
                    log_msg(
                        LogLevel::Warn,
                        &format!(
                            "crypto-inventory skipped unreadable driver {}: {err}",
                            directory.display()
                        ),
                    );
                    continue;
                }
            };
            reader.for_each(|id, type_id, _key_buf, label| {
                let val = reader.get_counter_value(id).unwrap_or(0);
                if is_legacy_ats_counter(type_id, label) {
                    report.legacy_counter_ids_seen.push(type_id);
                    return;
                }
                match type_id {
                    ATS_TRANSPORTS_TYPE_ID => {
                        report.ats_transports = report.ats_transports.saturating_add(val);
                        if !label.is_empty() && !report.active_suites.iter().any(|s| s == label) {
                            report.active_suites.push(label.to_string());
                        }
                    }
                    ATS_DISCARDS_NON_ATS_TYPE_ID => {
                        report.ats_discards_non_ats = report.ats_discards_non_ats.saturating_add(val)
                    }
                    ATS_BYTES_ENCRYPTED_TYPE_ID => {
                        report.ats_bytes_encrypted = report.ats_bytes_encrypted.saturating_add(val)
                    }
                    ATS_BYTES_DECRYPTED_TYPE_ID => {
                        report.ats_bytes_decrypted = report.ats_bytes_decrypted.saturating_add(val)
                    }
                    ATS_AEAD_ERRORS_TYPE_ID => {
                        report.ats_aead_errors = report.ats_aead_errors.saturating_add(val)
                    }
                    ATS_RSA_KEY_UNKNOWN_TYPE_ID => {
                        report.ats_rsa_key_unknown = report.ats_rsa_key_unknown.saturating_add(val)
                    }
                    ATS_EC_KEY_SIG_ERRORS_TYPE_ID => {
                        report.ats_ec_key_sig_errors = report.ats_ec_key_sig_errors.saturating_add(val)
                    }
                    ATS_UNICAST_RE_KEYINGS_TYPE_ID => {
                        report.ats_rekeyings = report.ats_rekeyings.saturating_add(val)
                    }
                    ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID => {
                        report.ats_rekeying_rsa_key_mismatch =
                            report.ats_rekeying_rsa_key_mismatch.saturating_add(val)
                    }
                    ATS_DROPPED_SM_TYPE_ID => {
                        report.ats_dropped_sm = report.ats_dropped_sm.saturating_add(val)
                    }
                    _ => {}
                }
            });
        }
    }
    report.legacy_counter_ids_seen.sort_unstable();
    report.legacy_counter_ids_seen.dedup();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::open_cnc_counters;
    use aeron_common::cnc::{cnc_file_path, META_DATA_LENGTH};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    #[test]
    fn open_cnc_counters_rejects_truncated_and_zero_version_files() {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aeron_insights_cnc_check_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = cnc_file_path(&dir);

        std::fs::write(&path, [0u8; 64]).unwrap();
        assert!(open_cnc_counters(&dir).is_err());

        std::fs::write(&path, vec![0u8; META_DATA_LENGTH + 4096]).unwrap();
        assert!(open_cnc_counters(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
