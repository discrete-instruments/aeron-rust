use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agrona::collections::Prim2ObjectHashMap;

use aeron_archive::codecs::{
    CONTROL_RESPONSE_STREAM_ID_DEFAULT, CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT,
};
use aeron_archive::{
    AeronArchive, AeronArchiveContext, ArchivingMediaDriver, ArchiveContext, AuthOutcome,
    AuthorisationService, Authenticator, DefaultAuthenticator, RecordingPos, RecordingSignal,
    ReplicationParams, SourceLocation, NULL_COUNTER_ID, NULL_LENGTH, NULL_RECORDING_ID,
};
use aeron_client::{
    Aeron, AsyncRegistration, Context as ClientContext, ControlledAction, Counter,
    ExclusivePublication, Image, ImageControlledFragmentAssembler, Subscription,
};
use aeron_common::bitutil::{
    crypto_random_u64, parse_size, randomised_int32, NULL_VALUE, NULL_VALUE_I64,
};
use aeron_common::channel_uri::{
    ChannelUri, INITIAL_TERM_ID_PARAM_NAME, IPC_CHANNEL, LINGER_PARAM_NAME, MTU_LENGTH_PARAM_NAME,
    SESSION_ID_PARAM_NAME, TERM_ID_PARAM_NAME, TERM_LENGTH_PARAM_NAME, TERM_OFFSET_PARAM_NAME,
};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::{IdleStrategy, YieldingIdleStrategy};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::descriptor::{check_term_length, TERM_MIN_LENGTH};
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::properties::PropertyStore;
use aeron_driver::Context as DriverContext;

use crate::codecs::{
    is_service_session_id, AdminRequest, AdminRequestType, AdminResponse, AdminResponseCode,
    AppendPosition, BackupQuery, BackupResponse, BackupSnapshotEntry, CancelTimer,
    CanvassPosition, Challenge, ChallengeResponse, CloseReason, CloseSession, ClusterAction,
    ClusterActionRequest, ClusterComponentType, ClusterMembersExtendedResponse,
    ClusterMembersQuery, ClusterMembersResponse, ClusterSessionSnapshot, ClusterTimeUnit,
    CommitPosition, ConsensusModuleSnapshot, EventCode, HeartbeatRequest, HeartbeatResponse,
    JoinLog, MemberStatusEntry, NewLeaderEvent, NewLeadershipTerm, NewLeadershipTermEvent,
    PendingMessageTrackerSnapshot, RequestServiceAck, RequestVote, SbeMessageHeader,
    ScheduleTimer, ServiceAck, ServiceTerminationPosition, SessionCloseEvent, SessionCloseRequest,
    SessionConnectRequest, SessionEvent, SessionKeepAlive, SessionMessageHeader, SessionOpenEvent,
    SnapshotMark, SnapshotMarker, StandbySnapshot, StandbySnapshotEntry, TerminationPosition,
    TimerEvent, TimerSnapshot, Vote, CLIENT_PROTOCOL_SEMANTIC_VERSION,
    CLUSTER_ACTION_FLAGS_DEFAULT, CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT, CLUSTER_SCHEMA_ID,
    CM_SNAPSHOT_STREAM_ID_DEFAULT, CM_SNAPSHOT_TYPE_ID, CONSENSUS_MODULE_SERVICE_ID,
    CONSENSUS_MODULE_STREAM_ID_DEFAULT, CONSENSUS_PROTOCOL_MAJOR_VERSION,
    CONSENSUS_STREAM_ID_DEFAULT, INGRESS_STREAM_ID_DEFAULT, LOG_STREAM_ID_DEFAULT,
    REPLAY_STREAM_ID_DEFAULT, SBE_MESSAGE_HEADER_LENGTH, SERVICE_SESSION_ID_BASE,
    SERVICE_STREAM_ID_DEFAULT, SESSION_HEADER_LENGTH, TEMPLATE_ADMIN_REQUEST,
    TEMPLATE_APPEND_POSITION, TEMPLATE_BACKUP_QUERY, TEMPLATE_CANCEL_TIMER,
    TEMPLATE_CANVASS_POSITION, TEMPLATE_CHALLENGE_RESPONSE, TEMPLATE_CLOSE_SESSION,
    TEMPLATE_CLUSTER_ACTION_REQUEST, TEMPLATE_CLUSTER_MEMBERS_QUERY, TEMPLATE_CLUSTER_SESSION,
    TEMPLATE_COMMIT_POSITION, TEMPLATE_CONSENSUS_MODULE, TEMPLATE_HEARTBEAT_REQUEST,
    TEMPLATE_NEW_LEADERSHIP_TERM, TEMPLATE_PENDING_MESSAGE_TRACKER, TEMPLATE_REQUEST_VOTE,
    TEMPLATE_SCHEDULE_TIMER, TEMPLATE_SERVICE_ACK, TEMPLATE_SESSION_CLOSE_EVENT,
    TEMPLATE_SESSION_CLOSE_REQUEST, TEMPLATE_SESSION_CONNECT_REQUEST, TEMPLATE_SESSION_KEEP_ALIVE,
    TEMPLATE_SESSION_MESSAGE_HEADER, TEMPLATE_SESSION_OPEN_EVENT, TEMPLATE_SNAPSHOT_MARKER,
    TEMPLATE_STANDBY_SNAPSHOT, TEMPLATE_TERMINATION_POSITION, TEMPLATE_TIMER, TEMPLATE_TIMER_EVENT,
};
use crate::counters::{
    find_service_counter_id, ClusterCounters, ClusterRole, ConsensusModuleState, ElectionState,
    RecoveryState, ToggleState,
};
use crate::election::{Election, ElectionHost};
use crate::error::{ClusterError, Result};
use crate::extension::{
    lookup_extension_factory, ClusterClientSessionInfo, ConsensusControlHandle,
    ConsensusControlState, ConsensusModuleControl, ConsensusModuleExtension,
    ConsensusModuleExtensionFactory, EXTENSION_PROPERTY_NAME,
};
use crate::member::{
    has_active_quorum_in_term, quorum_position_in_term, ClusterClock, ClusterMember,
    MicrosecondClusterClock, NanosecondClusterClock,
};
use crate::state_files::{ClusterMarkFile, NodeStateFile, RecordingLog, RecoveryPlan};
use crate::timer::{IndexedHeapTimerService, TimerService};

const FRAGMENT_LIMIT: usize = 50;
const HEARTBEAT_INTERVAL_NS: i64 = 100_000_000; // 100ms
/// Default timeout waiting for progress when replicating cluster snapshots (`10 s`).
pub const DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS: i64 = 10_000_000_000;

#[inline]
fn is_ipc_channel(ch: &str) -> bool {
    ch.trim().starts_with(IPC_CHANNEL)
}

/// Internal session tracking record inside `ConsensusModuleAgent`.
struct ConsensusSession {
    id: i64,
    correlation_id: i64,
    response_stream_id: i32,
    response_channel: String,
    encoded_principal: Vec<u8>,
    challenge_token: Option<Vec<u8>>,
    is_open: bool,
    open_committed: bool,
    open_log_position: i64,
    time_of_last_activity_ns: i64,
    ingress_image_correlation_id: Option<i64>,
    response_publication: Option<ExclusivePublication>,
}

impl ConsensusSession {
    fn connect_response(&mut self, aeron: &Aeron) -> Result<()> {
        if self.response_publication.is_none()
            && !self.response_channel.is_empty()
            && self.response_stream_id != 0
        {
            let pub_ = aeron.add_exclusive_publication(
                &self.response_channel,
                self.response_stream_id,
            )?;
            self.response_publication = Some(pub_);
        }
        Ok(())
    }

    fn close_response(&mut self) {
        if let Some(mut p) = self.response_publication.take() {
            let _ = p.close();
        }
    }
}

struct PendingSnapshot {
    log_position: i64,
    leadership_term_id: i64,
    term_base_log_position: i64,
    timestamp: i64,
    service_acks: HashMap<i32, i64>,
}

struct PendingTermination {
    log_position: i64,
    acks: HashMap<i32, bool>,
}

struct PendingStandbySnapshot {
    received_at_ns: i64,
    entries: Vec<StandbySnapshotEntry>,
}

const MAX_PENDING_BACKUP_RESPONSES: usize = 64;
const MAX_PENDING_STANDBY_SNAPSHOTS: usize = 64;
const MAX_PENDING_CONTROL_AUTH: usize = 64;
const MAX_PENDING_CHALLENGE_SESSIONS: usize = 256;
const DEFAULT_PENDING_SERVICE_MESSAGE_CAPACITY: usize = 1024;
const CONTROL_AUTH_TIMEOUT_NS: i64 = 5_000_000_000;

enum ControlAuthAction {
    BackupQuery(BackupQuery),
    HeartbeatRequest(HeartbeatRequest),
    StandbySnapshot(StandbySnapshot),
}

struct PendingControlAuth {
    correlation_id: i64,
    cluster_session_id: i64,
    ingress_image_correlation_id: i64,
    template_id: u16,
    response_stream_id: i32,
    response_channel: String,
    allow_ipc_response: bool,
    action: ControlAuthAction,
    deadline_ns: i64,
}

#[inline]
const fn semantic_version_major(version: i32) -> u8 {
    ((version >> 16) & 0xff) as u8
}

pub(crate) fn parse_strict_unicast_endpoint(ep: &str) -> Option<(String, u16)> {
    if ep.is_empty()
        || ep.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '|' | '=' | '?' | ',' | '/' | '\\' | '@' | '%' | ';')
        })
    {
        return None;
    }
    let (host, port_str) = if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        if h.contains('[') || h.contains(']') || h.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (h, p)
    } else {
        if ep.contains('[') || ep.contains(']') {
            return None;
        }
        let (h, p) = ep.split_once(':')?;
        if h.is_empty() || h.contains(':') {
            return None;
        }
        (h, p)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;

    // Reject non-canonical numeric IPv4 forms (decimal integer, 0x hex, short dotted, octal).
    if host.bytes().all(|b| b.is_ascii_digit())
        || host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")).is_some_and(|hex| {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        })
    {
        return None;
    }
    if host.contains('.')
        && host
            .split('.')
            .all(|seg| !seg.is_empty() && seg.as_bytes()[0].is_ascii_digit())
    {
        if host.parse::<std::net::Ipv4Addr>().is_err() {
            return None;
        }
        if host
            .split('.')
            .any(|seg| seg.len() > 1 && seg.starts_with('0'))
        {
            return None;
        }
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let norm = match ip {
            std::net::IpAddr::V6(v6) => {
                v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(v6))
            }
            other => other,
        };
        if norm.is_multicast()
            || norm.is_unspecified()
            || matches!(norm, std::net::IpAddr::V4(v4) if v4.is_broadcast())
        {
            return None;
        }
    }
    Some((host.to_ascii_lowercase(), port))
}

fn is_allowed_response_udp_param(key: &str, val: &str) -> bool {
    match key {
        "endpoint" | "session-id" | "alias" | "mtu" | "term-length" | "init-term-id"
        | "term-id" | "term-offset" | "linger" | "reliable" | "rejoin" | "sparse" | "tether"
        | "eos" | "fc" | "tags" | "so-sndbuf" | "so-rcvbuf" | "rcv-wnd" => true,
        "ats" => val == "true",
        _ => false,
    }
}

pub(crate) fn is_valid_response_channel(channel: &str, is_ipc_ingress: bool) -> bool {
    let trimmed = channel.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(uri) = ChannelUri::parse(trimmed) else {
        return false;
    };
    if !uri.prefix().is_empty() {
        return false;
    }
    match uri.media() {
        "ipc" => {
            is_ipc_ingress
                && uri
                    .params()
                    .iter()
                    .all(|(k, v)| k != "endpoint" && is_allowed_response_udp_param(k, v))
        }
        "udp" => {
            let Some(ep) = uri.get(aeron_common::channel_uri::ENDPOINT_PARAM_NAME) else {
                return false;
            };
            if parse_strict_unicast_endpoint(ep).is_none() {
                return false;
            }
            uri.params()
                .iter()
                .all(|(k, v)| is_allowed_response_udp_param(k, v))
        }
        _ => false,
    }
}

pub(crate) struct PendingOutboundItem {
    reg: Option<AsyncRegistration<ExclusivePublication>>,
    pub_: Option<ExclusivePublication>,
    payload: Vec<u8>,
    deadline: Instant,
}

pub(crate) struct PendingOutboundQueue {
    items: VecDeque<PendingOutboundItem>,
    max_len: usize,
}

impl PendingOutboundQueue {
    pub(crate) fn new(max_len: usize) -> Self {
        Self {
            items: VecDeque::new(),
            max_len,
        }
    }

    pub(crate) fn enqueue(
        &mut self,
        aeron: &Aeron,
        channel: &str,
        stream_id: i32,
        payload: Vec<u8>,
    ) {
        if channel.trim().is_empty() || stream_id == 0 {
            return;
        }
        if self.items.len() >= self.max_len {
            if let Some(mut evicted) = self.items.pop_front() {
                if let Some(mut p) = evicted.pub_.take() {
                    let _ = p.close();
                }
            }
        }
        if let Ok(reg) = aeron.async_add_exclusive_publication(channel, stream_id) {
            self.items.push_back(PendingOutboundItem {
                reg: Some(reg),
                pub_: None,
                payload,
                deadline: Instant::now() + Duration::from_secs(2),
            });
        }
    }

    pub(crate) fn drain(&mut self) -> usize {
        if self.items.is_empty() {
            return 0;
        }
        let mut work = 0usize;
        let now = Instant::now();
        let count = self.items.len();
        for _ in 0..count {
            let Some(mut item) = self.items.pop_front() else {
                break;
            };
            if now >= item.deadline {
                if let Some(mut p) = item.pub_.take() {
                    let _ = p.close();
                }
                continue;
            }
            if item.pub_.is_none() {
                if let Some(reg) = item.reg.take() {
                    match reg.poll() {
                        Ok(Some(p)) => {
                            item.pub_ = Some(p);
                            work += 1;
                        }
                        Ok(None) => {
                            item.reg = Some(reg);
                            self.items.push_back(item);
                            continue;
                        }
                        Err(_) => continue,
                    }
                }
            }
            if let Some(p) = item.pub_.as_mut() {
                match p.offer(&item.payload) {
                    Ok(_) => {
                        work += 1;
                        if let Some(mut owned) = item.pub_.take() {
                            let _ = owned.close();
                        }
                    }
                    Err(
                        OfferError::BackPressured
                        | OfferError::AdminAction
                        | OfferError::NotConnected,
                    ) => {
                        self.items.push_back(item);
                    }
                    Err(_) => {
                        if let Some(mut owned) = item.pub_.take() {
                            let _ = owned.close();
                        }
                    }
                }
            }
        }
        work
    }

    pub(crate) fn clear(&mut self) {
        while let Some(mut item) = self.items.pop_front() {
            if let Some(mut p) = item.pub_.take() {
                let _ = p.close();
            }
        }
    }
}

pub(crate) fn resolve_wildcard_response_channel(
    aeron: &Aeron,
    sub: &Subscription,
    raw: &str,
) -> String {
    let ep = ChannelUri::parse(raw)
        .ok()
        .and_then(|u| {
            u.get(aeron_common::channel_uri::ENDPOINT_PARAM_NAME)
                .map(str::to_string)
        })
        .unwrap_or_else(|| raw.to_string());
    if !crate::standby::context::is_wildcard_endpoint(&ep) {
        return raw.to_string();
    }
    let cid = sub.channel_status_id();
    if cid < 0 {
        return raw.to_string();
    }
    let reader = aeron.counters_reader();
    let dl = Instant::now() + Duration::from_millis(250);
    while Instant::now() < dl {
        let resolved = aeron_common::counters::resolve_wildcard_channel(&reader, cid, raw);
        let res_ep = ChannelUri::parse(&resolved)
            .ok()
            .and_then(|u| {
                u.get(aeron_common::channel_uri::ENDPOINT_PARAM_NAME)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| resolved.clone());
        if !crate::standby::context::is_wildcard_endpoint(&res_ep) {
            return resolved;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    raw.to_string()
}

/// Default cluster `AuthorisationService` permitting BackupQuery (`77`), HeartbeatRequest (`79`),
/// and StandbySnapshot (`81`) under schema `111`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowBackupAndStandbyAuthorisationService;

impl AuthorisationService for AllowBackupAndStandbyAuthorisationService {
    #[inline]
    fn is_authorised(&self, protocol_id: i32, action_id: u16, _encoded_principal: &[u8]) -> bool {
        protocol_id == CLUSTER_SCHEMA_ID as i32
            && matches!(
                action_id,
                TEMPLATE_BACKUP_QUERY | TEMPLATE_HEARTBEAT_REQUEST | TEMPLATE_STANDBY_SNAPSHOT
            )
    }
}

/// Pre-replicates newer valid `ENTRY_TYPE_STANDBY_SNAPSHOT` entries into local archive
/// and appends them as `ENTRY_TYPE_SNAPSHOT` records in `RecordingLog`.
pub fn replicate_standby_snapshots(
    cluster_dir: &Path,
    archive: &mut AeronArchive,
    service_count: usize,
    replication_channel: &str,
    src_response_channel: &str,
) -> Result<usize> {
    replicate_standby_snapshots_with_timeout(
        cluster_dir,
        archive,
        service_count,
        replication_channel,
        src_response_channel,
        Duration::from_nanos(DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS as u64),
    )
}

/// Pre-replicates newer valid `ENTRY_TYPE_STANDBY_SNAPSHOT` entries into the local archive using
/// a configurable progress `timeout` per snapshot recording, without committing partial results.
pub fn replicate_standby_snapshots_with_timeout(
    cluster_dir: &Path,
    archive: &mut AeronArchive,
    service_count: usize,
    replication_channel: &str,
    src_response_channel: &str,
    timeout: Duration,
) -> Result<usize> {
    let mut recording_log = RecordingLog::open(cluster_dir, false, 0)?;
    replicate_standby_snapshots_with_log(
        &mut recording_log,
        archive,
        service_count,
        replication_channel,
        src_response_channel,
        timeout,
    )
}

pub(crate) fn replicate_recording_to_completion(
    archive: &mut AeronArchive,
    src_recording_id: i64,
    src_control_stream_id: i32,
    src_control_channel: &str,
    params: &ReplicationParams,
    progress_timeout: Duration,
    label: &str,
) -> Result<i64> {
    let _ = archive.poll_for_recording_signals();
    let rep_id = archive.replicate(
        src_recording_id,
        src_control_stream_id,
        src_control_channel,
        params,
    )?;
    let mut deadline = Instant::now() + progress_timeout;
    let mut local_rec_id = if params.dst_recording_id >= 0 {
        params.dst_recording_id
    } else {
        NULL_RECORDING_ID
    };
    let mut last_pos = -1i64;

    loop {
        if let Ok(Some(err)) = archive.check_for_error_response() {
            let _ = archive.stop_replication(rep_id);
            return Err(ClusterError::InvalidState(format!(
                "{label}: {}",
                err.error_message
            )));
        }
        for sig in archive.poll_for_recording_signals() {
            if sig.correlation_id != rep_id {
                continue;
            }
            if local_rec_id == NULL_RECORDING_ID && sig.recording_id >= 0 {
                local_rec_id = sig.recording_id;
                deadline = Instant::now() + progress_timeout;
            }
            if sig.signal == RecordingSignal::ReplicateEnd {
                if let Ok(Some(err)) = archive.check_for_error_response() {
                    let _ = archive.stop_replication(rep_id);
                    return Err(ClusterError::InvalidState(format!(
                        "{label}: {}",
                        err.error_message
                    )));
                }
                if local_rec_id == NULL_RECORDING_ID {
                    let _ = archive.stop_replication(rep_id);
                    return Err(ClusterError::InvalidState(format!(
                        "{label}: replication {rep_id} ended without assigning a local recording id"
                    )));
                }
                let _ = archive.stop_replication(rep_id);
                return Ok(local_rec_id);
            }
        }
        if local_rec_id != NULL_RECORDING_ID {
            if params.stop_position != aeron_archive::NULL_POSITION {
                if let Ok(descs) = archive.list_recordings(local_rec_id, 1) {
                    if let Some(d) = descs.first() {
                        if d.stop_position != aeron_archive::NULL_POSITION
                            && d.stop_position >= params.stop_position
                        {
                            let _ = archive.stop_replication(rep_id);
                            return Ok(local_rec_id);
                        }
                    }
                }
            }
            if let Ok(pos) = archive.get_max_recorded_position(local_rec_id) {
                if params.stop_position != aeron_archive::NULL_POSITION && pos >= params.stop_position
                {
                    let _ = archive.stop_replication(rep_id);
                    return Ok(local_rec_id);
                }
                if pos > last_pos {
                    last_pos = pos;
                    deadline = Instant::now() + progress_timeout;
                }
            }
        }
        if Instant::now() >= deadline {
            let _ = archive.stop_replication(rep_id);
            return Err(ClusterError::Timeout(format!(
                "{label}: timed out waiting for replication progress after {progress_timeout:?} (local_recording_id={local_rec_id})"
            )));
        }
        std::thread::sleep(Duration::from_micros(250));
    }
}

fn replicate_standby_snapshots_with_log(
    recording_log: &mut RecordingLog,
    archive: &mut AeronArchive,
    service_count: usize,
    replication_channel: &str,
    src_response_channel: &str,
    timeout: Duration,
) -> Result<usize> {
    let local_cm = recording_log.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID);
    let generations: Vec<_> = recording_log
        .standby_snapshot_generations(service_count)
        .into_iter()
        .filter(|g| {
            let Some(cm) = g.iter().find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID) else {
                return false;
            };
            local_cm
                .map(|l| cm.log_position > l.log_position)
                .unwrap_or(true)
        })
        .collect();
    if generations.is_empty() {
        return Ok(0);
    }

    let mut last_err: Option<ClusterError> = None;
    for standby_snaps in &generations {
        let log_pos = standby_snaps[0].log_position;
        if !RecordingLog::is_complete_snapshot_set(standby_snaps, service_count) {
            if last_err.is_none() {
                last_err = Some(ClusterError::InvalidState(format!(
                    "incomplete standby snapshot set at log_position={log_pos}"
                )));
            }
            continue;
        }
        if let Some(bad) = standby_snaps
            .iter()
            .find(|e| e.archive_endpoint.trim().is_empty())
        {
            if last_err.is_none() {
                last_err = Some(ClusterError::InvalidState(format!(
                    "standby snapshot entry for service_id={} at log_position={} has empty archive_endpoint",
                    bad.service_id, bad.log_position
                )));
            }
            continue;
        }

        let mut completed = Vec::with_capacity(standby_snaps.len());
        let mut gen_err: Option<ClusterError> = None;
        for entry in standby_snaps {
            let mut src_ch = ChannelUri::parse("aeron:udp")?;
            src_ch.put(
                aeron_common::channel_uri::ENDPOINT_PARAM_NAME,
                &entry.archive_endpoint,
            )?;
            let src_control_ch = src_ch.to_string();

            let mut params = ReplicationParams::new()
                .live_destination("")
                .replication_session_id(randomised_int32());
            if !replication_channel.is_empty() {
                params = params.replication_channel(replication_channel);
            }
            if !src_response_channel.is_empty() {
                params = params.src_response_channel(src_response_channel);
            }
            match replicate_recording_to_completion(
                archive,
                entry.recording_id,
                CONTROL_STREAM_ID_DEFAULT,
                &src_control_ch,
                &params,
                timeout,
                &format!(
                    "standby snapshot replication service_id={} recordingId={}",
                    entry.service_id, entry.recording_id
                ),
            ) {
                Ok(local_rec_id) => completed.push((local_rec_id, entry)),
                Err(e) => {
                    gen_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = gen_err {
            last_err.get_or_insert(e);
            continue;
        }

        // Only commit to RecordingLog after every snapshot in the set has replicated completely,
        // writing services (service_count-1..=0) before CONSENSUS_MODULE_SERVICE_ID (-1).
        let mut replicated = 0usize;
        for sid in (0..service_count as i32).rev() {
            if let Some(&(local_rec_id, entry)) =
                completed.iter().find(|(_, e)| e.service_id == sid)
            {
                recording_log.append_snapshot(
                    local_rec_id,
                    entry.leadership_term_id,
                    entry.term_base_log_position,
                    entry.log_position,
                    entry.timestamp,
                    entry.service_id,
                )?;
                replicated += 1;
            }
        }
        if let Some(&(local_rec_id, entry)) = completed
            .iter()
            .find(|(_, e)| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        {
            recording_log.append_snapshot(
                local_rec_id,
                entry.leadership_term_id,
                entry.term_base_log_position,
                entry.log_position,
                entry.timestamp,
                entry.service_id,
            )?;
            replicated += 1;
        }
        return Ok(replicated);
    }

    Err(last_err.unwrap_or_else(|| {
        ClusterError::InvalidState("no valid standby snapshot generation found".into())
    }))
}

#[derive(Debug, Clone)]
pub(crate) struct CmSnapshotSession {
    pub id: i64,
    pub correlation_id: i64,
    pub response_stream_id: i32,
    pub response_channel: String,
    pub open_log_position: i64,
    pub time_of_last_activity_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingTrackerState {
    pub service_id: i32,
    pub next_service_session_id: i64,
    pub log_service_session_id: i64,
    pub pending_message_capacity: i32,
}

impl PendingTrackerState {
    pub(crate) fn defaults_for(
        service_count: usize,
        pending_message_capacity: i32,
        next_service_session_id: i64,
        log_service_session_id: i64,
    ) -> Vec<Self> {
        (0..service_count)
            .map(|idx| Self {
                service_id: idx as i32,
                next_service_session_id,
                log_service_session_id,
                pending_message_capacity,
            })
            .collect()
    }

    pub(crate) fn advance_negative_session_id(&mut self, svc_sid: i64) {
        if svc_sid < 0 {
            self.log_service_session_id = svc_sid;
            self.next_service_session_id = svc_sid
                .checked_add(1)
                .filter(|&v| v < 0)
                .unwrap_or(SERVICE_SESSION_ID_BASE + 1);
        }
    }
}

pub(crate) fn sync_service_trackers(
    trackers: &mut [PendingTrackerState],
    service_id: Option<usize>,
    svc_sid: i64,
) {
    if let Some(idx) = service_id {
        if let Some(t) = trackers.get_mut(idx) {
            t.advance_negative_session_id(svc_sid);
            return;
        }
    }
    for t in trackers {
        t.advance_negative_session_id(svc_sid);
    }
}

pub(crate) struct CmSnapshotMeta {
    pub log_position: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub time_unit: ClusterTimeUnit,
    pub app_version: i32,
    pub snapshot_channel: String,
    pub snapshot_stream_id: i32,
}

pub(crate) struct CmSnapshotState {
    pub sessions: Vec<CmSnapshotSession>,
    pub timers: IndexedHeapTimerService,
    pub next_session_id: i64,
    pub next_service_session_id: i64,
    pub log_service_session_id: i64,
    pub pending_message_capacity: i32,
    pub service_trackers: Vec<PendingTrackerState>,
}

impl CmSnapshotState {
    pub(crate) fn new(service_count: usize, pending_message_capacity: i32) -> Self {
        let next_service_session_id = SERVICE_SESSION_ID_BASE + 1;
        let log_service_session_id = SERVICE_SESSION_ID_BASE;
        Self {
            sessions: Vec::new(),
            timers: IndexedHeapTimerService::new(),
            next_session_id: 1,
            next_service_session_id,
            log_service_session_id,
            pending_message_capacity: pending_message_capacity.max(0),
            service_trackers: PendingTrackerState::defaults_for(
                service_count,
                pending_message_capacity.max(0),
                next_service_session_id,
                log_service_session_id,
            ),
        }
    }

    pub(crate) fn upsert_session(&mut self, session: CmSnapshotSession) {
        self.next_session_id = self.next_session_id.max(session.id.saturating_add(1));
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == session.id) {
            *existing = session;
        } else {
            self.sessions.push(session);
        }
    }

    pub(crate) fn remove_session(&mut self, cluster_session_id: i64) {
        if let Some(idx) = self.sessions.iter().position(|s| s.id == cluster_session_id) {
            self.sessions.swap_remove(idx);
        }
    }

    pub(crate) fn advance_negative_session_id(&mut self, service_id: Option<usize>, svc_sid: i64) {
        if svc_sid < 0 {
            self.log_service_session_id = svc_sid;
            self.next_service_session_id = svc_sid
                .checked_add(1)
                .filter(|&v| v < 0)
                .unwrap_or(SERVICE_SESSION_ID_BASE + 1);
            sync_service_trackers(&mut self.service_trackers, service_id, svc_sid);
        }
    }
}

pub(crate) fn write_cm_snapshot_to_archive<F>(
    aeron: &Aeron,
    archive: &mut AeronArchive,
    meta: &CmSnapshotMeta,
    state: &CmSnapshotState,
    timeout: Duration,
    on_extension: F,
) -> Result<i64>
where
    F: FnOnce(&mut ExclusivePublication) -> Result<()>,
{
    let mut pub_ = aeron.add_exclusive_publication(&meta.snapshot_channel, meta.snapshot_stream_id)?;
    let rec_ch = ChannelUri::add_session_id(&meta.snapshot_channel, pub_.session_id())?;
    if let Err(e) = archive.start_recording2(
        &rec_ch,
        meta.snapshot_stream_id,
        SourceLocation::Local,
        true,
    ) {
        let _ = pub_.close();
        return Err(e.into());
    }

    let counters = aeron.counters_reader();
    let archive_id = archive.archive_id();
    let rec_deadline = Instant::now() + timeout;
    let cid = loop {
        let id = RecordingPos::find_counter_id_by_session(&counters, pub_.session_id(), archive_id);
        if id != NULL_COUNTER_ID {
            break id;
        }
        if let Ok(Some(err_msg)) = archive.check_for_error_response() {
            let _ = archive.stop_recording(&rec_ch, meta.snapshot_stream_id);
            let _ = pub_.close();
            return Err(ClusterError::Archive(aeron_archive::ArchiveError::Protocol {
                code: aeron_archive::ArchiveErrorCode::Generic,
                correlation_id: -1,
                relevant_id: -1,
                message: err_msg.error_message,
            }));
        }
        if aeron.is_closed() || Instant::now() >= rec_deadline {
            let _ = archive.stop_recording(&rec_ch, meta.snapshot_stream_id);
            let _ = pub_.close();
            return Err(ClusterError::Timeout(
                "timed out waiting for CM snapshot recording position counter".into(),
            ));
        }
        std::thread::sleep(Duration::from_micros(200));
    };
    let recording_id = RecordingPos::get_recording_id(&counters, cid);

    let write_res: Result<()> = (|| {
        let mut buf = Vec::with_capacity(256);
        SnapshotMarker {
            type_id: CM_SNAPSHOT_TYPE_ID,
            log_position: meta.log_position,
            leadership_term_id: meta.leadership_term_id,
            index: 0,
            time_unit: meta.time_unit,
            mark: SnapshotMark::Begin,
            app_version: meta.app_version,
            term_base_log_position: meta.term_base_log_position,
        }
        .encode(&mut buf);
        ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf)?;

        buf.clear();
        ConsensusModuleSnapshot {
            next_session_id: state.next_session_id,
            next_service_session_id: state.next_service_session_id,
            log_service_session_id: state.log_service_session_id,
            pending_message_capacity: state.pending_message_capacity.max(0),
        }
        .encode(&mut buf);
        ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf)?;

        let mut open_sessions: Vec<&CmSnapshotSession> = state.sessions.iter().collect();
        open_sessions.sort_unstable_by_key(|s| s.id);
        for sess in open_sessions {
            buf.clear();
            ClusterSessionSnapshot {
                cluster_session_id: sess.id,
                correlation_id: sess.correlation_id,
                opened_log_position: sess.open_log_position,
                time_of_last_activity: sess.time_of_last_activity_ns,
                close_reason: CloseReason::NullVal,
                response_stream_id: sess.response_stream_id,
                response_channel: sess.response_channel.clone(),
            }
            .encode(&mut buf);
            ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf)?;
        }

        let mut timer_err = None;
        state.timers.for_each_timer(|correlation_id, deadline| {
            if timer_err.is_some() {
                return;
            }
            buf.clear();
            TimerSnapshot {
                correlation_id,
                deadline,
            }
            .encode(&mut buf);
            if let Err(e) = ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf) {
                timer_err = Some(e);
            }
        });
        if let Some(e) = timer_err {
            return Err(e);
        }

        let mut sorted_trackers = state.service_trackers.clone();
        sorted_trackers.sort_unstable_by_key(|t| t.service_id);
        for tracker in sorted_trackers {
            buf.clear();
            PendingMessageTrackerSnapshot {
                next_service_session_id: tracker.next_service_session_id,
                log_service_session_id: tracker.log_service_session_id,
                pending_message_capacity: tracker.pending_message_capacity.max(0),
                service_id: tracker.service_id,
            }
            .encode(&mut buf);
            ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf)?;
        }

        buf.clear();
        SnapshotMarker {
            type_id: CM_SNAPSHOT_TYPE_ID,
            log_position: meta.log_position,
            leadership_term_id: meta.leadership_term_id,
            index: 0,
            time_unit: meta.time_unit,
            mark: SnapshotMark::End,
            app_version: meta.app_version,
            term_base_log_position: meta.term_base_log_position,
        }
        .encode(&mut buf);
        let mut end_pos = ConsensusModuleAgent::offer_log_blocking(&mut pub_, &buf)?;
        on_extension(&mut pub_)?;
        end_pos = end_pos.max(pub_.position());

        let deadline = Instant::now() + timeout;
        while counters.get_counter_value(cid).unwrap_or(0) < end_pos {
            if aeron.is_closed() || Instant::now() >= deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM snapshot recording completion".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        Ok(())
    })();

    let _ = pub_.close();
    let _ = archive.stop_recording_by_identity(recording_id);
    write_res?;
    Ok(recording_id)
}

pub(crate) type CmSnapshotLoadResult = Result<(CmSnapshotState, Option<(i64, Subscription, Arc<Image>)>)>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_cm_snapshot_state(
    archive: &mut AeronArchive,
    recording_id: i64,
    service_count: usize,
    replay_channel: &str,
    replay_stream_id: i32,
    now_ns: i64,
    timeout: Duration,
    keep_replay_open: bool,
) -> CmSnapshotLoadResult {
    let (replay_sid, sub) = archive.replay(
        recording_id,
        0,
        NULL_LENGTH,
        replay_channel,
        replay_stream_id,
    )?;
    let deadline = Instant::now() + timeout;
    let image = loop {
        if let Some(img) = sub.image_by_session_id(replay_sid as i32) {
            break img;
        }
        if Instant::now() >= deadline {
            let _ = archive.stop_replay(replay_sid);
            let _ = sub.close();
            return Err(ClusterError::Timeout(
                "timed out waiting for CM snapshot replay".into(),
            ));
        }
        std::thread::sleep(Duration::from_micros(200));
    };

    let state = RefCell::new(CmSnapshotState::new(service_count, 0));
    let seen_trackers = RefCell::new(vec![false; service_count]);
    let decode_err: RefCell<Option<ClusterError>> = RefCell::new(None);
    let seen_begin = Cell::new(false);
    let seen_end = Cell::new(false);

    let mut assembler = ImageControlledFragmentAssembler::with_max_message_length(
        |data, _header| {
            if decode_err.borrow().is_some() {
                return ControlledAction::Break;
            }
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id != CLUSTER_SCHEMA_ID {
                    return ControlledAction::Continue;
                }
                if sh.template_id == TEMPLATE_SNAPSHOT_MARKER {
                    if let Ok(m) = SnapshotMarker::decode(data) {
                        if m.mark == SnapshotMark::Begin {
                            seen_begin.set(true);
                        } else if m.mark == SnapshotMark::End && seen_begin.get() {
                            seen_end.set(true);
                            return ControlledAction::Break;
                        }
                    }
                    return ControlledAction::Continue;
                }
                if !seen_begin.get() {
                    return ControlledAction::Continue;
                }
                match sh.template_id {
                    TEMPLATE_SNAPSHOT_MARKER => {}
                TEMPLATE_CONSENSUS_MODULE => match ConsensusModuleSnapshot::decode(data) {
                    Ok(cm) => {
                        if cm.pending_message_capacity < 0 {
                            *decode_err.borrow_mut() = Some(ClusterError::InvalidState(format!(
                                "invalid negative pending_message_capacity={} in CM snapshot",
                                cm.pending_message_capacity
                            )));
                            return ControlledAction::Break;
                        }
                        let mut st = state.borrow_mut();
                        st.next_session_id = cm.next_session_id.max(1);
                        if cm.next_service_session_id < 0 {
                            st.next_service_session_id = cm.next_service_session_id;
                        }
                        if cm.log_service_session_id < 0 {
                            st.log_service_session_id = cm.log_service_session_id;
                        }
                        st.pending_message_capacity = cm.pending_message_capacity;
                        let seen = seen_trackers.borrow();
                        let next_svc_sid = st.next_service_session_id;
                        let log_svc_sid = st.log_service_session_id;
                        for (idx, tracker) in st.service_trackers.iter_mut().enumerate() {
                            if !seen[idx] {
                                tracker.next_service_session_id = next_svc_sid;
                                tracker.log_service_session_id = log_svc_sid;
                                tracker.pending_message_capacity = cm.pending_message_capacity;
                            }
                        }
                    }
                    Err(e) => {
                        *decode_err.borrow_mut() = Some(e);
                        return ControlledAction::Break;
                    }
                },
                TEMPLATE_CLUSTER_SESSION => match ClusterSessionSnapshot::decode(data) {
                    Ok(s) => {
                        let mut st = state.borrow_mut();
                        st.upsert_session(CmSnapshotSession {
                            id: s.cluster_session_id,
                            correlation_id: s.correlation_id,
                            response_stream_id: s.response_stream_id,
                            response_channel: s.response_channel,
                            open_log_position: s.opened_log_position,
                            time_of_last_activity_ns: now_ns,
                        });
                    }
                    Err(e) => {
                        *decode_err.borrow_mut() = Some(e);
                        return ControlledAction::Break;
                    }
                },
                TEMPLATE_TIMER => match TimerSnapshot::decode(data) {
                    Ok(t) => {
                        state.borrow_mut().timers.schedule_timer(t.correlation_id, t.deadline);
                    }
                    Err(e) => {
                        *decode_err.borrow_mut() = Some(e);
                        return ControlledAction::Break;
                    }
                },
                TEMPLATE_PENDING_MESSAGE_TRACKER => {
                    match PendingMessageTrackerSnapshot::decode(data) {
                        Ok(t) => {
                            if t.service_id < 0 || (t.service_id as usize) >= service_count {
                                *decode_err.borrow_mut() = Some(ClusterError::InvalidState(format!(
                                    "invalid PendingMessageTrackerSnapshot service_id={} for service_count={service_count}",
                                    t.service_id
                                )));
                                return ControlledAction::Break;
                            }
                            if t.pending_message_capacity < 0 {
                                *decode_err.borrow_mut() = Some(ClusterError::InvalidState(format!(
                                    "invalid negative PendingMessageTrackerSnapshot capacity={} for service_id={}",
                                    t.pending_message_capacity, t.service_id
                                )));
                                return ControlledAction::Break;
                            }
                            let idx = t.service_id as usize;
                            seen_trackers.borrow_mut()[idx] = true;
                            let mut st = state.borrow_mut();
                            st.service_trackers[idx] = PendingTrackerState {
                                service_id: t.service_id,
                                next_service_session_id: t.next_service_session_id,
                                log_service_session_id: t.log_service_session_id,
                                pending_message_capacity: t.pending_message_capacity,
                            };
                            if t.next_service_session_id < 0
                                && (st.next_service_session_id == SERVICE_SESSION_ID_BASE + 1
                                    || t.next_service_session_id > st.next_service_session_id)
                            {
                                st.next_service_session_id = t.next_service_session_id;
                            }
                            if t.log_service_session_id < 0
                                && (st.log_service_session_id == SERVICE_SESSION_ID_BASE
                                    || t.log_service_session_id > st.log_service_session_id)
                            {
                                st.log_service_session_id = t.log_service_session_id;
                            }
                        }
                        Err(e) => {
                            *decode_err.borrow_mut() = Some(e);
                            return ControlledAction::Break;
                        }
                    }
                }
                _ => {}
            }
        }
        ControlledAction::Continue
        },
        0,
        crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH,
    );

    while !seen_end.get() && decode_err.borrow().is_none() {
        let n = image.controlled_poll(|data, header| assembler.on_fragment(data, header), 1);
        if n == 0 {
            if image.is_end_of_stream() || image.is_closed() {
                break;
            }
            if Instant::now() >= deadline {
                drop(assembler);
                drop(image);
                let _ = archive.stop_replay(replay_sid);
                let _ = sub.close();
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM snapshot end marker".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    drop(assembler);

    if let Some(err) = decode_err.into_inner() {
        drop(image);
        let _ = archive.stop_replay(replay_sid);
        let _ = sub.close();
        return Err(err);
    }
    if !seen_end.get() {
        drop(image);
        let _ = archive.stop_replay(replay_sid);
        let _ = sub.close();
        return Err(ClusterError::InvalidState(
            "truncated CM snapshot stream: missing SnapshotMarker::End".into(),
        ));
    }

    let final_state = state.into_inner();
    if keep_replay_open {
        Ok((final_state, Some((replay_sid, sub, image))))
    } else {
        drop(image);
        let _ = archive.stop_replay(replay_sid);
        let _ = sub.close();
        Ok((final_state, None))
    }
}

/// Configuration context for [`ConsensusModule`].
#[derive(Clone)]
pub struct ConsensusModuleContext {
    pub cluster_id: i32,
    pub member_id: i32,
    pub appointed_leader_id: i32,
    pub service_count: i32,
    pub app_version: i32,
    pub aeron_dir: PathBuf,
    pub cluster_dir: PathBuf,
    pub cluster_members: String,
    pub ingress_channel: String,
    pub ingress_stream_id: i32,
    pub consensus_channel: String,
    pub consensus_stream_id: i32,
    pub log_channel: String,
    pub log_stream_id: i32,
    pub service_channel: String,
    pub service_stream_id: i32,
    pub consensus_module_channel: String,
    pub consensus_module_stream_id: i32,
    pub snapshot_channel: String,
    pub snapshot_stream_id: i32,
    pub replay_channel: String,
    pub replay_stream_id: i32,
    pub replication_channel: String,
    pub src_response_channel: String,
    pub archive_control_request_channel: String,
    pub archive_control_request_stream_id: i32,
    pub archive_control_response_channel: String,
    pub archive_control_response_stream_id: i32,
    pub session_timeout_ns: i64,
    pub startup_canvass_timeout_ns: i64,
    pub election_timeout_ns: i64,
    pub leader_heartbeat_interval_ns: i64,
    pub leader_heartbeat_timeout_ns: i64,
    pub time_unit: ClusterTimeUnit,
    pub file_sync_level: u8,
    pub delete_dir_on_start: bool,
    pub error_buffer_length: usize,
    pub liveness_timeout_ms: u64,
    pub authenticator: Arc<dyn Authenticator>,
    pub authorisation_service: Arc<dyn AuthorisationService>,
    pub accept_standby_snapshots: bool,
    pub standby_snapshot_notification_processing_delay_ns: i64,
    pub fail_on_standby_snapshot_replication_error: bool,
    pub close_recovered_sessions_on_start: bool,
    pub standby_member_ids: Vec<i32>,
    pub member_endpoints: Option<String>,
    pub snapshot_replication_timeout_ns: i64,
    pub cycle_threshold_ns: i64,
    pub snapshot_duration_threshold_ns: i64,
    pub pending_message_capacity: i32,
    pub require_hostname_endpoints: bool,
    pub slow_tick_interval_ns: i64,
    pub consensus_module_extension_name: Option<String>,
    pub consensus_module_extension_factory: Option<ConsensusModuleExtensionFactory>,
    pub epoch_clock: Arc<dyn EpochClock>,
    pub nano_clock: Arc<dyn NanoClock>,
}

impl Default for ConsensusModuleContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsensusModuleContext {
    pub fn new() -> Self {
        Self {
            cluster_id: 0,
            member_id: 0,
            appointed_leader_id: NULL_VALUE,
            service_count: 1,
            app_version: 1,
            aeron_dir: aeron_common::channel_uri::default_aeron_dir(),
            cluster_dir: PathBuf::from("aeron-cluster"),
            cluster_members: String::new(),
            ingress_channel: IPC_CHANNEL.to_string(),
            ingress_stream_id: INGRESS_STREAM_ID_DEFAULT,
            consensus_channel: "aeron:udp".to_string(),
            consensus_stream_id: CONSENSUS_STREAM_ID_DEFAULT,
            log_channel: IPC_CHANNEL.to_string(),
            log_stream_id: LOG_STREAM_ID_DEFAULT,
            service_channel: IPC_CHANNEL.to_string(),
            service_stream_id: SERVICE_STREAM_ID_DEFAULT,
            consensus_module_channel: IPC_CHANNEL.to_string(),
            consensus_module_stream_id: CONSENSUS_MODULE_STREAM_ID_DEFAULT,
            snapshot_channel: IPC_CHANNEL.to_string(),
            snapshot_stream_id: CM_SNAPSHOT_STREAM_ID_DEFAULT,
            replay_channel: IPC_CHANNEL.to_string(),
            replay_stream_id: REPLAY_STREAM_ID_DEFAULT,
            replication_channel: String::new(),
            src_response_channel: String::new(),
            archive_control_request_channel: IPC_CHANNEL.to_string(),
            archive_control_request_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            archive_control_response_channel: IPC_CHANNEL.to_string(),
            archive_control_response_stream_id: CONTROL_RESPONSE_STREAM_ID_DEFAULT,
            session_timeout_ns: 10_000_000_000,
            startup_canvass_timeout_ns: 400_000_000,
            election_timeout_ns: 1_000_000_000,
            leader_heartbeat_interval_ns: 100_000_000,
            leader_heartbeat_timeout_ns: 1_500_000_000,
            time_unit: ClusterTimeUnit::Millis,
            file_sync_level: 0,
            delete_dir_on_start: false,
            error_buffer_length: 1024 * 1024,
            liveness_timeout_ms: 10_000,
            authenticator: Arc::new(DefaultAuthenticator),
            authorisation_service: Arc::new(AllowBackupAndStandbyAuthorisationService),
            accept_standby_snapshots: false,
            standby_snapshot_notification_processing_delay_ns: 0,
            fail_on_standby_snapshot_replication_error: false,
            close_recovered_sessions_on_start: false,
            standby_member_ids: Vec::new(),
            member_endpoints: None,
            snapshot_replication_timeout_ns: DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS,
            cycle_threshold_ns: 100_000_000,
            snapshot_duration_threshold_ns: 1_000_000_000,
            pending_message_capacity: 0,
            require_hostname_endpoints: false,
            slow_tick_interval_ns: 10_000_000,
            consensus_module_extension_name: None,
            consensus_module_extension_factory: None,
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
        }
    }

    pub fn cluster_id(mut self, id: i32) -> Self {
        self.cluster_id = id;
        self
    }

    pub fn member_id(mut self, id: i32) -> Self {
        self.member_id = id;
        self
    }

    pub fn appointed_leader_id(mut self, id: i32) -> Self {
        self.appointed_leader_id = id;
        self
    }

    pub fn service_count(mut self, count: i32) -> Self {
        self.service_count = count;
        self
    }

    pub fn aeron_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_dir = dir.into();
        self
    }

    pub fn cluster_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cluster_dir = dir.into();
        self
    }

    pub fn cluster_members(mut self, members: impl Into<String>) -> Self {
        self.cluster_members = members.into();
        self
    }

    pub fn ingress_channel(mut self, ch: impl Into<String>) -> Self {
        self.ingress_channel = ch.into();
        self
    }

    pub fn log_channel(mut self, ch: impl Into<String>) -> Self {
        self.log_channel = ch.into();
        self
    }

    pub fn replication_channel(mut self, ch: impl Into<String>) -> Self {
        self.replication_channel = ch.into();
        self
    }

    pub fn src_response_channel(mut self, ch: impl Into<String>) -> Self {
        self.src_response_channel = ch.into();
        self
    }

    pub fn session_timeout_ns(mut self, ns: i64) -> Self {
        self.session_timeout_ns = ns;
        self
    }

    pub fn leader_heartbeat_timeout_ns(mut self, ns: i64) -> Self {
        self.leader_heartbeat_timeout_ns = ns;
        self
    }

    pub fn election_timeout_ns(mut self, ns: i64) -> Self {
        self.election_timeout_ns = ns;
        self
    }

    pub fn startup_canvass_timeout_ns(mut self, ns: i64) -> Self {
        self.startup_canvass_timeout_ns = ns;
        self
    }

    pub fn delete_dir_on_start(mut self, val: bool) -> Self {
        self.delete_dir_on_start = val;
        self
    }

    pub fn authenticator(mut self, auth: Arc<dyn Authenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    pub fn authorisation_service(mut self, svc: Arc<dyn AuthorisationService>) -> Self {
        self.authorisation_service = svc;
        self
    }

    pub fn accept_standby_snapshots(mut self, accept: bool) -> Self {
        self.accept_standby_snapshots = accept;
        self
    }

    pub fn standby_snapshot_notification_processing_delay_ns(mut self, delay_ns: i64) -> Self {
        self.standby_snapshot_notification_processing_delay_ns = delay_ns;
        self
    }

    pub fn fail_on_standby_snapshot_replication_error(mut self, fail: bool) -> Self {
        self.fail_on_standby_snapshot_replication_error = fail;
        self
    }

    pub fn close_recovered_sessions_on_start(mut self, close: bool) -> Self {
        self.close_recovered_sessions_on_start = close;
        self
    }

    pub fn standby_member_ids(mut self, ids: Vec<i32>) -> Self {
        self.standby_member_ids = ids;
        self
    }

    pub fn member_endpoints(mut self, endpoints: impl Into<String>) -> Self {
        let s = endpoints.into();
        let trimmed = s.trim().to_string();
        self.member_endpoints = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    pub fn cycle_threshold_ns(mut self, threshold_ns: i64) -> Self {
        self.cycle_threshold_ns = threshold_ns;
        self
    }

    pub fn snapshot_duration_threshold_ns(mut self, threshold_ns: i64) -> Self {
        self.snapshot_duration_threshold_ns = threshold_ns;
        self
    }

    pub fn snapshot_replication_timeout_ns(mut self, timeout_ns: i64) -> Self {
        self.snapshot_replication_timeout_ns = timeout_ns;
        self
    }

    pub fn pending_message_capacity(mut self, capacity: i32) -> Self {
        self.pending_message_capacity = capacity;
        self
    }

    pub fn require_hostname_endpoints(mut self, require: bool) -> Self {
        self.require_hostname_endpoints = require;
        self
    }

    pub fn slow_tick_interval_ns(mut self, interval_ns: i64) -> Self {
        self.slow_tick_interval_ns = interval_ns;
        self
    }

    pub fn consensus_module_extension_name(mut self, name: impl Into<String>) -> Self {
        self.consensus_module_extension_name = Some(name.into());
        self
    }

    pub fn consensus_module_extension(mut self, factory: ConsensusModuleExtensionFactory) -> Self {
        self.consensus_module_extension_factory = Some(factory);
        self
    }

    pub fn apply_property_store(&mut self, store: &PropertyStore) {
        if let Some(members) = store.get("aeron.cluster.members") {
            let trimmed = members.trim();
            if !trimmed.is_empty() {
                self.cluster_members = trimmed.to_string();
            }
        }
        if let Ok(accept) = store.get_bool(
            "aeron.cluster.accept.standby.snapshots",
            self.accept_standby_snapshots,
        ) {
            self.accept_standby_snapshots = accept;
        }
        if let Ok(delay_ns) = store.get_duration_ns(
            "aeron.cluster.standby.snapshot.notification.processing.delay",
            self.standby_snapshot_notification_processing_delay_ns,
        ) {
            self.standby_snapshot_notification_processing_delay_ns = delay_ns;
        }
        if let Ok(fail) = store.get_bool(
            "aeron.cluster.fail.on.standby.snapshot.replication.error",
            self.fail_on_standby_snapshot_replication_error,
        ) {
            self.fail_on_standby_snapshot_replication_error = fail;
        }
        if let Ok(close) = store.get_bool(
            "aeron.cluster.close.recovered.sessions.on.start",
            self.close_recovered_sessions_on_start,
        ) {
            self.close_recovered_sessions_on_start = close;
        }
        if let Some(eps) = store.get("aeron.cluster.member.endpoints") {
            let trimmed = eps.trim();
            self.member_endpoints = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(raw_ids) = store.get("aeron.cluster.standby.member.ids") {
            let parsed: std::result::Result<Vec<i32>, _> = raw_ids
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<i32>())
                .collect();
            if let Ok(ids) = parsed {
                self.standby_member_ids = ids;
            }
        }
        if let Ok(cycle_ns) =
            store.get_duration_ns("aeron.cluster.cycle.threshold", self.cycle_threshold_ns)
        {
            self.cycle_threshold_ns = cycle_ns;
        }
        if let Some(name) = store.get(EXTENSION_PROPERTY_NAME) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                self.consensus_module_extension_name = Some(trimmed.to_string());
            }
        }
        if let Ok(ns) = store.get_duration_ns(
            "aeron.cluster.snapshot.replication.timeout",
            self.snapshot_replication_timeout_ns,
        ) {
            self.snapshot_replication_timeout_ns = ns;
        }
        if let Ok(cap) = store.get_i32(
            "aeron.cluster.pending.message.capacity",
            self.pending_message_capacity,
        ) {
            self.pending_message_capacity = cap;
        }
        if let Ok(req) = store.get_bool(
            "aeron.cluster.require.hostname.endpoints",
            self.require_hostname_endpoints,
        ) {
            self.require_hostname_endpoints = req;
        }
    }

    pub fn conclude(&mut self) -> Result<()> {
        if let Some(ref name) = self.consensus_module_extension_name {
            if self.consensus_module_extension_factory.is_none() {
                if let Some(factory) = lookup_extension_factory(name) {
                    self.consensus_module_extension_factory = Some(factory);
                } else {
                    return Err(ClusterError::Configuration(format!(
                        "no ConsensusModuleExtension factory registered for '{name}'"
                    )));
                }
            }
        }
        if self.pending_message_capacity < 0 {
            return Err(ClusterError::Configuration(format!(
                "pending_message_capacity must be >= 0, got {}",
                self.pending_message_capacity
            )));
        }
        if self.snapshot_replication_timeout_ns <= 0 {
            return Err(ClusterError::Configuration(format!(
                "snapshot_replication_timeout_ns must be > 0, got {}",
                self.snapshot_replication_timeout_ns
            )));
        }
        if !self.standby_member_ids.is_empty() {
            let mut seen = std::collections::HashSet::new();
            for &id in &self.standby_member_ids {
                if !seen.insert(id) {
                    return Err(ClusterError::Configuration(format!(
                        "duplicate member_id={id} in standby_member_ids"
                    )));
                }
            }
            if !self.cluster_members.trim().is_empty() {
                let members = ClusterMember::parse(&self.cluster_members)?;
                for m in &members {
                    if seen.contains(&m.id) {
                        return Err(ClusterError::Configuration(format!(
                            "standby_member_ids overlaps with voting cluster_members id={}",
                            m.id
                        )));
                    }
                }
            }
        }
        if self.require_hostname_endpoints && !self.cluster_members.trim().is_empty() {
            let members = ClusterMember::parse(&self.cluster_members)?;
            let hits = ClusterMember::find_ip_literal_endpoints(&members);
            if !hits.is_empty() {
                let details: Vec<String> = hits
                    .into_iter()
                    .map(|(id, field, ep)| format!("member={id} {field}={ep}"))
                    .collect();
                return Err(ClusterError::Configuration(format!(
                    "clusterMembers must use hostnames instead of IP literals: {}",
                    details.join(", ")
                )));
            }
        }
        if self.consensus_module_extension_factory.is_some() && self.service_count != 0 {
            return Err(ClusterError::Configuration(
                "service count must be zero when ConsensusModuleExtension is enabled".into(),
            ));
        }
        if self.consensus_module_extension_factory.is_none() && self.service_count == 0 {
            return Err(ClusterError::Configuration(
                "zero services are only supported when ConsensusModuleExtension is enabled".into(),
            ));
        }
        if self.delete_dir_on_start && self.cluster_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.cluster_dir);
        }
        std::fs::create_dir_all(&self.cluster_dir)?;
        Ok(())
    }

    fn archive_context(&self) -> AeronArchiveContext {
        AeronArchiveContext::new()
            .aeron_directory_name(self.aeron_dir.to_string_lossy().as_ref())
            .control_request_channel(&self.archive_control_request_channel)
            .control_request_stream_id(self.archive_control_request_stream_id)
            .control_response_channel(&self.archive_control_response_channel)
            .control_response_stream_id(self.archive_control_response_stream_id)
    }
}

const MAX_EXTENSION_EGRESS_PER_SESSION: usize = 4096;

/// Core ConsensusModule state machine and Raft agent.
pub struct ConsensusModuleAgent {
    ctx: ConsensusModuleContext,
    aeron: Arc<Aeron>,
    archive: AeronArchive,
    counters: ClusterCounters,
    _recovery_state: Counter,
    mark_file: ClusterMarkFile,
    node_state: NodeStateFile,
    recording_log: RecordingLog,

    members: Vec<ClusterMember>,
    role: ClusterRole,
    leadership_term_id: i64,
    term_base_log_position: i64,
    appended_position: i64,
    durable_append_position: i64,
    commit_position: i64,
    leader_member_id: i32,
    log_session_id: i32,
    log_recording_id: i64,
    log_recording_subscription_id: i64,

    ingress_subscription: Option<Subscription>,
    ingress_assembler: crate::codecs::SessionAssembler,
    consensus_subscription: Subscription,
    consensus_assembler: crate::codecs::SessionAssembler,
    service_publication: ExclusivePublication,
    cm_subscription: Subscription,
    cm_assembler: crate::codecs::SessionAssembler,

    leader_publication: Option<Arc<Mutex<ExclusivePublication>>>,
    leader_log_subscription: Option<Arc<Subscription>>,
    follower_subscription: Option<Subscription>,
    recording_pos_counter_id: i32,

    election: Option<Election>,
    timers: IndexedHeapTimerService,
    sessions: Prim2ObjectHashMap<i64, ConsensusSession>,
    next_session_id: i64,
    next_service_session_id: i64,
    log_service_session_id: i64,
    service_trackers: Vec<PendingTrackerState>,

    pending_snapshot: Option<PendingSnapshot>,
    pending_termination: Option<PendingTermination>,
    pending_standby_snapshots: Vec<PendingStandbySnapshot>,
    pending_backup_responses: PendingOutboundQueue,
    pending_control_auth: Vec<PendingControlAuth>,
    close_recovered_sessions_pending: bool,
    pending_service_messages: VecDeque<(Option<usize>, Vec<u8>)>,
    initial_service_acks: Vec<bool>,

    extension: Option<Box<dyn ConsensusModuleExtension>>,
    control_handle: ConsensusControlHandle,
    slow_tick_deadline_ns: i64,
    term_entry_log_position: i64,
    extension_applied_log_position: i64,
    ingress_controlled_assembler: crate::codecs::SessionAssembler,
    follower_controlled_builders: Prim2ObjectHashMap<i64, (Vec<u8>, i32)>,
    pending_egress_retry: HashMap<i64, VecDeque<Vec<u8>>>,
    pending_egress_order: VecDeque<i64>,
    pending_close_ids: Vec<i64>,
    cached_ingress_endpoints: String,
    quorum_buf: Vec<i64>,
    consensus_msgs: Vec<(i64, Vec<u8>)>,
    consensus_pool: Vec<Vec<u8>>,
    pending_open_sessions: usize,
    last_persisted_commit_position: i64,

    last_leader_contact_ns: i64,
    next_heartbeat_ns: i64,
    mark_update_deadline_ns: i64,
    suspended: bool,
    shutdown_after_snapshot: bool,
    terminated: bool,
    encode_buf: Vec<u8>,
}

fn position_log_channel(
    base_log_ch: &str,
    position: i64,
    initial_term_id: i32,
    term_length: usize,
    mtu_length: Option<i32>,
) -> Result<String> {
    let mut uri = ChannelUri::parse(base_log_ch)?;
    uri.initial_position(position, initial_term_id, term_length)?;
    if let Some(mtu) = mtu_length {
        uri.put(MTU_LENGTH_PARAM_NAME, mtu.max(1408).to_string())?;
    }
    Ok(uri.to_string())
}

struct HostView<'a> {
    ctx: &'a ConsensusModuleContext,
    aeron: &'a Aeron,
    archive: &'a mut AeronArchive,
    counters: &'a ClusterCounters,
    mark_file: &'a mut ClusterMarkFile,
    node_state: &'a mut NodeStateFile,
    recording_log: &'a mut RecordingLog,
    service_publication: &'a mut ExclusivePublication,
    cm_subscription: &'a Subscription,
    cm_assembler: &'a mut crate::codecs::SessionAssembler,
    sessions: &'a mut Prim2ObjectHashMap<i64, ConsensusSession>,
    timers: &'a mut IndexedHeapTimerService,
    next_session_id: &'a mut i64,
    extension: &'a mut Option<Box<dyn ConsensusModuleExtension>>,
    control_handle: &'a ConsensusControlHandle,
    role: &'a mut ClusterRole,
    services_ready: bool,
    aux_msgs: &'a mut Vec<(u16, i64, Vec<u8>)>,
}

impl<'a> HostView<'a> {
    fn resolve_fresh_log_term_length(
        &self,
        base_log_ch: &str,
        recovery_plan: &RecoveryPlan,
    ) -> Result<usize> {
        let log_uri = ChannelUri::parse(&self.ctx.log_channel)?;
        if let Some(raw_len) = log_uri.get(TERM_LENGTH_PARAM_NAME) {
            let parsed = parse_size(raw_len)?;
            let term_length = usize::try_from(parsed).map_err(|_| {
                ClusterError::Configuration(format!("term-length overflow: {raw_len}"))
            })?;
            check_term_length(term_length)?;
            return Ok(term_length);
        }

        if let Some(ref log) = recovery_plan.log {
            if let Ok(len) = usize::try_from(log.term_buffer_length) {
                if check_term_length(len).is_ok() {
                    return Ok(len);
                }
            }
        }

        let mut probe_uri = ChannelUri::parse(base_log_ch)?;
        for param in [
            SESSION_ID_PARAM_NAME,
            INITIAL_TERM_ID_PARAM_NAME,
            TERM_ID_PARAM_NAME,
            TERM_OFFSET_PARAM_NAME,
        ] {
            probe_uri.remove(param);
        }
        probe_uri.put(LINGER_PARAM_NAME, "0ns")?;
        let mut probe = self
            .aeron
            .add_exclusive_publication(&probe_uri.to_string(), self.ctx.log_stream_id)?;
        let term_length = probe.term_buffer_length();
        let _ = probe.close();
        Ok(term_length)
    }
}

impl<'a> ElectionHost for HostView<'a> {
    fn aeron(&self) -> &Aeron {
        self.aeron
    }
    fn counters(&self) -> &ClusterCounters {
        self.counters
    }
    fn archive(&mut self) -> &mut AeronArchive {
        self.archive
    }
    fn recording_log(&mut self) -> &mut RecordingLog {
        self.recording_log
    }
    fn node_state(&mut self) -> &mut NodeStateFile {
        self.node_state
    }
    fn mark_file(&mut self) -> &mut ClusterMarkFile {
        self.mark_file
    }
    fn consensus_channel(&self) -> &str {
        &self.ctx.consensus_channel
    }
    fn consensus_stream_id(&self) -> i32 {
        self.ctx.consensus_stream_id
    }
    fn log_channel(&self) -> &str {
        &self.ctx.log_channel
    }
    fn log_stream_id(&self) -> i32 {
        self.ctx.log_stream_id
    }
    fn replication_channel(&self) -> &str {
        &self.ctx.replication_channel
    }
    fn src_response_channel(&self) -> &str {
        &self.ctx.src_response_channel
    }
    fn time_unit(&self) -> ClusterTimeUnit {
        self.ctx.time_unit
    }
    fn app_version(&self) -> i32 {
        self.ctx.app_version
    }
    fn startup_canvass_timeout_ns(&self) -> i64 {
        self.ctx.startup_canvass_timeout_ns
    }
    fn election_timeout_ns(&self) -> i64 {
        self.ctx.election_timeout_ns
    }
    fn leader_heartbeat_interval_ns(&self) -> i64 {
        self.ctx.leader_heartbeat_interval_ns
    }
    fn epoch_ms(&self) -> i64 {
        self.ctx.epoch_clock.time()
    }
    fn are_services_ready(&self) -> bool {
        self.services_ready
    }
    fn create_recovery_plan(&mut self) -> Result<RecoveryPlan> {
        self.recording_log
            .create_recovery_plan(self.archive, self.ctx.service_count.max(0) as usize)
    }

    fn become_leader_init(
        &mut self,
        leadership_term_id: i64,
        term_base_log_position: i64,
        prev_log_recording_id: i64,
        recovery_plan: &RecoveryPlan,
    ) -> Result<(ExclusivePublication, i32, i64, i64, bool, String)> {
        let base_log_ch = if !is_ipc_channel(&self.ctx.log_channel)
            && !self.ctx.log_channel.contains("control-mode=")
        {
            format!(
                "{}?control-mode=manual|ssc=true",
                self.ctx.log_channel.split('?').next().unwrap_or("aeron:udp")
            )
        } else {
            self.ctx.log_channel.clone()
        };

        let mut is_extended = false;
        let pub_channel = if let Some(ref log) = recovery_plan.log {
            if prev_log_recording_id == log.recording_id
                && log.stop_position == term_base_log_position
                && log.stop_position > log.start_position
            {
                let term_length = log.term_buffer_length.max(TERM_MIN_LENGTH as i32) as usize;
                is_extended = true;
                position_log_channel(
                    &base_log_ch,
                    term_base_log_position,
                    log.initial_term_id,
                    term_length,
                    Some(log.mtu_length),
                )?
            } else if term_base_log_position > 0 {
                let term_length =
                    self.resolve_fresh_log_term_length(&base_log_ch, recovery_plan)?;
                position_log_channel(
                    &base_log_ch,
                    term_base_log_position,
                    randomised_int32(),
                    term_length,
                    None,
                )?
            } else {
                base_log_ch.clone()
            }
        } else if term_base_log_position > 0 {
            let term_length =
                self.resolve_fresh_log_term_length(&base_log_ch, recovery_plan)?;
            position_log_channel(
                &base_log_ch,
                term_base_log_position,
                randomised_int32(),
                term_length,
                None,
            )?
        } else {
            base_log_ch.clone()
        };

        let log_pub = self
            .aeron
            .add_exclusive_publication(&pub_channel, self.ctx.log_stream_id)?;
        let log_session_id = log_pub.session_id();
        let rec_ch = ChannelUri::add_session_id(&pub_channel, log_session_id)?;

        let (log_rec_id, rec_sub_id) = if is_extended && prev_log_recording_id != NULL_VALUE_I64 {
            let sub_id = self.archive.extend_recording2(
                prev_log_recording_id,
                &rec_ch,
                self.ctx.log_stream_id,
                SourceLocation::Local,
                false,
            )?;
            (prev_log_recording_id, sub_id)
        } else {
            let sub_id = self.archive.start_recording2(
                &rec_ch,
                self.ctx.log_stream_id,
                SourceLocation::Local,
                false,
            )?;
            let counters = self.aeron.counters_reader();
            let archive_id = self.archive.archive_id();
            let deadline = Instant::now() + Duration::from_secs(5);
            let rec_id = loop {
                let cid = RecordingPos::find_counter_id_by_session(
                    &counters,
                    log_session_id,
                    archive_id,
                );
                if cid != NULL_COUNTER_ID {
                    break RecordingPos::get_recording_id(&counters, cid);
                }
                if Instant::now() >= deadline {
                    return Err(ClusterError::Timeout(
                        "timed out waiting for leader log RecordingPos".into(),
                    ));
                }
                std::thread::sleep(Duration::from_micros(200));
            };
            (rec_id, sub_id)
        };

        self.recording_log.append_term(
            log_rec_id,
            leadership_term_id,
            term_base_log_position,
            self.ctx.epoch_clock.time(),
        )?;

        Ok((log_pub, log_session_id, log_rec_id, rec_sub_id, is_extended, base_log_ch))
    }

    fn notify_services_join_log(
        &mut self,
        log_position: i64,
        max_log_position: i64,
        log_session_id: i32,
        role: ClusterRole,
        log_channel: &str,
    ) -> Result<()> {
        if self.ctx.service_count <= 0 {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(128);
        JoinLog {
            log_position,
            max_log_position,
            member_id: self.ctx.member_id,
            log_session_id,
            log_stream_id: self.ctx.log_stream_id,
            is_startup: true,
            role: role as i32,
            is_standby: false,
            log_channel: log_channel.to_string(),
        }
        .encode(&mut buf);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.service_publication.offer(&buf) {
                Ok(_) => return Ok(()),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ClusterError::Timeout(
                            "timed out sending JoinLog to ClusteredServiceContainer".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
                Err(OfferError::Closed) => return Err(ClusterError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ClusterError::Protocol {
                        code: EventCode::Error,
                        message: "JoinLog max pos".into(),
                    })
                }
            }
        }
    }

    fn replay_local_log(
        &mut self,
        recording_id: i64,
        start_position: i64,
        stop_position: i64,
        _leadership_term_id: i64,
        role: ClusterRole,
    ) -> Result<()> {
        if stop_position <= start_position {
            return Ok(());
        }
        let replay_stream_id = self.ctx.replay_stream_id + 50;
        let replay_len = stop_position - start_position;

        // Phase A: Replay into ConsensusModule to recover sessions and session IDs.
        let (cm_replay_sid, cm_replay_sub) = self.archive.replay(
            recording_id,
            start_position,
            replay_len,
            &self.ctx.replay_channel,
            replay_stream_id,
        )?;

        let deadline = Instant::now() + Duration::from_secs(10);
        let image = loop {
            if let Some(img) = cm_replay_sub.image_by_session_id(cm_replay_sid as i32) {
                break img;
            }
            if Instant::now() >= deadline {
                let _ = self.archive.stop_replay(cm_replay_sid);
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM log replay image".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        };

        let mut fragments = HashMap::<i64, (Vec<u8>, i32)>::new();
        let mut timer_events: Vec<(i64, i64)> = Vec::new();
        let mut prev_frame_end_pos = start_position;
        let ext_applied_at_start = self.control_handle.applied_log_position();
        let no_services = self.ctx.service_count <= 0;
        let mut replay_err: Option<ClusterError> = None;
        let img_corr_id = image.correlation_id();
        while image.position() < stop_position {
            let n = image.bounded_controlled_poll(
                |data, header| {
                    if replay_err.is_some() {
                        return ControlledAction::Break;
                    }
                    let flags = header.flags();
                    let mut assembled_keep: Option<(usize, i32, Vec<u8>)> = None;
                    let is_frag = (flags & UNFRAGMENTED) != UNFRAGMENTED;
                    let payload: &[u8] = if !is_frag {
                        fragments.remove(&img_corr_id);
                        if data.len() > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH {
                            return ControlledAction::Continue;
                        }
                        data
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        if data.len() > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH {
                            fragments.remove(&img_corr_id);
                            return ControlledAction::Continue;
                        }
                        let entry = fragments.entry(img_corr_id).or_insert_with(|| (Vec::new(), -1));
                        entry.0.clear();
                        entry.0.extend_from_slice(data);
                        entry.1 = header.next_term_offset();
                        return ControlledAction::Continue;
                    } else if let Some((buf, next_off)) = fragments.get_mut(&img_corr_id) {
                        if *next_off < 0
                            || header.term_offset() != *next_off
                            || buf.len().saturating_add(data.len())
                                > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH
                        {
                            fragments.remove(&img_corr_id);
                            return ControlledAction::Continue;
                        }
                        let prev_len = buf.len();
                        let prev_next_off = *next_off;
                        buf.extend_from_slice(data);
                        if (flags & END_FRAG_FLAG) != 0 {
                            *next_off = -1;
                            let owned = std::mem::take(buf);
                            fragments.remove(&img_corr_id);
                            assembled_keep = Some((prev_len, prev_next_off, owned));
                            assembled_keep
                                .as_ref()
                                .map(|(_, _, v)| v.as_slice())
                                .unwrap_or(&[])
                        } else {
                            *next_off = header.next_term_offset();
                            return ControlledAction::Continue;
                        }
                    } else {
                        return ControlledAction::Continue;
                    };

                    let mut action = ControlledAction::Continue;
                    if let Ok(sh) = SbeMessageHeader::decode(payload) {
                        if sh.schema_id == CLUSTER_SCHEMA_ID {
                            match sh.template_id {
                                TEMPLATE_SESSION_OPEN_EVENT => {
                                    if let Ok(ev) = SessionOpenEvent::decode(payload) {
                                        *self.next_session_id = (*self.next_session_id)
                                            .max(ev.cluster_session_id.saturating_add(1));
                                        self.control_handle.set_session_principal(
                                            ev.cluster_session_id,
                                            ev.encoded_principal.clone(),
                                        );
                                        self.sessions.put(
                                            ev.cluster_session_id,
                                            ConsensusSession {
                                                id: ev.cluster_session_id,
                                                correlation_id: ev.correlation_id,
                                                response_stream_id: ev.response_stream_id,
                                                response_channel: ev.response_channel,
                                                encoded_principal: ev.encoded_principal,
                                                challenge_token: None,
                                                is_open: true,
                                                open_committed: true,
                                                open_log_position: header.position(),
                                                time_of_last_activity_ns: self
                                                    .ctx
                                                    .nano_clock
                                                    .nano_time(),
                                                ingress_image_correlation_id: None,
                                                response_publication: None,
                                            },
                                        );
                                        if header.position() > ext_applied_at_start {
                                            if let Some(ref mut ext) = *self.extension {
                                                if let Err(e) =
                                                    ext.on_session_opened(ev.cluster_session_id, None)
                                                {
                                                    replay_err = Some(e);
                                                    action = ControlledAction::Break;
                                                }
                                            }
                                        }
                                    }
                                }
                                TEMPLATE_SESSION_CLOSE_EVENT => {
                                    if let Ok(ev) = SessionCloseEvent::decode(payload) {
                                        self.control_handle
                                            .remove_session_principal(ev.cluster_session_id);
                                        if let Some(mut s) =
                                            self.sessions.remove(ev.cluster_session_id)
                                        {
                                            s.close_response();
                                        }
                                        if header.position() > ext_applied_at_start {
                                            if let Some(ref mut ext) = *self.extension {
                                                if let Err(e) = ext.on_session_closed(
                                                    ev.cluster_session_id,
                                                    ev.close_reason,
                                                ) {
                                                    replay_err = Some(e);
                                                    action = ControlledAction::Break;
                                                }
                                            }
                                        }
                                    }
                                }
                                TEMPLATE_TIMER_EVENT => {
                                    if let Ok(ev) = TimerEvent::decode(payload) {
                                        if no_services {
                                            self.timers.cancel_timer(ev.correlation_id);
                                        } else {
                                            timer_events.push((prev_frame_end_pos, ev.correlation_id));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        } else if let Some(ref mut ext) = *self.extension {
                            if header.position() > ext_applied_at_start {
                                let body_len = payload.len().saturating_sub(SBE_MESSAGE_HEADER_LENGTH);
                                match ext.on_log_extension_message(
                                    sh.block_length as usize,
                                    sh.template_id as i32,
                                    sh.schema_id as i32,
                                    sh.version as i32,
                                    payload,
                                    SBE_MESSAGE_HEADER_LENGTH,
                                    body_len,
                                    header,
                                ) {
                                    Ok(act) => action = act,
                                    Err(e) => {
                                        replay_err = Some(e);
                                        action = ControlledAction::Break;
                                    }
                                }
                            }
                        } else {
                            replay_err = Some(ClusterError::InvalidState(format!(
                                "log replay encountered extension schema_id={} without extension",
                                sh.schema_id
                            )));
                            action = ControlledAction::Break;
                        }
                    }

                    if action == ControlledAction::Abort {
                        if let Some((prev_len, prev_next_off, mut owned)) = assembled_keep {
                            owned.truncate(prev_len);
                            fragments.insert(img_corr_id, (owned, prev_next_off));
                        }
                    } else {
                        prev_frame_end_pos = header.position();
                        if prev_frame_end_pos > ext_applied_at_start {
                            self.control_handle
                                .advance_applied_log_position(prev_frame_end_pos);
                        }
                    }
                    action
                },
                stop_position,
                32,
            );
            if let Some(e) = replay_err.take() {
                let _ = self.archive.stop_replay(cm_replay_sid);
                let _ = cm_replay_sub.close();
                return Err(e);
            }
            if n == 0 {
                if image.is_end_of_stream() || image.is_closed() {
                    let final_pos = image.position();
                    let _ = self.archive.stop_replay(cm_replay_sid);
                    let _ = cm_replay_sub.close();
                    if final_pos < stop_position {
                        return Err(ClusterError::InvalidState(format!(
                            "local log replay ended prematurely at {final_pos} < {stop_position}"
                        )));
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = self.archive.stop_replay(cm_replay_sid);
                    let _ = cm_replay_sub.close();
                    return Err(ClusterError::Timeout(
                        "timed out waiting for CM log replay".into(),
                    ));
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        }

        let _ = self.archive.stop_replay(cm_replay_sid);
        let _ = cm_replay_sub.close();

        // Phase B: Replay into ClusteredServiceContainer with causal barriers at TimerEvents.
        let service_count = self.ctx.service_count.max(0) as usize;
        if service_count > 0 {
            let mut segments: Vec<(i64, i64, Vec<i64>)> = Vec::new();
            let mut seg_start = start_position;
            let mut idx = 0usize;
            while idx < timer_events.len() {
                let barrier = timer_events[idx].0;
                let mut batch = Vec::new();
                while idx < timer_events.len() && timer_events[idx].0 == barrier {
                    batch.push(timer_events[idx].1);
                    idx += 1;
                }
                if barrier <= start_position {
                    for corr_id in batch {
                        self.timers.cancel_timer(corr_id);
                    }
                } else {
                    let seg_end = barrier.min(stop_position);
                    segments.push((seg_start, seg_end, batch));
                    seg_start = seg_end;
                }
            }
            if seg_start < stop_position || segments.is_empty() {
                segments.push((seg_start, stop_position, Vec::new()));
            }

            let svc_replay_stream_id = replay_stream_id + 1;
            for (seg_start, seg_end, to_cancel) in segments {
                if seg_end > seg_start {
                    let cur = self.counters.commit_position.get();
                    if seg_end > cur {
                        self.counters.commit_position.atomic().set_ordered(seg_end);
                    }
                    let svc_replay_sid = self.archive.start_replay(
                        recording_id,
                        seg_start,
                        seg_end - seg_start,
                        &self.ctx.replay_channel,
                        svc_replay_stream_id,
                    )?;

                    let mut join_buf = Vec::with_capacity(128);
                    JoinLog {
                        log_position: seg_start,
                        max_log_position: seg_end,
                        member_id: self.ctx.member_id,
                        log_session_id: svc_replay_sid as i32,
                        log_stream_id: svc_replay_stream_id,
                        is_startup: true,
                        role: role as i32,
                        is_standby: false,
                        log_channel: self.ctx.replay_channel.clone(),
                    }
                    .encode(&mut join_buf);
                    ConsensusModuleAgent::offer_log_blocking(self.service_publication, &join_buf)?;

                    let mut ack_req = Vec::with_capacity(32);
                    RequestServiceAck {
                        log_position: seg_end,
                    }
                    .encode(&mut ack_req);
                    ConsensusModuleAgent::offer_log_blocking(self.service_publication, &ack_req)?;

                    let mut acked = vec![false; service_count];
                    let ack_dl = Instant::now() + Duration::from_secs(10);
                    let mut next_ping = Instant::now() + Duration::from_millis(500);
                    while acked.iter().any(|&b| !b) {
                        if Instant::now() >= next_ping {
                            next_ping = Instant::now() + Duration::from_millis(500);
                            let _ = self.archive.ping();
                        }
                        self.cm_assembler.poll(self.cm_subscription, 16, |data, _| {
                            if let Ok(sh) = SbeMessageHeader::decode(data) {
                                if sh.schema_id == CLUSTER_SCHEMA_ID {
                                    match sh.template_id {
                                        TEMPLATE_SERVICE_ACK => {
                                            if let Ok(ack) = ServiceAck::decode(data) {
                                                if ack.log_position >= seg_end {
                                                    let idx = ack.service_id as usize;
                                                    if idx < acked.len() {
                                                        acked[idx] = true;
                                                    }
                                                }
                                            }
                                        }
                                        TEMPLATE_SCHEDULE_TIMER => {
                                            if let Ok(st) = ScheduleTimer::decode(data) {
                                                self.timers
                                                    .schedule_timer(st.correlation_id, st.deadline);
                                            }
                                        }
                                        TEMPLATE_CANCEL_TIMER => {
                                            if let Ok(ct) = CancelTimer::decode(data) {
                                                self.timers.cancel_timer(ct.correlation_id);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        });
                        if Instant::now() >= ack_dl {
                            let _ = self.archive.stop_replay(svc_replay_sid);
                            return Err(ClusterError::Timeout(
                                "timed out waiting for service replay ack".into(),
                            ));
                        }
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    let _ = self.archive.stop_replay(svc_replay_sid);
                }
                for corr_id in to_cancel {
                    self.timers.cancel_timer(corr_id);
                }
            }
        }

        let _ = self.role;
        Ok(())
    }

    fn on_auxiliary_consensus_message(
        &mut self,
        template_id: u16,
        img_corr_id: i64,
        data: &[u8],
        _now_ns: i64,
    ) {
        self.aux_msgs.push((template_id, img_corr_id, data.to_vec()));
    }
}

impl ConsensusModuleAgent {
    pub fn start(mut ctx: ConsensusModuleContext) -> Result<Self> {
        ctx.conclude()?;

        let client_ctx = ClientContext::new().set_aeron_dir(&ctx.aeron_dir);
        let aeron = Arc::new(Aeron::connect(client_ctx)?);
        let mut archive = AeronArchive::connect(ctx.archive_context())?;

        let members = ClusterMember::parse(&ctx.cluster_members)?;
        let election_members = ClusterMember::parse(&ctx.cluster_members)?;
        let self_member = members.iter().find(|m| m.id == ctx.member_id);
        let self_ingress_ep = self_member
            .map(|m| m.ingress_endpoint.clone())
            .unwrap_or_default();
        let self_consensus_ep = self_member
            .map(|m| m.consensus_endpoint.clone())
            .unwrap_or_default();
        if ctx.src_response_channel.trim().is_empty() {
            if let Some(arch_resp_ep) = self_member
                .and_then(|m| m.archive_response_endpoint.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(mut ch) = ChannelUri::parse("aeron:udp") {
                    if ch
                        .put(aeron_common::channel_uri::ENDPOINT_PARAM_NAME, arch_resp_ep)
                        .is_ok()
                    {
                        ctx.src_response_channel = ch.to_string();
                    }
                }
            }
        }

        let ingress_ch = if !is_ipc_channel(&ctx.ingress_channel)
            && !ctx.ingress_channel.contains("endpoint=")
        {
            if !self_ingress_ep.is_empty() {
                format!("aeron:udp?endpoint={self_ingress_ep}")
            } else {
                ctx.ingress_channel.clone()
            }
        } else {
            ctx.ingress_channel.clone()
        };

        let consensus_sub_ch = if !self_consensus_ep.is_empty() && !is_ipc_channel(&ctx.consensus_channel) {
            format!("aeron:udp?endpoint={self_consensus_ep}")
        } else if is_ipc_channel(&ctx.consensus_channel) || members.is_empty() {
            IPC_CHANNEL.to_string()
        } else {
            format!("{}?endpoint=127.0.0.1:0", ctx.consensus_channel)
        };

        let mark_path = ctx.cluster_dir.join("cluster-mark.dat");
        let mark_file = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::ConsensusModule,
            ctx.error_buffer_length,
            ctx.liveness_timeout_ms as i64,
            ctx.epoch_clock.clone(),
            ctx.archive_control_request_stream_id,
            ctx.service_stream_id,
            ctx.consensus_module_stream_id,
            ctx.ingress_stream_id,
            ctx.member_id,
            NULL_VALUE,
            ctx.cluster_id,
            &ctx.aeron_dir.to_string_lossy(),
            &consensus_sub_ch,
            &ingress_ch,
            "",
        )?;

        let node_state = NodeStateFile::open(&ctx.cluster_dir, true, ctx.file_sync_level as i32)?;
        let mut recording_log =
            RecordingLog::open(&ctx.cluster_dir, true, ctx.file_sync_level as i32)?;
        if ctx.accept_standby_snapshots {
            if let Err(e) = replicate_standby_snapshots_with_log(
                &mut recording_log,
                &mut archive,
                ctx.service_count.max(0) as usize,
                &ctx.replication_channel,
                &ctx.src_response_channel,
                Duration::from_nanos(ctx.snapshot_replication_timeout_ns as u64),
            ) {
                let msg = format!("failed to replicate standby snapshots on startup: {e}");
                mark_file.error_log().record(0, &msg);
                eprintln!("{msg}");
                if ctx.fail_on_standby_snapshot_replication_error {
                    return Err(e);
                }
            }
        }
        let recovery_plan =
            recording_log.create_recovery_plan(&mut archive, ctx.service_count.max(0) as usize)?;

        let snapshot_pos = recovery_plan
            .snapshots
            .first()
            .map(|s| s.log_position)
            .unwrap_or(0);
        let snapshot_ts = recovery_plan
            .snapshots
            .first()
            .map(|s| s.timestamp)
            .unwrap_or(0);

        let counters = ClusterCounters::allocate(&aeron, ctx.cluster_id, ctx.accept_standby_snapshots)?;
        let service_snapshot_ids: Vec<i64> = (0..ctx.service_count)
            .map(|sid| {
                recovery_plan
                    .snapshots
                    .iter()
                    .find(|s| s.service_id == sid)
                    .map(|s| s.recording_id)
                    .unwrap_or(NULL_VALUE_I64)
            })
            .collect();
        let recovery_state = RecoveryState::allocate(
            &aeron,
            recovery_plan.last_leadership_term_id,
            snapshot_pos,
            snapshot_ts,
            ctx.cluster_id,
            &service_snapshot_ids,
        )?;

        let mut sessions = Prim2ObjectHashMap::new();
        let mut timers = IndexedHeapTimerService::new();
        let mut next_session_id = 1i64;
        let mut next_service_session_id = SERVICE_SESSION_ID_BASE + 1;
        let mut log_service_session_id = SERVICE_SESSION_ID_BASE;
        let mut service_trackers = PendingTrackerState::defaults_for(
            ctx.service_count.max(0) as usize,
            ctx.pending_message_capacity,
            next_service_session_id,
            log_service_session_id,
        );
        let extension = ctx.consensus_module_extension_factory.as_ref().map(|f| f());

        // Load ConsensusModule snapshot if present in RecoveryPlan.
        let mut snapshot_replay = if let Some(cm_snap) = recovery_plan
            .snapshots
            .iter()
            .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
        {
            Self::load_cm_snapshot(
                &ctx,
                &mut archive,
                cm_snap.recording_id,
                &mut sessions,
                &mut timers,
                &mut next_session_id,
                &mut next_service_session_id,
                &mut log_service_session_id,
                &mut service_trackers,
                extension.is_some(),
            )?
        } else {
            None
        };

        let consensus_subscription =
            aeron.add_subscription(&consensus_sub_ch, ctx.consensus_stream_id)?;
        let service_publication =
            aeron.add_exclusive_publication(&ctx.service_channel, ctx.service_stream_id)?;
        let cm_subscription =
            aeron.add_subscription(&ctx.consensus_module_channel, ctx.consensus_module_stream_id)?;
        let ingress_subscription =
            aeron.add_subscription(&ingress_ch, ctx.ingress_stream_id)?;

        // Update context ingress_channel for listener binding if multi-node.
        ctx.ingress_channel = ingress_ch;

        let service_ack_len = ctx.service_count.max(0) as usize;
        let control_handle = ConsensusControlHandle::new(
            aeron.clone(),
            counters.commit_position.id(),
            ctx.member_id,
            ctx.cluster_id,
            ctx.time_unit,
        );
        control_handle.set_applied_log_position(snapshot_pos.max(0));
        for (sid, sess) in sessions.iter() {
            if !sess.encoded_principal.is_empty() {
                control_handle.set_session_principal(sid, sess.encoded_principal.clone());
            }
        }

        let close_recovered_sessions_pending = ctx.close_recovered_sessions_on_start;
        let cached_ingress_endpoints =
            ClusterMember::encode_ingress_endpoints(&members, ctx.member_id);
        let quorum_buf_cap = members.len().max(8);
        let mut agent = Self {
            ctx: ctx.clone(),
            aeron,
            archive,
            counters,
            _recovery_state: recovery_state,
            mark_file,
            node_state,
            recording_log,
            members,
            role: ClusterRole::Follower,
            leadership_term_id: recovery_plan.last_leadership_term_id,
            term_base_log_position: recovery_plan.last_term_base_log_position,
            appended_position: snapshot_pos.max(0),
            durable_append_position: snapshot_pos.max(0),
            commit_position: recovery_plan.committed_log_position.max(0),
            leader_member_id: NULL_VALUE,
            log_session_id: NULL_VALUE,
            log_recording_id: NULL_VALUE_I64,
            log_recording_subscription_id: NULL_VALUE_I64,
            ingress_subscription: Some(ingress_subscription),
            ingress_assembler: crate::codecs::SessionAssembler::new(),
            consensus_subscription,
            consensus_assembler: crate::codecs::SessionAssembler::new(),
            service_publication,
            cm_subscription,
            cm_assembler: crate::codecs::SessionAssembler::new(),
            leader_publication: None,
            leader_log_subscription: None,
            follower_subscription: None,
            recording_pos_counter_id: NULL_COUNTER_ID,
            election: None,
            timers,
            sessions,
            next_session_id,
            next_service_session_id,
            log_service_session_id,
            service_trackers,
            pending_snapshot: None,
            pending_termination: None,
            pending_standby_snapshots: Vec::new(),
            pending_backup_responses: PendingOutboundQueue::new(MAX_PENDING_BACKUP_RESPONSES),
            pending_control_auth: Vec::new(),
            close_recovered_sessions_pending,
            pending_service_messages: VecDeque::new(),
            initial_service_acks: vec![false; service_ack_len],
            extension,
            control_handle,
            slow_tick_deadline_ns: 0,
            term_entry_log_position: NULL_VALUE_I64,
            extension_applied_log_position: snapshot_pos.max(0),
            ingress_controlled_assembler: crate::codecs::SessionAssembler::new(),
            follower_controlled_builders: Prim2ObjectHashMap::new(),
            pending_egress_retry: HashMap::new(),
            pending_egress_order: VecDeque::new(),
            pending_close_ids: Vec::new(),
            cached_ingress_endpoints,
            quorum_buf: Vec::with_capacity(quorum_buf_cap),
            consensus_msgs: Vec::with_capacity(FRAGMENT_LIMIT),
            consensus_pool: Vec::with_capacity(FRAGMENT_LIMIT),
            pending_open_sessions: 0,
            last_persisted_commit_position: recovery_plan.committed_log_position.max(0),
            last_leader_contact_ns: ctx.nano_clock.nano_time(),
            next_heartbeat_ns: 0,
            mark_update_deadline_ns: 0,
            suspended: false,
            shutdown_after_snapshot: false,
            terminated: false,
            encode_buf: Vec::with_capacity(512),
        };

        agent.counters.module_state.atomic().set_ordered(1); // Active

        let start_res = if agent.extension.is_some() {
            agent.invoke_ext_on_start(snapshot_replay.as_ref().map(|(_, _, img)| img.as_ref()))
        } else {
            Ok(())
        };
        if let Some((replay_sid, sub, image)) = snapshot_replay.take() {
            drop(image);
            let _ = agent.archive.stop_replay(replay_sid);
            let _ = sub.close();
        }
        start_res?;

        let now_ns = agent.ctx.nano_clock.nano_time();
        agent.last_leader_contact_ns = now_ns;
        agent.slow_tick_deadline_ns = now_ns;
        agent.mark_file.signal_ready(agent.ctx.epoch_clock.time());

        // Start initial election.
        agent.election = Some(Election::new(
            true,
            agent.ctx.member_id,
            agent.ctx.appointed_leader_id,
            agent.ctx.cluster_id,
            election_members,
            agent.commit_position,
            snapshot_pos.max(0),
        ));

        Ok(agent)
    }

    #[allow(clippy::too_many_arguments)]
    fn load_cm_snapshot(
        ctx: &ConsensusModuleContext,
        archive: &mut AeronArchive,
        recording_id: i64,
        sessions: &mut Prim2ObjectHashMap<i64, ConsensusSession>,
        timers: &mut IndexedHeapTimerService,
        next_session_id: &mut i64,
        next_service_session_id: &mut i64,
        log_service_session_id: &mut i64,
        service_trackers: &mut Vec<PendingTrackerState>,
        has_extension: bool,
    ) -> Result<Option<(i64, Subscription, Arc<Image>)>> {
        let now_ns = ctx.nano_clock.nano_time();
        let timeout = Duration::from_nanos(ctx.snapshot_replication_timeout_ns as u64);
        let (state, replay_handle) = load_cm_snapshot_state(
            archive,
            recording_id,
            ctx.service_count.max(0) as usize,
            &ctx.replay_channel,
            ctx.replay_stream_id,
            now_ns,
            timeout,
            has_extension,
        )?;
        *next_session_id = state.next_session_id;
        *next_service_session_id = state.next_service_session_id;
        *log_service_session_id = state.log_service_session_id;
        for sess in state.sessions {
            sessions.put(
                sess.id,
                ConsensusSession {
                    id: sess.id,
                    correlation_id: sess.correlation_id,
                    response_stream_id: sess.response_stream_id,
                    response_channel: sess.response_channel,
                    // Upstream ClusterSession SBE omits encodedPrincipal; clients re-supply on reconnect.
                    encoded_principal: Vec::new(),
                    challenge_token: None,
                    is_open: true,
                    open_committed: true,
                    open_log_position: sess.open_log_position,
                    time_of_last_activity_ns: sess.time_of_last_activity_ns,
                    ingress_image_correlation_id: None,
                    response_publication: None,
                },
            );
        }
        *timers = state.timers;
        *service_trackers = state.service_trackers;
        Ok(replay_handle)
    }

    fn poll_initial_service_acks(&mut self) -> usize {
        if self.initial_service_acks.iter().all(|&b| b) {
            return 0;
        }
        let acked = &mut self.initial_service_acks;
        self.cm_assembler.poll(&self.cm_subscription, 16, |data, _| {
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id == CLUSTER_SCHEMA_ID && sh.template_id == TEMPLATE_SERVICE_ACK {
                    if let Ok(ack) = ServiceAck::decode(data) {
                        let idx = ack.service_id as usize;
                        if idx < acked.len() {
                            acked[idx] = true;
                        }
                    }
                }
            }
        })
    }

    pub fn do_work(&mut self) -> Result<usize> {
        if self.terminated {
            return Ok(0);
        }

        let now_ns = self.ctx.nano_clock.nano_time();
        if now_ns >= self.mark_update_deadline_ns {
            self.mark_update_deadline_ns = now_ns + 1_000_000_000;
            self.mark_file
                .update_activity_timestamp(self.ctx.epoch_clock.time());
            let err_obs = self.mark_file.error_log().num_observations() as i64;
            self.counters.error_count.atomic().set_ordered(err_obs);
            let _ = self.archive.ping();
            if self.election.is_none() {
                let _ = self.archive.poll_for_recording_signals();
            }
        }

        let mut work = 0usize;
        let res = match self.do_work_step(now_ns, &mut work) {
            Ok(()) => Ok(work),
            Err(ClusterError::AgentTermination(reason)) => {
                self.mark_file.error_log().record(0, &reason);
                let err_obs = self.mark_file.error_log().num_observations() as i64;
                self.counters.error_count.atomic().set_ordered(err_obs);
                eprintln!("[ConsensusModule] AgentTermination: {reason}");
                self.terminated = true;
                Ok(work)
            }
            Err(e) => Err(e),
        };
        let elapsed = self.ctx.nano_clock.nano_time().saturating_sub(now_ns);
        self.counters
            .max_cycle_time
            .atomic()
            .propose_max_ordered(elapsed);
        if self.ctx.cycle_threshold_ns > 0 && elapsed > self.ctx.cycle_threshold_ns {
            self.counters
                .cycle_time_exceeded
                .atomic()
                .increment_ordered();
        }
        res
    }

    fn do_work_step(&mut self, now_ns: i64, work: &mut usize) -> Result<()> {
        self.pending_control_auth
            .retain(|entry| now_ns < entry.deadline_ns);
        self.refresh_control_handle(now_ns);
        *work += self.drain_control_handle()?;
        *work += self.pending_backup_responses.drain();

        if let Some(mut ext) = self.extension.take() {
            let res = ext.do_work(now_ns);
            self.extension = Some(ext);
            *work += res?;
        }

        if now_ns >= self.slow_tick_deadline_ns {
            self.slow_tick_deadline_ns = now_ns + self.ctx.slow_tick_interval_ns.max(1_000_000);
            if self.commit_position > self.last_persisted_commit_position
                && self
                    .recording_log
                    .commit_log_position(self.leadership_term_id, self.commit_position)
                    .is_ok()
            {
                self.last_persisted_commit_position = self.commit_position;
            }
            if self.election.is_none() && self.role == ClusterRole::Leader && !self.suspended {
                *work += self.check_session_timeouts(now_ns)?;
            }
            if let Some(mut ext) = self.extension.take() {
                let res = ext.slow_tick_work(now_ns);
                self.extension = Some(ext);
                *work += res?;
            }
        }

        if self.election.is_some() {
            *work += self.run_election_step(now_ns)?;
            return Ok(());
        }

        match self.role {
            ClusterRole::Leader => {
                *work += self.poll_consensus_as_leader(now_ns)?;
                if self.election.is_some() {
                    return Ok(());
                }
                if !self.suspended {
                    *work += self.poll_ingress_as_leader(now_ns)?;
                }
                *work += self.poll_service_messages(now_ns)?;
                if !self.suspended {
                    *work += self.poll_timers(now_ns)?;
                }
                *work += self.update_leader_commit_position(now_ns)?;
                if self.members.len() > 1
                    && !has_active_quorum_in_term(
                        &self.members,
                        self.leadership_term_id,
                        now_ns,
                        self.ctx.leader_heartbeat_timeout_ns,
                    )
                {
                    self.start_new_election(now_ns);
                    return Ok(());
                }
                *work += self.check_control_toggle(now_ns)?;
                *work += self.check_pending_snapshot(now_ns)?;
                *work += self.check_pending_standby_snapshots(now_ns)?;
                *work += self.check_pending_termination(now_ns)?;
            }
            ClusterRole::Follower => {
                *work += self.poll_consensus_as_follower(now_ns)?;
                if self.election.is_some() {
                    return Ok(());
                }
                *work += self.poll_ingress_as_follower(now_ns)?;
                *work += self.poll_follower_log(now_ns)?;
                *work += self.poll_service_messages(now_ns)?;
                *work += self.check_pending_snapshot(now_ns)?;
                *work += self.check_pending_standby_snapshots(now_ns)?;
                *work += self.check_pending_termination(now_ns)?;
                if self.members.len() > 1
                    && now_ns - self.last_leader_contact_ns > self.ctx.leader_heartbeat_timeout_ns
                {
                    self.start_new_election(now_ns);
                }
            }
            ClusterRole::Candidate => {
                self.start_new_election(now_ns);
            }
        }

        if self.election.is_none() {
            self.refresh_control_handle(now_ns);
            if let Some(mut ext) = self.extension.take() {
                let res = ext.consensus_work(now_ns);
                self.extension = Some(ext);
                *work += res?;
            }
            self.refresh_control_handle(now_ns);
            *work += self.drain_control_handle()?;
        }

        Ok(())
    }

    fn invoke_ext_on_start(&mut self, snapshot_image: Option<&Image>) -> Result<()> {
        let Some(mut ext) = self.extension.take() else {
            return Ok(());
        };
        let res = {
            let mut ctrl = AgentControl(self);
            ext.on_start(&mut ctrl, snapshot_image)
        };
        self.extension = Some(ext);
        res
    }

    #[inline]
    fn cluster_time(&self) -> i64 {
        match self.ctx.time_unit {
            ClusterTimeUnit::Millis => self.ctx.epoch_clock.time(),
            ClusterTimeUnit::Micros => MicrosecondClusterClock.time(),
            ClusterTimeUnit::Nanos => NanosecondClusterClock.time(),
        }
    }

    fn enqueue_control_response(&mut self, channel: &str, stream_id: i32, payload: Vec<u8>) {
        self.pending_backup_responses
            .enqueue(&self.aeron, channel, stream_id, payload);
    }

    fn dispatch_authorized_control_action(&mut self, action: ControlAuthAction, now_ns: i64) {
        match action {
            ControlAuthAction::BackupQuery(q) => self.handle_backup_query_authorized(&q),
            ControlAuthAction::HeartbeatRequest(req) => {
                self.send_heartbeat_response_authorized(&req)
            }
            ControlAuthAction::StandbySnapshot(msg) => {
                self.on_standby_snapshot_notification_authorized(msg, now_ns)
            }
        }
    }

    fn finish_control_auth(
        &mut self,
        outcome: AuthOutcome,
        entry: PendingControlAuth,
        now_ns: i64,
    ) {
        let allow_ipc_response = entry.allow_ipc_response;
        match outcome {
            AuthOutcome::Authenticated(principal) => {
                if self.ctx.authorisation_service.is_authorised(
                    CLUSTER_SCHEMA_ID as i32,
                    entry.template_id,
                    &principal,
                ) {
                    self.dispatch_authorized_control_action(entry.action, now_ns);
                } else if is_valid_response_channel(&entry.response_channel, allow_ipc_response) {
                    self.send_single_session_event(
                        entry.cluster_session_id,
                        entry.correlation_id,
                        entry.response_stream_id,
                        &entry.response_channel,
                        EventCode::AuthenticationRejected,
                        "authentication rejected",
                    );
                }
            }
            AuthOutcome::Challenge(encoded_challenge) => {
                if entry.response_stream_id == 0
                    || !is_valid_response_channel(&entry.response_channel, allow_ipc_response)
                    || self.pending_control_auth.len() >= MAX_PENDING_CONTROL_AUTH
                {
                    return;
                }
                self.encode_buf.clear();
                Challenge {
                    correlation_id: entry.correlation_id,
                    cluster_session_id: entry.cluster_session_id,
                    encoded_challenge,
                }
                .encode(&mut self.encode_buf);
                self.enqueue_control_response(
                    &entry.response_channel,
                    entry.response_stream_id,
                    self.encode_buf.clone(),
                );
                self.pending_control_auth.push(PendingControlAuth {
                    deadline_ns: now_ns.saturating_add(CONTROL_AUTH_TIMEOUT_NS),
                    ..entry
                });
            }
            AuthOutcome::Rejected => {
                if is_valid_response_channel(&entry.response_channel, allow_ipc_response) {
                    self.send_single_session_event(
                        entry.cluster_session_id,
                        entry.correlation_id,
                        entry.response_stream_id,
                        &entry.response_channel,
                        EventCode::AuthenticationRejected,
                        "authentication rejected",
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn authenticate_control_request(
        &mut self,
        action: ControlAuthAction,
        template_id: u16,
        correlation_id: i64,
        ingress_image_correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
        allow_ipc_response: bool,
        encoded_credentials: &[u8],
        now_ns: i64,
    ) {
        if response_stream_id == 0
            || !is_valid_response_channel(response_channel, allow_ipc_response)
        {
            self.counters.invalid_request_count.atomic().increment_ordered();
            return;
        }
        if self.pending_control_auth.len() >= MAX_PENDING_CONTROL_AUTH {
            self.counters.invalid_request_count.atomic().increment_ordered();
            self.send_single_session_event(
                NULL_VALUE_I64,
                correlation_id,
                response_stream_id,
                response_channel,
                EventCode::AuthenticationRejected,
                "too many pending control challenges",
            );
            return;
        }
        let mut cluster_session_id =
            ((crypto_random_u64() & (i64::MAX as u64)).max(1_000_000_000_000)) as i64;
        let mut probe_attempts = 0usize;
        while self
            .pending_control_auth
            .iter()
            .any(|p| p.cluster_session_id == cluster_session_id)
        {
            probe_attempts += 1;
            if probe_attempts >= 64 {
                self.counters.invalid_request_count.atomic().increment_ordered();
                return;
            }
            cluster_session_id = if cluster_session_id == i64::MAX {
                1_000_000_000_000
            } else {
                cluster_session_id + 1
            };
        }
        let now_ms = self.ctx.epoch_clock.time();
        let outcome = self.ctx.authenticator.on_connect_request(
            cluster_session_id,
            encoded_credentials,
            now_ms,
        );
        self.finish_control_auth(
            outcome,
            PendingControlAuth {
                correlation_id,
                cluster_session_id,
                ingress_image_correlation_id,
                template_id,
                response_stream_id,
                response_channel: response_channel.to_string(),
                allow_ipc_response,
                action,
                deadline_ns: 0,
            },
            now_ns,
        );
    }

    fn try_handle_control_challenge_response(
        &mut self,
        resp: &ChallengeResponse,
        img_corr_id: i64,
        now_ns: i64,
    ) -> bool {
        let Some(pos) = self.pending_control_auth.iter().position(|entry| {
            entry.correlation_id == resp.correlation_id
                && entry.cluster_session_id == resp.cluster_session_id
                && entry.ingress_image_correlation_id == img_corr_id
        }) else {
            return false;
        };
        let entry = self.pending_control_auth.remove(pos);
        let now_ms = self.ctx.epoch_clock.time();
        let outcome = self.ctx.authenticator.on_challenge_response(
            entry.cluster_session_id,
            &resp.encoded_credentials,
            now_ms,
        );
        self.finish_control_auth(outcome, entry, now_ns);
        true
    }

    fn latest_quorum_ack_ns(&self, now_ns: i64) -> i64 {
        if self.role != ClusterRole::Leader {
            return 0;
        }
        if self.members.len() <= 1 {
            return self
                .members
                .iter()
                .find(|m| m.id == self.ctx.member_id)
                .map(|m| m.time_of_last_append_ns)
                .unwrap_or(now_ns);
        }
        if self.members.len() <= 16 {
            let mut ack_times = [0i64; 16];
            let n = self.members.len();
            for (i, m) in self.members.iter().enumerate() {
                ack_times[i] = if m.leadership_term_id == self.leadership_term_id {
                    m.time_of_last_append_ns
                } else {
                    0
                };
            }
            ack_times[..n].sort_unstable_by(|a, b| b.cmp(a));
            let idx = crate::member::quorum_threshold(n).saturating_sub(1);
            return ack_times[..n].get(idx).copied().unwrap_or(0);
        }
        let mut ack_times: Vec<i64> = self
            .members
            .iter()
            .map(|m| {
                if m.leadership_term_id == self.leadership_term_id {
                    m.time_of_last_append_ns
                } else {
                    0
                }
            })
            .collect();
        ack_times.sort_unstable_by(|a, b| b.cmp(a));
        let idx = crate::member::quorum_threshold(self.members.len()).saturating_sub(1);
        ack_times.get(idx).copied().unwrap_or(0)
    }

    fn refresh_control_handle(&self, now_ns: i64) {
        if self.extension.is_none() {
            return;
        }
        let is_leader = self.role == ClusterRole::Leader && self.leader_publication.is_some();
        let visible_commit_pos = match self.pending_snapshot.as_ref() {
            Some(snap) => self.commit_position.min(snap.log_position),
            None => self.commit_position,
        };
        let term_commit_established = is_leader
            && self.term_entry_log_position != NULL_VALUE_I64
            && self.commit_position >= self.term_entry_log_position;
        let latest_ack = self.latest_quorum_ack_ns(now_ns);
        self.control_handle.update_quorum_state_with_term_commit(
            is_leader,
            self.leadership_term_id,
            term_commit_established,
            visible_commit_pos,
            self.cluster_time(),
            latest_ack,
        );
    }

    fn drain_control_handle(&mut self) -> Result<usize> {
        if self.pending_egress_retry.is_empty() && !self.control_handle.has_pending() {
            return Ok(0);
        }
        let mut work = 0usize;
        let mut incoming = VecDeque::new();
        self.control_handle.drain_pending_egress_into(&mut incoming);
        while let Some((sid, frame)) = incoming.pop_front() {
            let queue = self.pending_egress_retry.entry(sid).or_default();
            if queue.len() < MAX_EXTENSION_EGRESS_PER_SESSION {
                let was_empty = queue.is_empty();
                queue.push_back(frame);
                if was_empty {
                    self.pending_egress_order.push_back(sid);
                }
            }
        }

        let rounds = self.pending_egress_order.len();
        for _ in 0..rounds {
            let Some(sid) = self.pending_egress_order.pop_front() else {
                break;
            };
            let Some(mut queue) = self.pending_egress_retry.remove(&sid) else {
                continue;
            };
            let Some(sess) = self.sessions.get_mut(sid) else {
                continue;
            };
            let _ = sess.connect_response(&self.aeron);
            let mut requeue_session = false;
            while let Some(frame) = queue.pop_front() {
                if let Some(pub_) = sess.response_publication.as_mut() {
                    match pub_.offer(&frame) {
                        Ok(_) => work += 1,
                        Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => {
                            queue.push_front(frame);
                            requeue_session = true;
                            break;
                        }
                        Err(OfferError::NotConnected) => {
                            if self.role == ClusterRole::Leader {
                                queue.push_front(frame);
                                requeue_session = true;
                                break;
                            }
                        }
                        Err(_) => {}
                    }
                } else if self.role == ClusterRole::Leader {
                    queue.push_front(frame);
                    requeue_session = true;
                    break;
                }
            }
            if requeue_session && !queue.is_empty() {
                self.pending_egress_retry.insert(sid, queue);
                self.pending_egress_order.push_back(sid);
            }
        }
        let mut close_ids = std::mem::take(&mut self.pending_close_ids);
        self.control_handle.drain_pending_closes_into(&mut close_ids);
        for &sid in &close_ids {
            self.close_session_in_log(sid, CloseReason::ServiceAction)?;
            work += 1;
        }
        close_ids.clear();
        self.pending_close_ids = close_ids;
        Ok(work)
    }

    fn dispatch_auxiliary_consensus_message(
        &mut self,
        template_id: u16,
        img_corr_id: i64,
        data: &[u8],
        now_ns: i64,
    ) {
        let is_ipc_ctrl = is_ipc_channel(&self.ctx.consensus_channel);
        match template_id {
            TEMPLATE_BACKUP_QUERY => {
                if let Ok(msg) = BackupQuery::decode(data) {
                    self.handle_backup_query(&msg, img_corr_id, is_ipc_ctrl, now_ns);
                }
            }
            TEMPLATE_HEARTBEAT_REQUEST => {
                if let Ok(msg) = HeartbeatRequest::decode(data) {
                    self.handle_heartbeat_request(&msg, img_corr_id, now_ns);
                }
            }
            TEMPLATE_STANDBY_SNAPSHOT => {
                if let Ok(msg) = StandbySnapshot::decode(data) {
                    self.on_standby_snapshot_notification(msg, img_corr_id, now_ns);
                }
            }
            TEMPLATE_CHALLENGE_RESPONSE => {
                if let Ok(resp) = ChallengeResponse::decode(data) {
                    let _ = self.try_handle_control_challenge_response(&resp, img_corr_id, now_ns);
                }
            }
            _ => {}
        }
    }

    fn current_control_state(&self) -> ConsensusControlState {
        ConsensusControlState {
            log_publication: self.leader_publication.clone(),
            leader_log_subscription: self.leader_log_subscription.clone(),
            log_recording_id: self.log_recording_id,
            leadership_term_id: self.leadership_term_id,
        }
    }

    fn run_election_step(&mut self, now_ns: i64) -> Result<usize> {
        let mut work = self.poll_initial_service_acks();
        let services_ready = self.initial_service_acks.iter().all(|&b| b);
        let mut election = self.election.take().unwrap();
        let mut aux_msgs = Vec::new();
        let outcome = {
            let mut host = HostView {
                ctx: &self.ctx,
                aeron: &self.aeron,
                archive: &mut self.archive,
                counters: &self.counters,
                mark_file: &mut self.mark_file,
                node_state: &mut self.node_state,
                recording_log: &mut self.recording_log,
                service_publication: &mut self.service_publication,
                cm_subscription: &self.cm_subscription,
                cm_assembler: &mut self.cm_assembler,
                sessions: &mut self.sessions,
                timers: &mut self.timers,
                next_session_id: &mut self.next_session_id,
                extension: &mut self.extension,
                control_handle: &self.control_handle,
                role: &mut self.role,
                services_ready,
                aux_msgs: &mut aux_msgs,
            };
            election.do_work(
                now_ns,
                &mut host,
                &self.consensus_subscription,
                &mut self.consensus_assembler,
            )?
        };
        for (tid, img_corr_id, data) in aux_msgs {
            self.dispatch_auxiliary_consensus_message(tid, img_corr_id, &data, now_ns);
        }

        if let Some(mut out) = outcome {
            for m in &mut self.members {
                m.close_publications();
            }
            if let Some(old_sub) = self.leader_log_subscription.take() {
                if let Ok(s) = Arc::try_unwrap(old_sub) {
                    let _ = s.close();
                }
            }
            self.members = std::mem::take(&mut out.cluster_members);
            self.cached_ingress_endpoints =
                ClusterMember::encode_ingress_endpoints(&self.members, self.ctx.member_id);
            self.ingress_controlled_assembler = crate::codecs::SessionAssembler::new();
            self.follower_controlled_builders.clear();
            self.role = out.role;
            self.leadership_term_id = out.leadership_term_id;
            self.term_base_log_position = out.term_base_log_position;
            self.appended_position = out.appended_position;
            self.durable_append_position = out.appended_position.max(0);
            self.commit_position = out.committed_position;
            let replayed = self.control_handle.applied_log_position().max(0);
            self.extension_applied_log_position = self
                .extension_applied_log_position
                .max(replayed)
                .min(self.commit_position);
            if self.role != ClusterRole::Leader {
                self.term_entry_log_position = NULL_VALUE_I64;
            }
            self.last_persisted_commit_position = self.commit_position;
            self.pending_open_sessions = self
                .sessions
                .values()
                .filter(|s| !s.open_committed && s.open_log_position != NULL_VALUE_I64)
                .count();
            self.leader_member_id = out.leader_member_id;
            self.log_session_id = out.log_session_id;
            self.log_recording_id = out.log_recording_id;
            self.log_recording_subscription_id = out.log_recording_subscription_id;
            self.leader_publication = out.leader_publication.map(|p| Arc::new(Mutex::new(p)));
            self.follower_subscription = out.follower_subscription;
            self.recording_pos_counter_id = NULL_COUNTER_ID;
            self.last_leader_contact_ns = now_ns;
            self.next_heartbeat_ns = now_ns + HEARTBEAT_INTERVAL_NS;

            self.counters
                .node_role
                .atomic()
                .set_ordered(self.role as i64);
            self.counters
                .leadership_term_id
                .atomic()
                .set_ordered(self.leadership_term_id);
            self.counters
                .commit_position
                .atomic()
                .set_ordered(self.commit_position);

            if self.ingress_subscription.is_none() {
                self.ingress_subscription = Some(
                    self.aeron
                        .add_subscription(&self.ctx.ingress_channel, self.ctx.ingress_stream_id)?,
                );
            }

            if self.role == ClusterRole::Leader && self.extension.is_some() {
                let spy_ch = if is_ipc_channel(&self.ctx.log_channel) {
                    IPC_CHANNEL.to_string()
                } else {
                    let base_log_ch = if !self.ctx.log_channel.contains("control-mode=") {
                        format!(
                            "{}?control-mode=manual|ssc=true",
                            self.ctx.log_channel.split('?').next().unwrap_or("aeron:udp")
                        )
                    } else {
                        self.ctx.log_channel.clone()
                    };
                    format!("aeron-spy:{base_log_ch}")
                };
                self.leader_log_subscription = Some(Arc::new(
                    self.aeron.add_subscription(&spy_ch, self.ctx.log_stream_id)?,
                ));
            }

            if self.close_recovered_sessions_pending {
                self.close_recovered_sessions_pending = false;
                for s in self.sessions.values_mut() {
                    s.close_response();
                }
                self.sessions.clear();
                self.control_handle.clear_session_principals();
            }

            if self.role == ClusterRole::Leader {
                ToggleState::activate(&self.counters.control_toggle.atomic());
                // Append NewLeadershipTermEvent into log and advance RecordingLog.
                self.append_new_leadership_term_event(now_ns)?;
                // Notify any surviving sessions from prior terms of the new Leader.
                self.notify_new_leader_to_sessions()?;
                let post_notify_ns = self.ctx.nano_clock.nano_time();
                let elapsed = post_notify_ns.saturating_sub(now_ns).max(0);
                for m in &mut self.members {
                    if m.id == self.ctx.member_id {
                        m.time_of_last_append_ns = post_notify_ns;
                    } else if m.leadership_term_id == self.leadership_term_id
                        && m.time_of_last_append_ns != NULL_VALUE_I64
                    {
                        m.time_of_last_append_ns = m.time_of_last_append_ns.saturating_add(elapsed);
                    }
                }
            } else {
                ToggleState::deactivate(&self.counters.control_toggle.atomic());
            }

            self.refresh_control_handle(now_ns);
            if self.extension.is_some() {
                let state = self.current_control_state();
                if let Some(mut ext) = self.extension.take() {
                    let res = ext
                        .on_new_leadership_term(&state)
                        .and_then(|()| ext.on_election_complete(&state));
                    self.extension = Some(ext);
                    res?;
                }
            }
            self.counters
                .election_state
                .atomic()
                .set_ordered(ElectionState::Closed as i64);
            return Ok(1);
        }

        // Continue polling ingress Redirects even during Election.
        work += self.poll_ingress_as_follower(now_ns)?;
        self.election = Some(election);
        Ok(work)
    }

    fn append_new_leadership_term_event(&mut self, now_ns: i64) -> Result<()> {
        let Some(pub_arc) = self.leader_publication.clone() else {
            return Ok(());
        };
        let ts = self.cluster_time();
        self.encode_buf.clear();
        NewLeadershipTermEvent {
            leadership_term_id: self.leadership_term_id,
            term_base_log_position: self.term_base_log_position,
            log_position: self.appended_position,
            timestamp: ts,
            leader_member_id: self.ctx.member_id,
            log_session_id: self.log_session_id,
            time_unit: self.ctx.time_unit,
            app_version: self.ctx.app_version,
        }
        .encode(&mut self.encode_buf);

        let pos = {
            let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
            Self::offer_log_blocking(&mut pub_, &self.encode_buf)?
        };
        self.appended_position = pos;
        self.term_entry_log_position = pos;
        let _ = now_ns;
        Ok(())
    }

    fn notify_new_leader_to_sessions(&mut self) -> Result<()> {
        if self.sessions.is_empty() {
            return Ok(());
        }
        let endpoints = ClusterMember::encode_ingress_endpoints(&self.members, self.ctx.member_id);

        for sess in self.sessions.values_mut() {
            if !sess.is_open {
                continue;
            }
            let _ = sess.connect_response(&self.aeron);
            if let Some(pub_) = sess.response_publication.as_mut() {
                let dl = Instant::now() + Duration::from_millis(250);
                while !pub_.is_connected() && Instant::now() < dl {
                    std::thread::sleep(Duration::from_micros(250));
                }
                self.encode_buf.clear();
                NewLeaderEvent {
                    leadership_term_id: self.leadership_term_id,
                    cluster_session_id: sess.id,
                    leader_member_id: self.ctx.member_id,
                    ingress_endpoints: endpoints.clone(),
                }
                .encode(&mut self.encode_buf);
                let _ = pub_.offer(&self.encode_buf);
            }
        }
        Ok(())
    }

    fn start_new_election(&mut self, now_ns: i64) {
        self.counters.election_count.atomic().increment_ordered();
        if self.commit_position > self.last_persisted_commit_position
            && self
                .recording_log
                .commit_log_position(self.leadership_term_id, self.commit_position)
                .is_ok()
        {
            self.last_persisted_commit_position = self.commit_position;
        }
        self.ingress_controlled_assembler = crate::codecs::SessionAssembler::new();
        self.follower_controlled_builders.clear();
        self.pending_egress_retry.clear();
        self.pending_egress_order.clear();
        self.pending_service_messages.clear();
        self.pending_snapshot = None;
        self.pending_termination = None;
        self.shutdown_after_snapshot = false;
        self.pending_open_sessions = 0;
        self.term_entry_log_position = NULL_VALUE_I64;
        ToggleState::deactivate(&self.counters.control_toggle.atomic());
        if let Some(mut ext) = self.extension.take() {
            let _ = ext.on_prepare_for_new_leadership();
            self.extension = Some(ext);
        }
        if let Some(sub) = self.leader_log_subscription.take() {
            if let Ok(s) = Arc::try_unwrap(sub) {
                let _ = s.close();
            }
        }
        if let Some(pub_arc) = self.leader_publication.take() {
            if let Ok(mut pub_) = pub_arc.lock() {
                let _ = pub_.close();
            }
        }
        let cm_applied_pos = if self.extension.is_some() {
            if self.role == ClusterRole::Follower {
                let image_pos = self
                    .follower_subscription
                    .as_ref()
                    .and_then(|s| s.image_by_session_id(self.log_session_id))
                    .map(|img| img.position())
                    .unwrap_or(self.extension_applied_log_position);
                image_pos
                    .max(self.extension_applied_log_position)
                    .min(self.commit_position)
            } else {
                let reported = self.control_handle.applied_log_position();
                if reported != NULL_VALUE_I64 {
                    reported.min(self.commit_position)
                } else {
                    self.extension_applied_log_position.min(self.commit_position)
                }
            }
        } else if self.role == ClusterRole::Follower {
            self.follower_subscription
                .as_ref()
                .and_then(|s| s.image_by_session_id(self.log_session_id))
                .map(|img| img.position().min(self.commit_position))
                .unwrap_or_else(|| self.durable_append_position.min(self.commit_position))
        } else {
            self.durable_append_position.min(self.commit_position)
        };
        let mut applied_pos = cm_applied_pos;
        if self.ctx.service_count > 0 {
            let reader = self.aeron.counters_reader();
            for sid in 0..self.ctx.service_count {
                let cid = find_service_counter_id(
                    &reader,
                    aeron_common::counters::CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID,
                    self.ctx.cluster_id,
                    sid,
                );
                if cid != NULL_COUNTER_ID {
                    if let Ok(svc_pos) = reader.get_counter_value(cid) {
                        applied_pos = applied_pos.min(svc_pos.max(0));
                    }
                }
            }
        }
        if let Some(sub) = self.follower_subscription.take() {
            let _ = sub.close();
        }
        if self.log_recording_subscription_id != NULL_VALUE_I64 {
            let _ = self
                .archive
                .stop_recording_subscription(self.log_recording_subscription_id);
            self.log_recording_subscription_id = NULL_VALUE_I64;
        }
        if self.log_recording_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_recording_by_identity(self.log_recording_id);
            let dl = Instant::now() + Duration::from_secs(1);
            while Instant::now() < dl {
                if let Ok(pos) = self.archive.get_stop_position(self.log_recording_id) {
                    if pos >= 0 {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        let mut drop_unauth = Vec::new();
        for s in self.sessions.values_mut() {
            s.close_response();
            s.ingress_image_correlation_id = None;
            if !s.is_open && s.challenge_token.is_some() {
                drop_unauth.push(s.id);
            }
        }
        for sid in drop_unauth {
            self.sessions.remove(sid);
        }
        self.role = ClusterRole::Follower;
        self.leader_member_id = NULL_VALUE;
        self.recording_pos_counter_id = NULL_COUNTER_ID;
        self.last_leader_contact_ns = now_ns;
        self.counters
            .node_role
            .atomic()
            .set_ordered(ClusterRole::Follower as i64);
        let mut members = std::mem::take(&mut self.members);
        for m in &mut members {
            m.reset();
        }
        self.members = ClusterMember::parse(&self.ctx.cluster_members).unwrap_or_default();
        self.election = Some(Election::new(
            false,
            self.ctx.member_id,
            self.ctx.appointed_leader_id,
            self.ctx.cluster_id,
            members,
            self.commit_position,
            applied_pos,
        ));
    }

    fn try_grant_request_vote(&mut self, msg: &RequestVote) -> Result<bool> {
        if msg.candidate_member_id == self.ctx.member_id
            || !self.members.iter().any(|m| m.id == msg.candidate_member_id)
        {
            return Ok(false);
        }
        if let Some(rec_pos) = self.poll_local_recording_pos(self.log_session_id) {
            self.durable_append_position = self.durable_append_position.max(rec_pos);
        }
        let current_append = self.durable_append_position.max(self.commit_position);
        let log_ok = crate::member::compare_log(
            msg.log_leadership_term_id,
            msg.log_position,
            self.leadership_term_id,
            current_append,
        ) != std::cmp::Ordering::Less;
        let current_term = self
            .node_state
            .candidate_term_id()
            .max(self.leadership_term_id);
        let grant = msg.candidate_term_id > current_term && log_ok;
        if grant {
            self.node_state.propose_max_candidate_term_id(
                msg.candidate_term_id,
                self.durable_append_position,
                self.ctx.epoch_clock.time(),
            )?;
            self.mark_file.update_candidate_term_id(msg.candidate_term_id);
        }
        self.send_vote_to(msg.candidate_member_id, msg.candidate_term_id, grant);
        Ok(grant)
    }

    fn poll_consensus_as_leader(&mut self, now_ns: i64) -> Result<usize> {
        let mut msgs = std::mem::take(&mut self.consensus_msgs);
        let pool = &mut self.consensus_pool;
        let n = self.consensus_assembler.poll_with_image(
            &self.consensus_subscription,
            FRAGMENT_LIMIT,
            |data, _, img_corr_id| {
                let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
                buf.clear();
                buf.extend_from_slice(data);
                msgs.push((img_corr_id, buf));
            },
        );
        if msgs.is_empty() {
            self.consensus_msgs = msgs;
            return Ok(n);
        }

        let mut start_election = false;
        for &(img_corr_id, ref data) in &msgs {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_APPEND_POSITION => {
                    if let Ok(msg) = AppendPosition::decode(data) {
                        if let Some(m) = self
                            .members
                            .iter_mut()
                            .find(|m| m.id == msg.follower_member_id)
                        {
                            if msg.leadership_term_id == self.leadership_term_id {
                                m.leadership_term_id = msg.leadership_term_id;
                                m.log_position = m.log_position.max(msg.log_position);
                                m.time_of_last_append_ns = now_ns;
                            }
                        }
                    }
                }
                TEMPLATE_CANVASS_POSITION => {
                    if let Ok(msg) = CanvassPosition::decode(data) {
                        let peer_id = msg.follower_member_id;
                        if let Some(m) = self.members.iter_mut().find(|m| m.id == peer_id) {
                            m.ensure_consensus_publication(
                                &self.aeron,
                                self.ctx.consensus_stream_id,
                                self.ctx.member_id,
                            );
                            if !m.log_endpoint.is_empty() && !is_ipc_channel(&self.ctx.log_channel)
                            {
                                if let Some(ref pub_arc) = self.leader_publication {
                                    let dest = format!("aeron:udp?endpoint={}", m.log_endpoint);
                                    let pub_ = pub_arc.lock().expect("leader_publication poisoned");
                                    let _ = pub_.add_destination(&dest);
                                }
                            }
                        }
                        self.send_new_leadership_term_to(peer_id);
                    }
                }
                TEMPLATE_REQUEST_VOTE => {
                    if let Ok(msg) = RequestVote::decode(data) {
                        if msg.candidate_member_id == self.ctx.member_id
                            || !self.members.iter().any(|m| m.id == msg.candidate_member_id)
                        {
                            continue;
                        }
                        if self.try_grant_request_vote(&msg)? {
                            start_election = true;
                            break;
                        } else {
                            if let Some(m) =
                                self.members.iter_mut().find(|m| m.id == msg.candidate_member_id)
                            {
                                if !m.log_endpoint.is_empty()
                                    && !is_ipc_channel(&self.ctx.log_channel)
                                {
                                    if let Some(ref pub_arc) = self.leader_publication {
                                        let dest = format!("aeron:udp?endpoint={}", m.log_endpoint);
                                        let pub_ =
                                            pub_arc.lock().expect("leader_publication poisoned");
                                        let _ = pub_.add_destination(&dest);
                                    }
                                }
                            }
                            self.send_new_leadership_term_to(msg.candidate_member_id);
                        }
                    }
                }
                TEMPLATE_NEW_LEADERSHIP_TERM => {
                    if let Ok(msg) = NewLeadershipTerm::decode(data) {
                        if msg.leadership_term_id > self.leadership_term_id
                            && msg.leader_member_id != self.ctx.member_id
                            && self.members.iter().any(|m| m.id == msg.leader_member_id)
                        {
                            start_election = true;
                            break;
                        }
                    }
                }
                TEMPLATE_BACKUP_QUERY
                | TEMPLATE_HEARTBEAT_REQUEST
                | TEMPLATE_STANDBY_SNAPSHOT
                | TEMPLATE_CHALLENGE_RESPONSE => {
                    self.dispatch_auxiliary_consensus_message(
                        sh.template_id,
                        img_corr_id,
                        data,
                        now_ns,
                    );
                }
                _ => {}
            }
        }
        for (_, mut b) in msgs.drain(..) {
            if b.capacity() <= 64 * 1024 && self.consensus_pool.len() < FRAGMENT_LIMIT {
                b.clear();
                self.consensus_pool.push(b);
            }
        }
        self.consensus_msgs = msgs;
        if start_election {
            self.start_new_election(now_ns);
        }
        Ok(n)
    }

    fn poll_consensus_as_follower(&mut self, now_ns: i64) -> Result<usize> {
        let mut msgs = std::mem::take(&mut self.consensus_msgs);
        let pool = &mut self.consensus_pool;
        let n = self.consensus_assembler.poll_with_image(
            &self.consensus_subscription,
            FRAGMENT_LIMIT,
            |data, _, img_corr_id| {
                let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
                buf.clear();
                buf.extend_from_slice(data);
                msgs.push((img_corr_id, buf));
            },
        );
        if msgs.is_empty() {
            self.consensus_msgs = msgs;
            return Ok(n);
        }

        let mut start_election = false;
        let mut term_pos: Option<i64> = None;
        for &(img_corr_id, ref data) in &msgs {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_COMMIT_POSITION => {
                    if let Ok(msg) = CommitPosition::decode(data) {
                        if msg.leadership_term_id == self.leadership_term_id
                            && msg.leader_member_id == self.leader_member_id
                        {
                            self.last_leader_contact_ns = now_ns;
                            if msg.log_position >= self.term_base_log_position
                                && msg.log_position > self.commit_position
                            {
                                self.commit_position = msg.log_position;
                                self.counters
                                    .commit_position
                                    .atomic()
                                    .set_ordered(self.commit_position);
                            }
                        }
                    }
                }
                TEMPLATE_NEW_LEADERSHIP_TERM => {
                    if let Ok(msg) = NewLeadershipTerm::decode(data) {
                        if !self.members.iter().any(|m| m.id == msg.leader_member_id) {
                            continue;
                        }
                        if msg.leadership_term_id == self.leadership_term_id
                            && msg.leader_member_id == self.leader_member_id
                        {
                            self.last_leader_contact_ns = now_ns;
                        } else if msg.leadership_term_id > self.leadership_term_id
                            && msg.leader_member_id != self.ctx.member_id
                        {
                            start_election = true;
                            break;
                        }
                    }
                }
                TEMPLATE_REQUEST_VOTE => {
                    if let Ok(msg) = RequestVote::decode(data) {
                        if self.try_grant_request_vote(&msg)? {
                            start_election = true;
                            break;
                        }
                    }
                }
                TEMPLATE_TERMINATION_POSITION => {
                    if let Ok(msg) = TerminationPosition::decode(data) {
                        if msg.leadership_term_id == self.leadership_term_id {
                            term_pos = Some(msg.log_position);
                        }
                    }
                }
                TEMPLATE_BACKUP_QUERY
                | TEMPLATE_HEARTBEAT_REQUEST
                | TEMPLATE_STANDBY_SNAPSHOT
                | TEMPLATE_CHALLENGE_RESPONSE => {
                    self.dispatch_auxiliary_consensus_message(
                        sh.template_id,
                        img_corr_id,
                        data,
                        now_ns,
                    );
                }
                _ => {}
            }
        }
        for (_, mut b) in msgs.drain(..) {
            if b.capacity() <= 64 * 1024 && self.consensus_pool.len() < FRAGMENT_LIMIT {
                b.clear();
                self.consensus_pool.push(b);
            }
        }
        self.consensus_msgs = msgs;
        if let Some(pos) = term_pos {
            self.initiate_service_termination(pos, true)?;
        }
        if start_election {
            self.start_new_election(now_ns);
        }
        Ok(n)
    }

    fn poll_follower_log(&mut self, now_ns: i64) -> Result<usize> {
        let Some(sub) = self.follower_subscription.as_ref() else {
            return Ok(0);
        };
        let Some(image) = sub.image_by_session_id(self.log_session_id) else {
            return Ok(0);
        };

        // Poll up to commit_position and mirror session/action state deterministically.
        let limit_pos = self.commit_position;
        let mut total_polled = 0usize;
        let mut ext_err: Option<ClusterError> = None;
        let mut rounds = 0usize;

        while self.pending_snapshot.is_none()
            && image.position() < limit_pos
            && total_polled < FRAGMENT_LIMIT
            && rounds < 8
        {
            rounds += 1;
            let remaining = FRAGMENT_LIMIT - total_polled;
            let mut ext_opt = self.extension.take();
            let mut builtin_msgs: Vec<(Vec<u8>, i64)> = Vec::new();
            let mut saw_ext = false;
            let mut saw_switch = false;
            let mut aborted_or_broken = false;
            let builders = &mut self.follower_controlled_builders;
            let img_corr_id = image.correlation_id();
            let polled = image.bounded_controlled_poll(
                |data, header| {
                    if ext_err.is_some() || saw_switch {
                        return ControlledAction::Abort;
                    }
                    let flags = header.flags();
                    let is_frag = (flags & UNFRAGMENTED) != UNFRAGMENTED;
                    let mut prev_len_on_end: Option<(usize, i32)> = None;
                    let payload: &[u8] = if !is_frag {
                        let drop_oversized =
                            if let Some((buf, next_off)) = builders.get_mut(img_corr_id) {
                                let oversized = buf.capacity() > 64 * 1024;
                                buf.clear();
                                *next_off = -1;
                                oversized
                            } else {
                                false
                            };
                        if drop_oversized {
                            builders.remove(img_corr_id);
                        }
                        if data.len() > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH {
                            return ControlledAction::Continue;
                        }
                        data
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        if data.len() > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH {
                            let drop_oversized =
                                if let Some((buf, next_off)) = builders.get_mut(img_corr_id) {
                                    let oversized = buf.capacity() > 64 * 1024;
                                    buf.clear();
                                    *next_off = -1;
                                    oversized
                                } else {
                                    false
                                };
                            if drop_oversized {
                                builders.remove(img_corr_id);
                            }
                            return ControlledAction::Continue;
                        }
                        let existing_oversized = builders
                            .get(img_corr_id)
                            .is_some_and(|(b, _)| b.capacity() > 64 * 1024);
                        if existing_oversized {
                            builders.remove(img_corr_id);
                        }
                        if !builders.contains_key(img_corr_id) {
                            builders.put(img_corr_id, (Vec::new(), -1));
                        }
                        let (buf, next_off) = builders.get_mut(img_corr_id).expect("inserted");
                        buf.clear();
                        buf.extend_from_slice(data);
                        *next_off = header.next_term_offset();
                        return ControlledAction::Continue;
                    } else if let Some((buf, next_off)) = builders.get_mut(img_corr_id) {
                        if *next_off < 0
                            || header.term_offset() != *next_off
                            || buf.len().saturating_add(data.len())
                                > crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH
                        {
                            let drop_oversized = buf.capacity() > 64 * 1024;
                            buf.clear();
                            *next_off = -1;
                            if drop_oversized {
                                builders.remove(img_corr_id);
                            }
                            return ControlledAction::Continue;
                        }
                        let prev_len = buf.len();
                        let prev_next_off = *next_off;
                        buf.extend_from_slice(data);
                        if (flags & END_FRAG_FLAG) != 0 {
                            *next_off = -1;
                            prev_len_on_end = Some((prev_len, prev_next_off));
                            buf.as_slice()
                        } else {
                            *next_off = header.next_term_offset();
                            return ControlledAction::Continue;
                        }
                    } else {
                        return ControlledAction::Continue;
                    };

                    let mut action = ControlledAction::Continue;
                    if let Ok(sh) = SbeMessageHeader::decode(payload) {
                        if sh.schema_id == CLUSTER_SCHEMA_ID {
                            if saw_ext {
                                saw_switch = true;
                                action = ControlledAction::Abort;
                            } else {
                                if sh.template_id == TEMPLATE_CLUSTER_ACTION_REQUEST {
                                    if let Ok(ev) = ClusterActionRequest::decode(payload) {
                                        if ev.action == ClusterAction::Snapshot
                                            && (ev.flags & CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT)
                                                == 0
                                        {
                                            aborted_or_broken = true;
                                            action = ControlledAction::Break;
                                        }
                                    }
                                }
                                builtin_msgs.push((payload.to_vec(), header.position()));
                            }
                        } else if !builtin_msgs.is_empty() {
                            saw_switch = true;
                            action = ControlledAction::Abort;
                        } else if let Some(ref mut ext) = ext_opt {
                            saw_ext = true;
                            let body_len =
                                payload.len().saturating_sub(SBE_MESSAGE_HEADER_LENGTH);
                            match ext.on_log_extension_message(
                                sh.block_length as usize,
                                sh.template_id as i32,
                                sh.schema_id as i32,
                                sh.version as i32,
                                payload,
                                SBE_MESSAGE_HEADER_LENGTH,
                                body_len,
                                header,
                            ) {
                                Ok(act) => {
                                    if matches!(
                                        act,
                                        ControlledAction::Abort | ControlledAction::Break
                                    ) {
                                        aborted_or_broken = true;
                                    }
                                    action = act;
                                }
                                Err(e) => {
                                    ext_err = Some(e);
                                    aborted_or_broken = true;
                                    action = ControlledAction::Break;
                                }
                            }
                        }
                    }

                    if let Some((prev_len, prev_next_off)) = prev_len_on_end {
                        let mut drop_oversized = false;
                        if let Some((buf, next_off)) = builders.get_mut(img_corr_id) {
                            if action == ControlledAction::Abort {
                                buf.truncate(prev_len);
                                *next_off = prev_next_off;
                            } else {
                                drop_oversized = buf.capacity() > 64 * 1024;
                                buf.clear();
                                *next_off = -1;
                            }
                        }
                        if drop_oversized {
                            builders.remove(img_corr_id);
                        }
                    }
                    action
                },
                limit_pos,
                remaining,
            );
            builders.retain(|cid, _| cid == img_corr_id);
            total_polled += polled;

            let mut opened_sessions: Vec<i64> = Vec::new();
            let mut closed_sessions: Vec<(i64, CloseReason)> = Vec::new();
            for (data, pos) in builtin_msgs {
                if let Ok(sh) = SbeMessageHeader::decode(&data) {
                    match sh.template_id {
                        TEMPLATE_SESSION_OPEN_EVENT => {
                            if let Ok(ev) = SessionOpenEvent::decode(&data) {
                                self.next_session_id =
                                    self.next_session_id.max(ev.cluster_session_id.saturating_add(1));
                                self.control_handle.set_session_principal(
                                    ev.cluster_session_id,
                                    ev.encoded_principal.clone(),
                                );
                                self.sessions.put(
                                    ev.cluster_session_id,
                                    ConsensusSession {
                                        id: ev.cluster_session_id,
                                        correlation_id: 0,
                                        response_stream_id: ev.response_stream_id,
                                        response_channel: ev.response_channel,
                                        encoded_principal: ev.encoded_principal,
                                        challenge_token: None,
                                        is_open: true,
                                        open_committed: true,
                                        open_log_position: pos,
                                        time_of_last_activity_ns: now_ns,
                                        ingress_image_correlation_id: None,
                                        response_publication: None,
                                    },
                                );
                                opened_sessions.push(ev.cluster_session_id);
                            }
                        }
                        TEMPLATE_SESSION_CLOSE_EVENT => {
                            if let Ok(ev) = SessionCloseEvent::decode(&data) {
                                self.control_handle
                                    .remove_session_principal(ev.cluster_session_id);
                                self.pending_egress_retry.remove(&ev.cluster_session_id);
                                if let Some(mut s) = self.sessions.remove(ev.cluster_session_id) {
                                    s.close_response();
                                }
                                closed_sessions.push((ev.cluster_session_id, ev.close_reason));
                            }
                        }
                        TEMPLATE_SESSION_MESSAGE_HEADER => {
                            if let Ok(hdr) = SessionMessageHeader::decode(&data) {
                                if is_service_session_id(hdr.cluster_session_id) {
                                    self.log_service_session_id = hdr.cluster_session_id;
                                    self.next_service_session_id = hdr
                                        .cluster_session_id
                                        .checked_add(1)
                                        .filter(|&v| v < 0)
                                        .unwrap_or(SERVICE_SESSION_ID_BASE + 1);
                                    sync_service_trackers(
                                        &mut self.service_trackers,
                                        None,
                                        hdr.cluster_session_id,
                                    );
                                }
                            }
                        }
                        TEMPLATE_CLUSTER_ACTION_REQUEST => {
                            if let Ok(ev) = ClusterActionRequest::decode(&data) {
                                match ev.action {
                                    ClusterAction::Suspend => {
                                        self.suspended = true;
                                        self.counters
                                            .module_state
                                            .atomic()
                                            .set_ordered(ConsensusModuleState::Suspended as i64);
                                    }
                                    ClusterAction::Resume => {
                                        self.suspended = false;
                                        self.counters
                                            .module_state
                                            .atomic()
                                            .set_ordered(ConsensusModuleState::Active as i64);
                                    }
                                    ClusterAction::Snapshot => {
                                        if (ev.flags & CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT) == 0 {
                                            self.pending_snapshot = Some(PendingSnapshot {
                                                log_position: pos,
                                                leadership_term_id: ev.leadership_term_id,
                                                term_base_log_position: ev.term_base_log_position,
                                                timestamp: ev.timestamp,
                                                service_acks: std::collections::HashMap::new(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        TEMPLATE_TIMER_EVENT => {
                            if let Ok(ev) = TimerEvent::decode(&data) {
                                self.timers.cancel_timer(ev.correlation_id);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if let Some(ref mut ext) = ext_opt {
                if ext_err.is_none() {
                    for sid in opened_sessions {
                        if let Err(e) = ext.on_session_opened(sid, None) {
                            ext_err = Some(e);
                            break;
                        }
                    }
                }
                if ext_err.is_none() {
                    for (sid, reason) in closed_sessions {
                        if let Err(e) = ext.on_session_closed(sid, reason) {
                            ext_err = Some(e);
                            break;
                        }
                    }
                }
            }
            self.extension = ext_opt;
            let applied_now = image.position().min(self.commit_position);
            self.extension_applied_log_position =
                self.extension_applied_log_position.max(applied_now);
            self.control_handle
                .advance_applied_log_position(self.extension_applied_log_position);
            if let Some(e) = ext_err.take() {
                return Err(e);
            }
            if !saw_switch && (polled == 0 || aborted_or_broken || image.position() >= limit_pos) {
                break;
            }
        }

        // Report local recorded append position back to leader.
        let prev_durable = self.durable_append_position;
        if let Some(rec_pos) = self.poll_local_recording_pos(self.log_session_id) {
            self.durable_append_position = self.durable_append_position.max(rec_pos);
        }
        self.appended_position = self.appended_position.max(self.durable_append_position);
        if self.durable_append_position > prev_durable || now_ns >= self.next_heartbeat_ns {
            self.next_heartbeat_ns = now_ns + HEARTBEAT_INTERVAL_NS;
            self.send_append_position_to_leader(self.durable_append_position);
        }

        Ok(total_polled)
    }

    fn poll_ingress_as_leader(&mut self, now_ns: i64) -> Result<usize> {
        let Some(sub) = self.ingress_subscription.take() else {
            return Ok(0);
        };

        let mut total_polled = 0usize;
        let mut ext_err: Option<ClusterError> = None;
        let mut rounds = 0usize;

        while total_polled < FRAGMENT_LIMIT && rounds < 8 {
            rounds += 1;
            let remaining = FRAGMENT_LIMIT - total_polled;
            let mut builtin_msgs: Vec<(i64, Vec<u8>)> = Vec::new();
            let mut saw_switch = false;
            let mut aborted_or_broken = false;

            let mut ext_opt = self.extension.take();
            let invalid_req_ctr = &self.counters.invalid_request_count;
            let n = self.ingress_controlled_assembler.controlled_poll_with_image(
                &sub,
                remaining,
                |payload, header, img_corr_id| {
                    if ext_err.is_some() || saw_switch {
                        return ControlledAction::Abort;
                    }
                    let mut action = ControlledAction::Continue;
                    if let Ok(sh) = SbeMessageHeader::decode(payload) {
                        if sh.schema_id == CLUSTER_SCHEMA_ID {
                            builtin_msgs.push((img_corr_id, payload.to_vec()));
                        } else if !builtin_msgs.is_empty() {
                            saw_switch = true;
                            action = ControlledAction::Abort;
                        } else if let Some(ref mut ext) = ext_opt {
                            match ext.on_ingress_extension_message(
                                sh.block_length as usize,
                                sh.template_id as i32,
                                sh.schema_id as i32,
                                sh.version as i32,
                                payload,
                                0,
                                payload.len(),
                                header,
                                img_corr_id,
                            ) {
                                Ok(act) => {
                                    if matches!(
                                        act,
                                        ControlledAction::Abort | ControlledAction::Break
                                    ) {
                                        aborted_or_broken = true;
                                    }
                                    action = act;
                                }
                                Err(e) => {
                                    ext_err = Some(e);
                                    aborted_or_broken = true;
                                    action = ControlledAction::Break;
                                }
                            }
                        } else {
                            invalid_req_ctr.atomic().increment_ordered();
                            eprintln!(
                                "[ConsensusModule] expected schemaId={CLUSTER_SCHEMA_ID}, actual={}",
                                sh.schema_id
                            );
                        }
                    }
                    action
                },
            );
            self.extension = ext_opt;
            total_polled += n;

            for (img_corr_id, data) in builtin_msgs {
                if let Err(e) = self.handle_builtin_ingress(data, img_corr_id, now_ns) {
                    self.ingress_subscription = Some(sub);
                    return Err(e);
                }
            }

            if let Some(e) = ext_err.take() {
                self.ingress_subscription = Some(sub);
                return Err(e);
            }
            if !saw_switch && (n == 0 || aborted_or_broken) {
                break;
            }
        }

        self.ingress_subscription = Some(sub);
        Ok(total_polled)
    }

    fn check_and_pin_session_ingress(
        &mut self,
        session_id: i64,
        img_corr_id: i64,
        req_term_id: i64,
    ) -> bool {
        if req_term_id != self.leadership_term_id {
            return false;
        }
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return false;
        };
        if !sess.is_open {
            return false;
        }
        match sess.ingress_image_correlation_id {
            Some(pinned) if pinned != img_corr_id => false,
            Some(_) => true,
            None => {
                sess.ingress_image_correlation_id = Some(img_corr_id);
                true
            }
        }
    }

    fn handle_builtin_ingress(
        &mut self,
        data: Vec<u8>,
        img_corr_id: i64,
        now_ns: i64,
    ) -> Result<()> {
        let Ok(sh) = SbeMessageHeader::decode(&data) else {
            self.counters.invalid_request_count.atomic().increment_ordered();
            return Ok(());
        };
        if sh.schema_id != CLUSTER_SCHEMA_ID {
            self.counters.invalid_request_count.atomic().increment_ordered();
            return Ok(());
        }
        match sh.template_id {
            TEMPLATE_SESSION_CONNECT_REQUEST => {
                if let Ok(req) = SessionConnectRequest::decode(&data) {
                    self.handle_connect_request(req, img_corr_id, now_ns)?;
                }
            }
            TEMPLATE_CHALLENGE_RESPONSE => {
                if let Ok(resp) = ChallengeResponse::decode(&data) {
                    self.handle_challenge_response(resp, img_corr_id, now_ns)?;
                }
            }
            TEMPLATE_SESSION_KEEP_ALIVE => {
                if let Ok(ka) = SessionKeepAlive::decode(&data) {
                    if self.check_and_pin_session_ingress(
                        ka.cluster_session_id,
                        img_corr_id,
                        ka.leadership_term_id,
                    ) {
                        if let Some(sess) = self.sessions.get_mut(ka.cluster_session_id) {
                            sess.time_of_last_activity_ns = now_ns;
                        }
                    } else {
                        self.counters.invalid_request_count.atomic().increment_ordered();
                    }
                }
            }
            TEMPLATE_SESSION_CLOSE_REQUEST => {
                if let Ok(req) = SessionCloseRequest::decode(&data) {
                    if self.check_and_pin_session_ingress(
                        req.cluster_session_id,
                        img_corr_id,
                        req.leadership_term_id,
                    ) {
                        self.close_session_in_log(req.cluster_session_id, CloseReason::ClientAction)?;
                    } else {
                        self.counters.invalid_request_count.atomic().increment_ordered();
                    }
                }
            }
            TEMPLATE_SESSION_MESSAGE_HEADER => {
                let body_off = SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize;
                if data.len() >= body_off && data.len() >= SESSION_HEADER_LENGTH {
                    if let Ok(hdr) = SessionMessageHeader::decode(&data) {
                        if self.check_and_pin_session_ingress(
                            hdr.cluster_session_id,
                            img_corr_id,
                            hdr.leadership_term_id,
                        ) {
                            if let Some(s) = self.sessions.get_mut(hdr.cluster_session_id) {
                                s.time_of_last_activity_ns = now_ns;
                            }
                            let ts = self.ctx.epoch_clock.time();
                            let new_hdr = SessionMessageHeader {
                                leadership_term_id: self.leadership_term_id,
                                cluster_session_id: hdr.cluster_session_id,
                                timestamp: ts,
                            }
                            .encode_header_bytes();
                            if let Some(ref pub_arc) = self.leader_publication {
                                let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
                                let pos = Self::offer_log_two_blocking(
                                    &mut pub_,
                                    &new_hdr,
                                    &data[body_off..],
                                )?;
                                self.appended_position = self.appended_position.max(pos);
                            }
                        } else {
                            self.counters.invalid_request_count.atomic().increment_ordered();
                        }
                    }
                }
            }
            TEMPLATE_ADMIN_REQUEST => {
                if let Ok(req) = AdminRequest::decode(&data) {
                    self.handle_admin_request(req, img_corr_id)?;
                }
            }
            TEMPLATE_CLUSTER_MEMBERS_QUERY => {
                if let Ok(q) = ClusterMembersQuery::decode(&data) {
                    self.send_cluster_members_response(&q);
                }
            }
            TEMPLATE_BACKUP_QUERY => {
                if let Ok(q) = BackupQuery::decode(&data) {
                    let is_ipc_ingress = is_ipc_channel(&self.ctx.ingress_channel);
                    self.handle_backup_query(&q, img_corr_id, is_ipc_ingress, now_ns);
                }
            }
            _ => {
                self.counters.invalid_request_count.atomic().increment_ordered();
            }
        }
        Ok(())
    }

    fn poll_ingress_as_follower(&mut self, now_ns: i64) -> Result<usize> {
        let Some(sub) = self.ingress_subscription.take() else {
            return Ok(0);
        };
        let mut packets = std::mem::take(&mut self.consensus_msgs);
        let pool = &mut self.consensus_pool;
        let can_forward_ext = self.election.is_none() && self.extension.is_some();
        let mut ext_opt = if can_forward_ext {
            self.extension.take()
        } else {
            None
        };
        let mut ext_err: Option<ClusterError> = None;
        let n = self.ingress_assembler.poll_with_image(&sub, FRAGMENT_LIMIT, |data, header, img_corr_id| {
            if ext_err.is_some() {
                return;
            }
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id != CLUSTER_SCHEMA_ID {
                    if let Some(ref mut ext) = ext_opt {
                        if let Err(e) = ext.on_ingress_extension_message(
                            sh.block_length as usize,
                            sh.template_id as i32,
                            sh.schema_id as i32,
                            sh.version as i32,
                            data,
                            0,
                            data.len(),
                            header,
                            img_corr_id,
                        ) {
                            ext_err = Some(e);
                        }
                    }
                    return;
                }
            } else {
                return;
            }
            let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
            buf.clear();
            buf.extend_from_slice(data);
            packets.push((img_corr_id, buf));
        });
        self.ingress_subscription = Some(sub);
        if can_forward_ext {
            self.extension = ext_opt;
        }
        if let Some(e) = ext_err.take() {
            for (_, mut b) in packets.drain(..) {
                if b.capacity() <= 64 * 1024 && self.consensus_pool.len() < FRAGMENT_LIMIT {
                    b.clear();
                    self.consensus_pool.push(b);
                }
            }
            self.consensus_msgs = packets;
            return Err(e);
        }
        if packets.is_empty() {
            self.consensus_msgs = packets;
            return Ok(n);
        }

        let leader_ep = self
            .members
            .iter()
            .find(|m| m.id == self.leader_member_id)
            .map(|m| m.ingress_endpoint.clone())
            .unwrap_or_default();
        let is_ipc_ingress = is_ipc_channel(&self.ctx.ingress_channel);

        for &(img_corr_id, ref data) in &packets {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_SESSION_CONNECT_REQUEST => {
                    if let Ok(req) = SessionConnectRequest::decode(data) {
                        if req.response_stream_id != 0
                            && is_valid_response_channel(&req.response_channel, is_ipc_ingress)
                        {
                            self.send_redirect_event(
                                req.correlation_id,
                                req.response_stream_id,
                                &req.response_channel,
                                &leader_ep,
                            );
                        }
                    }
                }
                TEMPLATE_BACKUP_QUERY => {
                    if let Ok(q) = BackupQuery::decode(data) {
                        self.handle_backup_query(&q, img_corr_id, is_ipc_ingress, now_ns);
                    }
                }
                TEMPLATE_CHALLENGE_RESPONSE => {
                    if let Ok(resp) = ChallengeResponse::decode(data) {
                        let _ = self.try_handle_control_challenge_response(
                            &resp,
                            img_corr_id,
                            now_ns,
                        );
                    }
                }
                TEMPLATE_CLUSTER_MEMBERS_QUERY => {
                    if let Ok(q) = ClusterMembersQuery::decode(data) {
                        self.send_cluster_members_response(&q);
                    }
                }
                _ => {
                    self.counters.invalid_request_count.atomic().increment_ordered();
                }
            }
        }
        for (_, mut b) in packets.drain(..) {
            if b.capacity() <= 64 * 1024 && self.consensus_pool.len() < FRAGMENT_LIMIT {
                b.clear();
                self.consensus_pool.push(b);
            }
        }
        self.consensus_msgs = packets;
        Ok(n)
    }

    fn handle_connect_request(
        &mut self,
        req: SessionConnectRequest,
        img_corr_id: i64,
        now_ns: i64,
    ) -> Result<()> {
        let is_ipc_ingress = is_ipc_channel(&self.ctx.ingress_channel);
        if req.response_stream_id == 0
            || !is_valid_response_channel(&req.response_channel, is_ipc_ingress)
        {
            self.counters.invalid_request_count.atomic().increment_ordered();
            return Ok(());
        }
        let pending_challenges = self
            .sessions
            .values()
            .filter(|s| !s.is_open && s.challenge_token.is_some())
            .count();
        if pending_challenges >= MAX_PENDING_CHALLENGE_SESSIONS {
            self.counters.invalid_request_count.atomic().increment_ordered();
            self.send_single_session_event(
                NULL_VALUE_I64,
                req.correlation_id,
                req.response_stream_id,
                &req.response_channel,
                EventCode::AuthenticationRejected,
                "too many pending authentication challenges",
            );
            return Ok(());
        }
        let Some(next_id) = self.next_session_id.checked_add(1) else {
            return Err(ClusterError::InvalidState(
                "consensus session ID space exhausted".into(),
            ));
        };
        let session_id = self.next_session_id;

        let now_ms = self.ctx.epoch_clock.time();
        let outcome = self.ctx.authenticator.on_connect_request(
            session_id,
            &req.encoded_credentials,
            now_ms,
        );

        match outcome {
            AuthOutcome::Authenticated(principal) => {
                let mut sess = ConsensusSession {
                    id: session_id,
                    correlation_id: req.correlation_id,
                    response_stream_id: req.response_stream_id,
                    response_channel: req.response_channel.clone(),
                    encoded_principal: principal.clone(),
                    challenge_token: None,
                    is_open: false,
                    open_committed: false,
                    open_log_position: NULL_VALUE_I64,
                    time_of_last_activity_ns: now_ns,
                    ingress_image_correlation_id: Some(img_corr_id),
                    response_publication: None,
                };
                if sess.connect_response(&self.aeron).is_err() {
                    self.counters.invalid_request_count.atomic().increment_ordered();
                    return Ok(());
                }
                self.next_session_id = next_id;

                self.encode_buf.clear();
                SessionOpenEvent {
                    leadership_term_id: self.leadership_term_id,
                    correlation_id: req.correlation_id,
                    cluster_session_id: session_id,
                    timestamp: self.cluster_time(),
                    response_stream_id: req.response_stream_id,
                    response_channel: req.response_channel,
                    encoded_principal: principal,
                }
                .encode(&mut self.encode_buf);

                if let Some(ref pub_arc) = self.leader_publication {
                    let pos = {
                        let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
                        Self::offer_log_blocking(&mut pub_, &self.encode_buf)?
                    };
                    self.appended_position = self.appended_position.max(pos);
                    sess.open_log_position = pos;
                    self.pending_open_sessions += 1;
                }
                self.control_handle
                    .set_session_principal(session_id, sess.encoded_principal.clone());
                self.sessions.put(session_id, sess);
            }
            AuthOutcome::Challenge(encoded_challenge) => {
                let mut sess = ConsensusSession {
                    id: session_id,
                    correlation_id: req.correlation_id,
                    response_stream_id: req.response_stream_id,
                    response_channel: req.response_channel,
                    encoded_principal: Vec::new(),
                    challenge_token: Some(encoded_challenge.clone()),
                    is_open: false,
                    open_committed: false,
                    open_log_position: NULL_VALUE_I64,
                    time_of_last_activity_ns: now_ns,
                    ingress_image_correlation_id: Some(img_corr_id),
                    response_publication: None,
                };
                if sess.connect_response(&self.aeron).is_err() {
                    self.counters.invalid_request_count.atomic().increment_ordered();
                    return Ok(());
                }
                self.next_session_id = next_id;
                if let Some(pub_) = sess.response_publication.as_mut() {
                    self.encode_buf.clear();
                    Challenge {
                        correlation_id: req.correlation_id,
                        cluster_session_id: session_id,
                        encoded_challenge,
                    }
                    .encode(&mut self.encode_buf);
                    let _ = pub_.offer(&self.encode_buf);
                }
                self.sessions.put(session_id, sess);
            }
            AuthOutcome::Rejected => {
                self.send_single_session_event(
                    NULL_VALUE_I64,
                    req.correlation_id,
                    req.response_stream_id,
                    &req.response_channel,
                    EventCode::AuthenticationRejected,
                    "authentication rejected",
                );
            }
        }
        Ok(())
    }

    fn is_valid_challenge_response_session(
        sess: &ConsensusSession,
        correlation_id: i64,
        img_corr_id: i64,
    ) -> bool {
        !sess.is_open
            && sess.challenge_token.is_some()
            && sess.correlation_id == correlation_id
            && sess.ingress_image_correlation_id == Some(img_corr_id)
    }

    fn handle_challenge_response(
        &mut self,
        resp: ChallengeResponse,
        img_corr_id: i64,
        now_ns: i64,
    ) -> Result<()> {
        if self.try_handle_control_challenge_response(&resp, img_corr_id, now_ns) {
            return Ok(());
        }
        let valid_pending = self
            .sessions
            .get(resp.cluster_session_id)
            .is_some_and(|sess| {
                Self::is_valid_challenge_response_session(sess, resp.correlation_id, img_corr_id)
            });
        if !valid_pending {
            self.counters.invalid_request_count.atomic().increment_ordered();
            return Ok(());
        }
        let now_ms = self.ctx.epoch_clock.time();
        let outcome = self.ctx.authenticator.on_challenge_response(
            resp.cluster_session_id,
            &resp.encoded_credentials,
            now_ms,
        );

        let Some(sess) = self.sessions.get_mut(resp.cluster_session_id) else {
            return Ok(());
        };
        match outcome {
            AuthOutcome::Authenticated(principal) => {
                sess.correlation_id = resp.correlation_id;
                sess.encoded_principal = principal.clone();
                sess.challenge_token = None;
                sess.time_of_last_activity_ns = now_ns;

                let open_ev = SessionOpenEvent {
                    leadership_term_id: self.leadership_term_id,
                    correlation_id: resp.correlation_id,
                    cluster_session_id: sess.id,
                    timestamp: now_ms,
                    response_stream_id: sess.response_stream_id,
                    response_channel: sess.response_channel.clone(),
                    encoded_principal: principal,
                };
                self.encode_buf.clear();
                open_ev.encode(&mut self.encode_buf);
                self.control_handle
                    .set_session_principal(sess.id, open_ev.encoded_principal);
                if let Some(ref pub_arc) = self.leader_publication {
                    let pos = {
                        let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
                        Self::offer_log_blocking(&mut pub_, &self.encode_buf)?
                    };
                    self.appended_position = self.appended_position.max(pos);
                    sess.open_log_position = pos;
                    self.pending_open_sessions += 1;
                }
            }
            AuthOutcome::Challenge(encoded_challenge) => {
                if let Some(pub_) = sess.response_publication.as_mut() {
                    self.encode_buf.clear();
                    Challenge {
                        correlation_id: resp.correlation_id,
                        cluster_session_id: sess.id,
                        encoded_challenge,
                    }
                    .encode(&mut self.encode_buf);
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
            AuthOutcome::Rejected => {
                if let Some(mut s) = self.sessions.remove(resp.cluster_session_id) {
                    if let Some(pub_) = s.response_publication.as_mut() {
                        self.encode_buf.clear();
                        SessionEvent {
                            cluster_session_id: s.id,
                            correlation_id: resp.correlation_id,
                            leadership_term_id: self.leadership_term_id,
                            leader_member_id: self.ctx.member_id,
                            code: EventCode::AuthenticationRejected,
                            version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
                            leader_heartbeat_timeout_ns: self.ctx.leader_heartbeat_timeout_ns,
                            detail: "authentication rejected".to_string(),
                        }
                        .encode(&mut self.encode_buf);
                        let _ = pub_.offer(&self.encode_buf);
                    }
                    s.close_response();
                }
            }
        }
        Ok(())
    }

    fn handle_admin_request(&mut self, req: AdminRequest, img_corr_id: i64) -> Result<()> {
        if self.role != ClusterRole::Leader
            || !self.check_and_pin_session_ingress(
                req.cluster_session_id,
                img_corr_id,
                req.leadership_term_id,
            )
        {
            return Ok(());
        }
        let principal = match self.sessions.get(req.cluster_session_id) {
            Some(sess) if sess.is_open => sess.encoded_principal.clone(),
            _ => return Ok(()),
        };
        if !self.ctx.authorisation_service.is_authorised(
            CLUSTER_SCHEMA_ID as i32,
            TEMPLATE_ADMIN_REQUEST,
            &principal,
        ) {
            let msg = format!(
                "Execution of the {:?} request was not authorised",
                req.request_type
            );
            if let Some(sess) = self.sessions.get_mut(req.cluster_session_id) {
                if let Some(pub_) = sess.response_publication.as_mut() {
                    self.encode_buf.clear();
                    AdminResponse {
                        cluster_session_id: req.cluster_session_id,
                        correlation_id: req.correlation_id,
                        request_type: req.request_type,
                        response_code: AdminResponseCode::UnauthorisedAccess,
                        message: msg,
                        payload: Vec::new(),
                    }
                    .encode(&mut self.encode_buf);
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
            return Ok(());
        }

        let mut ok = true;
        let mut msg = String::new();
        match req.request_type {
            AdminRequestType::Snapshot => {
                if let Err(e) = self.append_cluster_action(ClusterAction::Snapshot) {
                    ok = false;
                    msg = e.to_string();
                }
            }
        }

        if let Some(sess) = self.sessions.get_mut(req.cluster_session_id) {
            if let Some(pub_) = sess.response_publication.as_mut() {
                self.encode_buf.clear();
                AdminResponse {
                    cluster_session_id: req.cluster_session_id,
                    correlation_id: req.correlation_id,
                    request_type: req.request_type,
                    response_code: if ok {
                        AdminResponseCode::Ok
                    } else {
                        AdminResponseCode::Error
                    },
                    message: msg,
                    payload: Vec::new(),
                }
                .encode(&mut self.encode_buf);
                let _ = pub_.offer(&self.encode_buf);
            }
        }
        Ok(())
    }

    fn try_offer_service_message(
        &mut self,
        origin_service_id: Option<usize>,
        payload: &[u8],
    ) -> Option<i64> {
        let pub_arc = self.leader_publication.clone()?;
        let svc_sid = self.next_service_session_id;
        let new_hdr = SessionMessageHeader {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: svc_sid,
            timestamp: self.cluster_time(),
        }
        .encode_header_bytes();
        let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
        let pos = pub_.offer_two(&new_hdr, payload, None).ok()?;
        self.log_service_session_id = svc_sid;
        self.next_service_session_id = svc_sid
            .checked_add(1)
            .filter(|&v| v < 0)
            .unwrap_or(SERVICE_SESSION_ID_BASE + 1);
        sync_service_trackers(&mut self.service_trackers, origin_service_id, svc_sid);
        self.appended_position = self.appended_position.max(pos);
        Some(pos)
    }

    fn poll_service_messages(&mut self, _now_ns: i64) -> Result<usize> {
        let mut queued_work = 0usize;
        if self.role == ClusterRole::Leader {
            while let Some((origin_svc, payload)) = self.pending_service_messages.pop_front() {
                if self.try_offer_service_message(origin_svc, &payload).is_some() {
                    queued_work += 1;
                } else {
                    self.pending_service_messages.push_front((origin_svc, payload));
                    break;
                }
            }
        }

        let mut msgs: Vec<Vec<u8>> = Vec::new();
        let n = self.cm_assembler.poll(
            &self.cm_subscription,
            FRAGMENT_LIMIT,
            |data, _| msgs.push(data.to_vec()),
        );

        for data in msgs {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_SERVICE_ACK => {
                    if let Ok(ack) = ServiceAck::decode(&data) {
                        if let Some(snap) = self.pending_snapshot.as_mut() {
                            if ack.log_position == snap.log_position {
                                snap.service_acks.insert(ack.service_id, ack.relevant_id);
                            }
                        }
                        if let Some(term) = self.pending_termination.as_mut() {
                            if ack.log_position >= term.log_position {
                                term.acks.insert(ack.service_id, true);
                            }
                        }
                    }
                }
                TEMPLATE_SCHEDULE_TIMER => {
                    if let Ok(st) = ScheduleTimer::decode(&data) {
                        self.timers.schedule_timer(st.correlation_id, st.deadline);
                    }
                }
                TEMPLATE_CANCEL_TIMER => {
                    if let Ok(ct) = CancelTimer::decode(&data) {
                        self.timers.cancel_timer(ct.correlation_id);
                    }
                }
                TEMPLATE_CLOSE_SESSION => {
                    if self.role == ClusterRole::Leader {
                        if let Ok(cs) = CloseSession::decode(&data) {
                            self.close_session_in_log(
                                cs.cluster_session_id,
                                CloseReason::ServiceAction,
                            )?;
                        }
                    }
                }
                TEMPLATE_SESSION_MESSAGE_HEADER if self.role == ClusterRole::Leader => {
                    let body_off = SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize;
                    if data.len() >= body_off && data.len() >= SESSION_HEADER_LENGTH {
                        if let Ok(hdr) = SessionMessageHeader::decode(&data) {
                            let origin_svc = hdr
                                .cluster_session_id
                                .checked_sub(SERVICE_SESSION_ID_BASE)
                                .and_then(|v| usize::try_from(v).ok())
                                .filter(|&idx| idx < self.service_trackers.len());
                            let payload = &data[body_off..];
                            let pending_cap = if self.ctx.pending_message_capacity > 0 {
                                self.ctx.pending_message_capacity as usize
                            } else {
                                DEFAULT_PENDING_SERVICE_MESSAGE_CAPACITY
                            };
                            if !self.pending_service_messages.is_empty()
                                || self.try_offer_service_message(origin_svc, payload).is_none()
                            {
                                if self.pending_service_messages.len() >= pending_cap {
                                    self.counters
                                        .invalid_request_count
                                        .atomic()
                                        .increment_ordered();
                                } else {
                                    self.pending_service_messages
                                        .push_back((origin_svc, payload.to_vec()));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(n + queued_work)
    }

    fn poll_timers(&mut self, _now_ns: i64) -> Result<usize> {
        if self.role != ClusterRole::Leader || self.timers.is_empty() {
            return Ok(0);
        }
        let now_time = self.cluster_time();
        let leadership_term_id = self.leadership_term_id;
        let Some(pub_arc) = self.leader_publication.clone() else {
            return Ok(0);
        };
        let buf = &mut self.encode_buf;
        let appended = &mut self.appended_position;
        let expired = {
            let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
            self.timers.poll(now_time, 16, &mut |correlation_id| {
                buf.clear();
                TimerEvent {
                    leadership_term_id,
                    correlation_id,
                    timestamp: now_time,
                }
                .encode(buf);
                match pub_.offer(buf) {
                    Ok(pos) => {
                        *appended = (*appended).max(pos);
                        true
                    }
                    Err(_) => false,
                }
            })
        };
        Ok(expired)
    }

    fn update_leader_commit_position(&mut self, now_ns: i64) -> Result<usize> {
        let mut work = 0usize;
        let pub_pos = self
            .leader_publication
            .as_ref()
            .map(|p| p.lock().expect("leader_publication poisoned").position())
            .unwrap_or(0);
        self.appended_position = self.appended_position.max(pub_pos);
        if let Some(rec_pos) = self.poll_local_recording_pos(self.log_session_id) {
            self.durable_append_position = self.durable_append_position.max(rec_pos);
        }

        if let Some(self_m) = self.members.iter_mut().find(|m| m.id == self.ctx.member_id) {
            self_m.leadership_term_id = self.leadership_term_id;
            self_m.log_position = self.durable_append_position;
            self_m.time_of_last_append_ns = now_ns;
        }

        let new_commit = if self.members.len() <= 1 {
            self.durable_append_position
        } else {
            self.quorum_buf.clear();
            let mut positions = std::mem::take(&mut self.quorum_buf);
            let pos = quorum_position_in_term(
                &self.members,
                self.leadership_term_id,
                now_ns,
                self.ctx.leader_heartbeat_timeout_ns,
                &mut positions,
            );
            self.quorum_buf = positions;
            pos.min(self.durable_append_position)
        };

        if new_commit > self.commit_position {
            self.commit_position = new_commit;
            self.counters
                .commit_position
                .atomic()
                .set_ordered(self.commit_position);
            self.broadcast_commit_position();
            work += 1;
        } else if now_ns >= self.next_heartbeat_ns && self.members.len() > 1 {
            self.next_heartbeat_ns = now_ns + HEARTBEAT_INTERVAL_NS;
            self.broadcast_commit_position();
        }

        // Notify newly committed client sessions (`SessionEvent::Ok`).
        if self.pending_open_sessions > 0 {
            let detail = &self.cached_ingress_endpoints;
            let mut newly_opened: Vec<(i64, Option<i64>)> = Vec::new();
            for sess in self.sessions.values_mut() {
                if !sess.open_committed
                    && sess.open_log_position != NULL_VALUE_I64
                    && self.commit_position >= sess.open_log_position
                {
                    let _ = sess.connect_response(&self.aeron);
                    if let Some(pub_) = sess.response_publication.as_mut() {
                        if !pub_.is_connected() {
                            continue;
                        }
                        self.encode_buf.clear();
                        SessionEvent {
                            cluster_session_id: sess.id,
                            correlation_id: sess.correlation_id,
                            leadership_term_id: self.leadership_term_id,
                            leader_member_id: self.ctx.member_id,
                            code: EventCode::Ok,
                            version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
                            leader_heartbeat_timeout_ns: self.ctx.leader_heartbeat_timeout_ns,
                            detail: detail.clone(),
                        }
                        .encode(&mut self.encode_buf);
                        if pub_.offer(&self.encode_buf).is_ok() {
                            sess.is_open = true;
                            sess.open_committed = true;
                            self.pending_open_sessions = self.pending_open_sessions.saturating_sub(1);
                            newly_opened.push((sess.id, sess.ingress_image_correlation_id));
                            work += 1;
                        }
                    }
                }
            }
            if !newly_opened.is_empty() {
                newly_opened.sort_unstable_by_key(|(sid, _)| *sid);
                if let Some(mut ext) = self.extension.take() {
                    let mut res = Ok(());
                    for (sid, img_corr_id) in newly_opened {
                        if let Err(e) = ext.on_session_opened(sid, img_corr_id) {
                            res = Err(e);
                            break;
                        }
                    }
                    self.extension = Some(ext);
                    res?;
                }
            }
        }

        Ok(work)
    }

    fn check_control_toggle(&mut self, _now_ns: i64) -> Result<usize> {
        let val = self.counters.control_toggle.get();
        let state = ToggleState::from_i64(val);
        match state {
            ToggleState::Suspend => {
                if !self.suspended {
                    self.append_cluster_action(ClusterAction::Suspend)?;
                    self.suspended = true;
                    self.counters
                        .module_state
                        .atomic()
                        .set_ordered(ConsensusModuleState::Suspended as i64);
                }
                ToggleState::reset(&self.counters.control_toggle.atomic());
                Ok(1)
            }
            ToggleState::Resume => {
                if self.suspended {
                    self.append_cluster_action(ClusterAction::Resume)?;
                    self.suspended = false;
                    self.counters
                        .module_state
                        .atomic()
                        .set_ordered(ConsensusModuleState::Active as i64);
                }
                ToggleState::reset(&self.counters.control_toggle.atomic());
                Ok(1)
            }
            ToggleState::Snapshot => {
                self.append_cluster_action(ClusterAction::Snapshot)?;
                ToggleState::reset(&self.counters.control_toggle.atomic());
                Ok(1)
            }
            ToggleState::StandbySnapshot => {
                self.append_cluster_action_with_flags(
                    ClusterAction::Snapshot,
                    CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT,
                )?;
                ToggleState::reset(&self.counters.control_toggle.atomic());
                Ok(1)
            }
            ToggleState::Shutdown => {
                self.shutdown_after_snapshot = true;
                self.counters
                    .module_state
                    .atomic()
                    .set_ordered(ConsensusModuleState::Quitting as i64);
                if self.pending_snapshot.is_none() {
                    self.append_cluster_action(ClusterAction::Snapshot)?;
                }
                ToggleState::reset(&self.counters.control_toggle.atomic());
                Ok(1)
            }
            ToggleState::Abort => {
                let term_pos = self.commit_position;
                self.counters
                    .module_state
                    .atomic()
                    .set_ordered(ConsensusModuleState::Terminating as i64);
                self.broadcast_termination_position(term_pos);
                self.initiate_service_termination(term_pos, false)?;
                ToggleState::reset(&self.counters.control_toggle.atomic());
                self.terminated = true;
                Ok(1)
            }
            _ => Ok(0),
        }
    }

    fn broadcast_termination_position(&mut self, log_position: i64) {
        self.encode_buf.clear();
        TerminationPosition {
            leadership_term_id: self.leadership_term_id,
            log_position,
        }
        .encode(&mut self.encode_buf);
        for m in &mut self.members {
            if m.id != self.ctx.member_id {
                if let Some(pub_) = m.publication.as_mut() {
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
        }
    }

    fn append_cluster_action(&mut self, action: ClusterAction) -> Result<i64> {
        self.append_cluster_action_with_flags(action, CLUSTER_ACTION_FLAGS_DEFAULT)
    }

    fn append_cluster_action_with_flags(
        &mut self,
        action: ClusterAction,
        flags: i32,
    ) -> Result<i64> {
        let Some(pub_arc) = self.leader_publication.clone() else {
            return Err(ClusterError::InvalidState("not leader".into()));
        };
        let ts = self.cluster_time();
        let aligned_frame = aeron_common::bitutil::align(
            aeron_common::protocol::DATA_HEADER_LENGTH
                + crate::codecs::SBE_MESSAGE_HEADER_LENGTH
                + ClusterActionRequest::BLOCK_LENGTH as usize,
            aeron_common::protocol::FRAME_ALIGNMENT,
        ) as i64;
        let end_pos = {
            let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
            let cur_pos = pub_.position();
            let term_len = pub_.term_buffer_length() as i64;
            let term_rem = term_len - (cur_pos & (term_len - 1));
            let expected_end_pos = if term_rem < aligned_frame {
                cur_pos + term_rem + aligned_frame
            } else {
                cur_pos + aligned_frame
            };
            self.encode_buf.clear();
            ClusterActionRequest {
                log_position: expected_end_pos,
                leadership_term_id: self.leadership_term_id,
                term_base_log_position: self.term_base_log_position,
                timestamp: ts,
                action,
                flags,
            }
            .encode(&mut self.encode_buf);
            Self::offer_log_blocking(&mut pub_, &self.encode_buf)?
        };
        self.appended_position = self.appended_position.max(end_pos);

        if action == ClusterAction::Snapshot
            && (flags & CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT) == 0
        {
            self.pending_snapshot = Some(PendingSnapshot {
                log_position: end_pos,
                leadership_term_id: self.leadership_term_id,
                term_base_log_position: self.term_base_log_position,
                timestamp: ts,
                service_acks: HashMap::new(),
            });
        }
        Ok(end_pos)
    }

    fn check_pending_snapshot(&mut self, now_ns: i64) -> Result<usize> {
        let ready = match self.pending_snapshot.as_ref() {
            Some(snap) => {
                self.commit_position >= snap.log_position
                    && snap.service_acks.len() >= self.ctx.service_count.max(0) as usize
            }
            None => false,
        };
        if !ready {
            return Ok(0);
        }

        if self.role == ClusterRole::Leader && self.extension.is_some() {
            self.refresh_control_handle(now_ns);
            if let Some(mut ext) = self.extension.take() {
                let res = ext.consensus_work(now_ns);
                self.extension = Some(ext);
                res?;
            }
        }

        let start_ns = self.ctx.nano_clock.nano_time();
        let snap = self.pending_snapshot.take().unwrap();
        let cm_rec_id = self.write_cm_snapshot(&snap)?;
        self.refresh_control_handle(now_ns);

        // Record snapshot entries in RecordingLog (services + consensus module).
        for sid in (0..self.ctx.service_count).rev() {
            if let Some(&svc_rec_id) = snap.service_acks.get(&sid) {
                if svc_rec_id != NULL_VALUE_I64 {
                    self.recording_log.append_snapshot(
                        svc_rec_id,
                        snap.leadership_term_id,
                        snap.term_base_log_position,
                        snap.log_position,
                        snap.timestamp,
                        sid,
                    )?;
                }
            }
        }
        self.recording_log.append_snapshot(
            cm_rec_id,
            snap.leadership_term_id,
            snap.term_base_log_position,
            snap.log_position,
            snap.timestamp,
            CONSENSUS_MODULE_SERVICE_ID,
        )?;
        self.counters.snapshot_counter.atomic().increment_ordered();
        let elapsed_ns = self.ctx.nano_clock.nano_time().saturating_sub(start_ns);
        let max_c = self.counters.max_snapshot_duration.atomic();
        if elapsed_ns > max_c.get() {
            max_c.set_ordered(elapsed_ns);
        }
        if self.ctx.snapshot_duration_threshold_ns > 0
            && elapsed_ns > self.ctx.snapshot_duration_threshold_ns
        {
            self.counters
                .snapshot_duration_exceeded
                .atomic()
                .increment_ordered();
        }
        if self.shutdown_after_snapshot {
            self.shutdown_after_snapshot = false;
            self.counters
                .module_state
                .atomic()
                .set_ordered(ConsensusModuleState::Terminating as i64);
            self.broadcast_termination_position(snap.log_position);
            self.initiate_service_termination(snap.log_position, true)?;
        }
        Ok(1)
    }

    fn on_standby_snapshot_notification(
        &mut self,
        msg: StandbySnapshot,
        img_corr_id: i64,
        now_ns: i64,
    ) {
        if !self.ctx.accept_standby_snapshots || msg.snapshots.is_empty() {
            return;
        }
        let corr_id = msg.correlation_id;
        let resp_stream_id = msg.response_stream_id;
        let resp_ch = msg.response_channel.clone();
        let creds = msg.encoded_credentials.clone();
        let is_ipc_ctrl = is_ipc_channel(&self.ctx.consensus_channel);
        self.authenticate_control_request(
            ControlAuthAction::StandbySnapshot(msg),
            TEMPLATE_STANDBY_SNAPSHOT,
            corr_id,
            img_corr_id,
            resp_stream_id,
            &resp_ch,
            is_ipc_ctrl,
            &creds,
            now_ns,
        );
    }

    fn is_valid_standby_snapshot_batch(
        msg: &StandbySnapshot,
        svc_count: usize,
        leadership_term_id: i64,
        require_hostname_endpoints: bool,
    ) -> bool {
        if msg.snapshots.len() != svc_count + 1 {
            return false;
        }
        if msg.snapshots.iter().any(|e| {
            e.recording_id < 0
                || e.term_base_log_position < 0
                || e.timestamp < 0
        }) {
            return false;
        }
        let Some(cm_anchor) = msg
            .snapshots
            .iter()
            .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
        else {
            return false;
        };
        let anchor_term = cm_anchor.leadership_term_id;
        let anchor_pos = cm_anchor.log_position;
        let anchor_base = cm_anchor.term_base_log_position;
        let anchor_ep = cm_anchor.archive_endpoint.as_str();
        if anchor_term < 0
            || anchor_term > leadership_term_id
            || anchor_pos < anchor_base
            || parse_strict_unicast_endpoint(anchor_ep).is_none()
            || (require_hostname_endpoints && crate::member::is_ip_literal_endpoint(anchor_ep))
        {
            return false;
        }
        if !msg.snapshots.iter().all(|e| {
            e.leadership_term_id == anchor_term
                && e.term_base_log_position == anchor_base
                && e.log_position == anchor_pos
                && e.archive_endpoint == anchor_ep
        }) {
            return false;
        }
        let mut seen_rec_ids = std::collections::HashSet::with_capacity(msg.snapshots.len());
        if !msg.snapshots.iter().all(|e| seen_rec_ids.insert(e.recording_id)) {
            return false;
        }
        for sid in 0..svc_count as i32 {
            if msg.snapshots.iter().filter(|e| e.service_id == sid).count() != 1 {
                return false;
            }
        }
        true
    }

    fn on_standby_snapshot_notification_authorized(&mut self, msg: StandbySnapshot, now_ns: i64) {
        if !self.ctx.accept_standby_snapshots || msg.snapshots.is_empty() {
            return;
        }
        let svc_count = self.ctx.service_count.max(0) as usize;
        if !Self::is_valid_standby_snapshot_batch(
            &msg,
            svc_count,
            self.leadership_term_id,
            self.ctx.require_hostname_endpoints,
        ) {
            return;
        }
        let cm_anchor = msg
            .snapshots
            .iter()
            .find(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID)
            .expect("validated");
        let anchor_term = cm_anchor.leadership_term_id;
        let anchor_pos = cm_anchor.log_position;
        let anchor_ep = cm_anchor.archive_endpoint.trim();
        let already_pending = self.pending_standby_snapshots.iter().any(|b| {
            b.entries.iter().any(|e| {
                e.service_id == CONSENSUS_MODULE_SERVICE_ID
                    && e.leadership_term_id == anchor_term
                    && e.log_position == anchor_pos
                    && e.archive_endpoint.trim() == anchor_ep
            })
        });
        let already_recorded = self.recording_log.entries().iter().any(|e| {
            e.is_valid
                && e.entry_type == crate::state_files::ENTRY_TYPE_STANDBY_SNAPSHOT
                && e.service_id == CONSENSUS_MODULE_SERVICE_ID
                && e.leadership_term_id == anchor_term
                && e.log_position == anchor_pos
                && e.archive_endpoint.trim() == anchor_ep
        });
        if already_pending || already_recorded {
            return;
        }
        if self.pending_standby_snapshots.len() >= MAX_PENDING_STANDBY_SNAPSHOTS {
            self.pending_standby_snapshots.remove(0);
        }
        self.pending_standby_snapshots.push(PendingStandbySnapshot {
            received_at_ns: now_ns,
            entries: msg.snapshots,
        });
    }

    fn check_pending_standby_snapshots(&mut self, now_ns: i64) -> Result<usize> {
        if self.pending_standby_snapshots.is_empty() {
            return Ok(0);
        }
        let delay_ns = self.ctx.standby_snapshot_notification_processing_delay_ns;
        let commit_pos = self.commit_position;
        let mut recorded = 0usize;
        let mut remaining = Vec::new();
        let pending = std::mem::take(&mut self.pending_standby_snapshots);
        for batch in pending {
            let max_pos = batch.entries.iter().map(|e| e.log_position).max().unwrap_or(0);
            if commit_pos >= max_pos && now_ns.saturating_sub(batch.received_at_ns) >= delay_ns {
                for e in &batch.entries {
                    let ep = e.archive_endpoint.trim();
                    if !ep.is_empty() {
                        self.recording_log.append_standby_snapshot(
                            e.recording_id,
                            e.leadership_term_id,
                            e.term_base_log_position,
                            e.log_position,
                            e.timestamp,
                            e.service_id,
                            ep,
                        )?;
                        let to_invalidate: Vec<usize> = self
                            .recording_log
                            .entries()
                            .iter()
                            .filter(|old| {
                                old.is_valid
                                    && old.entry_type
                                        == crate::state_files::ENTRY_TYPE_STANDBY_SNAPSHOT
                                    && old.service_id == e.service_id
                                    && old.archive_endpoint.trim() == ep
                                    && (old.leadership_term_id, old.log_position)
                                        < (e.leadership_term_id, e.log_position)
                            })
                            .map(|old| old.entry_index)
                            .collect();
                        for idx in to_invalidate {
                            self.recording_log.invalidate_entry(idx)?;
                        }
                        recorded += 1;
                    }
                }
                if let Some(c) = self.counters.standby_snapshots_received.as_ref() {
                    c.atomic().increment_ordered();
                }
            } else {
                remaining.push(batch);
            }
        }
        self.pending_standby_snapshots = remaining;
        Ok(recorded)
    }

    fn write_cm_snapshot(&mut self, snap: &PendingSnapshot) -> Result<i64> {
        let meta = CmSnapshotMeta {
            log_position: snap.log_position,
            leadership_term_id: snap.leadership_term_id,
            term_base_log_position: snap.term_base_log_position,
            time_unit: self.ctx.time_unit,
            app_version: self.ctx.app_version,
            snapshot_channel: self.ctx.snapshot_channel.clone(),
            snapshot_stream_id: self.ctx.snapshot_stream_id,
        };
        let sessions = self
            .sessions
            .values()
            .filter(|s| s.is_open)
            .map(|s| CmSnapshotSession {
                id: s.id,
                correlation_id: s.correlation_id,
                response_stream_id: s.response_stream_id,
                response_channel: s.response_channel.clone(),
                open_log_position: s.open_log_position,
                time_of_last_activity_ns: s.time_of_last_activity_ns,
            })
            .collect();
        let state = CmSnapshotState {
            sessions,
            timers: std::mem::replace(&mut self.timers, IndexedHeapTimerService::new()),
            next_session_id: self.next_session_id,
            next_service_session_id: self.next_service_session_id,
            log_service_session_id: self.log_service_session_id,
            pending_message_capacity: self.ctx.pending_message_capacity,
            service_trackers: self.service_trackers.clone(),
        };
        let timeout = Duration::from_nanos(self.ctx.snapshot_replication_timeout_ns as u64);
        let mut ext = self.extension.take();
        let res = write_cm_snapshot_to_archive(
            &self.aeron,
            &mut self.archive,
            &meta,
            &state,
            timeout,
            |pub_| {
                if let Some(ref mut e) = ext {
                    e.on_take_snapshot(pub_)?;
                }
                Ok(())
            },
        );
        self.extension = ext;
        self.timers = state.timers;
        res
    }

    fn initiate_service_termination(&mut self, log_position: i64, ack_required: bool) -> Result<()> {
        self.encode_buf.clear();
        ServiceTerminationPosition {
            log_position,
            ack_required,
        }
        .encode(&mut self.encode_buf);
        let _ = self.service_publication.offer(&self.encode_buf);
        if ack_required {
            self.pending_termination = Some(PendingTermination {
                log_position,
                acks: HashMap::new(),
            });
        }
        Ok(())
    }

    fn check_pending_termination(&mut self, _now_ns: i64) -> Result<usize> {
        let ready = match self.pending_termination.as_ref() {
            Some(term) => term.acks.len() >= self.ctx.service_count.max(0) as usize,
            None => false,
        };
        if ready {
            self.pending_termination = None;
            let _ = self
                .recording_log
                .commit_log_position(self.leadership_term_id, self.commit_position);
            self.terminated = true;
            return Ok(1);
        }
        Ok(0)
    }

    fn check_session_timeouts(&mut self, now_ns: i64) -> Result<usize> {
        if self.sessions.is_empty() {
            return Ok(0);
        }
        let mut expired: Vec<i64> = Vec::new();
        let mut expired_challenges: Vec<i64> = Vec::new();
        for s in self.sessions.values() {
            if s.is_open
                && now_ns.saturating_sub(s.time_of_last_activity_ns) > self.ctx.session_timeout_ns
            {
                expired.push(s.id);
            } else if !s.is_open
                && s.challenge_token.is_some()
                && now_ns.saturating_sub(s.time_of_last_activity_ns) > CONTROL_AUTH_TIMEOUT_NS
            {
                expired_challenges.push(s.id);
            }
        }
        let mut count = expired_challenges.len();
        for sid in expired_challenges {
            if let Some(mut s) = self.sessions.remove(sid) {
                s.close_response();
            }
        }
        if expired.is_empty() {
            return Ok(count);
        }
        expired.sort_unstable();
        count += expired.len();
        for sid in expired {
            self.close_session_in_log(sid, CloseReason::Timeout)?;
            self.counters.client_timeout_count.atomic().increment_ordered();
        }
        Ok(count)
    }

    fn close_session_in_log(&mut self, session_id: i64, reason: CloseReason) -> Result<()> {
        self.control_handle.remove_session_principal(session_id);
        self.pending_egress_retry.remove(&session_id);
        let Some(mut sess) = self.sessions.remove(session_id) else {
            return Ok(());
        };
        if !sess.open_committed && sess.open_log_position != NULL_VALUE_I64 {
            self.pending_open_sessions = self.pending_open_sessions.saturating_sub(1);
        }
        let ts = self.cluster_time();
        self.encode_buf.clear();
        SessionCloseEvent {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: session_id,
            timestamp: ts,
            close_reason: reason,
        }
        .encode(&mut self.encode_buf);
        if let Some(ref pub_arc) = self.leader_publication {
            let mut pub_ = pub_arc.lock().expect("leader_publication poisoned");
            if let Ok(pos) = Self::offer_log_blocking(&mut pub_, &self.encode_buf) {
                self.appended_position = self.appended_position.max(pos);
            }
        }
        sess.close_response();
        if let Some(mut ext) = self.extension.take() {
            let res = ext.on_session_closed(session_id, reason);
            self.extension = Some(ext);
            res?;
        }
        Ok(())
    }

    fn handle_backup_query(
        &mut self,
        q: &BackupQuery,
        img_corr_id: i64,
        allow_ipc_response: bool,
        now_ns: i64,
    ) {
        let corr_id = q.correlation_id;
        let resp_stream_id = q.response_stream_id;
        let resp_ch = q.response_channel.clone();
        let creds = q.encoded_credentials.clone();
        self.authenticate_control_request(
            ControlAuthAction::BackupQuery(q.clone()),
            TEMPLATE_BACKUP_QUERY,
            corr_id,
            img_corr_id,
            resp_stream_id,
            &resp_ch,
            allow_ipc_response,
            &creds,
            now_ns,
        );
    }

    fn handle_backup_query_authorized(&mut self, q: &BackupQuery) {
        if q.version > 0 && semantic_version_major(q.version) != CONSENSUS_PROTOCOL_MAJOR_VERSION {
            if !q.response_channel.is_empty() {
                self.send_single_session_event(
                    NULL_VALUE_I64,
                    q.correlation_id,
                    q.response_stream_id,
                    &q.response_channel,
                    EventCode::Error,
                    &format!("incompatible consensus protocol version {}", q.version),
                );
            }
            return;
        }
        let last_term = self.recording_log.find_last_term().cloned();
        let log_rec = self.log_recording_id;
        let svc_count = self.ctx.service_count.max(0) as usize;
        let latest = self.recording_log.latest_snapshots(svc_count);
        let cm_pos_ok = latest
            .iter()
            .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
            .is_some_and(|cm| {
                (0..svc_count as i32).all(|sid| latest.iter().any(|s| s.service_id == sid))
                    && (q.log_position == NULL_VALUE_I64
                        || q.log_position == i64::MAX
                        || cm.log_position <= q.log_position)
            });
        let snapshots: Vec<BackupSnapshotEntry> = if cm_pos_ok {
            latest
                .into_iter()
                .map(|e| BackupSnapshotEntry {
                    recording_id: e.recording_id,
                    leadership_term_id: e.leadership_term_id,
                    term_base_log_position: e.term_base_log_position,
                    log_position: e.log_position,
                    timestamp: e.timestamp,
                    service_id: e.service_id,
                })
                .collect()
        } else {
            Vec::new()
        };

        self.encode_buf.clear();
        BackupResponse {
            correlation_id: q.correlation_id,
            log_recording_id: log_rec,
            log_leadership_term_id: self.leadership_term_id,
            log_term_base_log_position: self.term_base_log_position,
            last_leadership_term_id: last_term
                .as_ref()
                .map(|t| t.leadership_term_id)
                .unwrap_or(self.leadership_term_id),
            last_term_base_log_position: last_term
                .as_ref()
                .map(|t| t.term_base_log_position)
                .unwrap_or(self.term_base_log_position),
            commit_position_counter_id: self.counters.commit_position.id(),
            leader_member_id: self.leader_member_id,
            member_id: self.ctx.member_id,
            snapshots,
            cluster_members: ClusterMember::encode_as_string(&self.members),
        }
        .encode(&mut self.encode_buf);

        self.enqueue_control_response(
            &q.response_channel,
            q.response_stream_id,
            self.encode_buf.clone(),
        );
    }

    fn send_cluster_members_response(&mut self, q: &ClusterMembersQuery) {
        self.encode_buf.clear();
        if q.extended {
            let active_members = self
                .members
                .iter()
                .map(|m| MemberStatusEntry {
                    leadership_term_id: m.leadership_term_id,
                    log_position: m.log_position,
                    time_of_last_append_ns: m.time_of_last_append_ns,
                    member_id: m.id,
                    ingress_endpoint: m.ingress_endpoint.clone(),
                    consensus_endpoint: m.consensus_endpoint.clone(),
                    log_endpoint: m.log_endpoint.clone(),
                    catchup_endpoint: m.catchup_endpoint.clone(),
                    archive_endpoint: m.archive_endpoint.clone(),
                })
                .collect();
            ClusterMembersExtendedResponse {
                correlation_id: q.correlation_id,
                current_time_ns: self.ctx.nano_clock.nano_time(),
                leader_member_id: self.leader_member_id,
                member_id: self.ctx.member_id,
                active_members,
                passive_members: Vec::new(),
            }
            .encode(&mut self.encode_buf);
        } else {
            ClusterMembersResponse {
                correlation_id: q.correlation_id,
                leader_member_id: self.leader_member_id,
                active_members: ClusterMember::encode_as_string(&self.members),
                passive_followers: String::new(),
            }
            .encode(&mut self.encode_buf);
        }
        let _ = self.service_publication.offer(&self.encode_buf);
    }

    fn broadcast_commit_position(&mut self) {
        self.encode_buf.clear();
        CommitPosition {
            leadership_term_id: self.leadership_term_id,
            log_position: self.commit_position,
            leader_member_id: self.ctx.member_id,
        }
        .encode(&mut self.encode_buf);

        for m in &mut self.members {
            if m.id != self.ctx.member_id {
                m.ensure_consensus_publication(
                    &self.aeron,
                    self.ctx.consensus_stream_id,
                    self.ctx.member_id,
                );
                if let Some(pub_) = m.publication.as_mut() {
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
        }
    }

    fn send_append_position_to_leader(&mut self, position: i64) {
        self.encode_buf.clear();
        AppendPosition {
            leadership_term_id: self.leadership_term_id,
            log_position: position,
            follower_member_id: self.ctx.member_id,
            flags: 0,
        }
        .encode(&mut self.encode_buf);

        if let Some(leader) = self
            .members
            .iter_mut()
            .find(|m| m.id == self.leader_member_id)
        {
            leader.ensure_consensus_publication(
                &self.aeron,
                self.ctx.consensus_stream_id,
                self.ctx.member_id,
            );
            if let Some(pub_) = leader.publication.as_mut() {
                let _ = pub_.offer(&self.encode_buf);
            }
        }
    }

    fn send_new_leadership_term_to(&mut self, member_id: i32) {
        if let Some(rec_pos) = self.poll_local_recording_pos(self.log_session_id) {
            self.durable_append_position = self.durable_append_position.max(rec_pos);
        }
        self.encode_buf.clear();
        NewLeadershipTerm {
            log_leadership_term_id: self.leadership_term_id,
            next_leadership_term_id: NULL_VALUE_I64,
            next_term_base_log_position: NULL_VALUE_I64,
            next_log_position: NULL_VALUE_I64,
            leadership_term_id: self.leadership_term_id,
            term_base_log_position: self.term_base_log_position,
            log_position: self.durable_append_position,
            leader_recording_id: self.log_recording_id,
            timestamp: 0,
            leader_member_id: self.ctx.member_id,
            log_session_id: self.log_session_id,
            app_version: self.ctx.app_version,
            is_startup: false,
            commit_position: self.commit_position,
        }
        .encode(&mut self.encode_buf);

        if let Some(m) = self.members.iter_mut().find(|m| m.id == member_id) {
            m.ensure_consensus_publication(
                &self.aeron,
                self.ctx.consensus_stream_id,
                self.ctx.member_id,
            );
            if let Some(pub_) = m.publication.as_mut() {
                let _ = pub_.offer(&self.encode_buf);
            }
        }
    }

    fn send_vote_to(&mut self, candidate_id: i32, candidate_term_id: i64, vote: bool) {
        if let Some(rec_pos) = self.poll_local_recording_pos(self.log_session_id) {
            self.durable_append_position = self.durable_append_position.max(rec_pos);
        }
        self.encode_buf.clear();
        Vote {
            candidate_term_id,
            log_leadership_term_id: self.leadership_term_id,
            log_position: self.durable_append_position,
            candidate_member_id: candidate_id,
            follower_member_id: self.ctx.member_id,
            vote,
        }
        .encode(&mut self.encode_buf);

        if let Some(m) = self.members.iter_mut().find(|m| m.id == candidate_id) {
            m.ensure_consensus_publication(
                &self.aeron,
                self.ctx.consensus_stream_id,
                self.ctx.member_id,
            );
            if let Some(pub_) = m.publication.as_mut() {
                let _ = pub_.offer(&self.encode_buf);
            }
        }
    }

    fn handle_heartbeat_request(&mut self, req: &HeartbeatRequest, img_corr_id: i64, now_ns: i64) {
        let corr_id = req.correlation_id;
        let resp_stream_id = req.response_stream_id;
        let resp_ch = req.response_channel.clone();
        let creds = req.encoded_credentials.clone();
        let is_ipc_ctrl = is_ipc_channel(&self.ctx.consensus_channel);
        self.authenticate_control_request(
            ControlAuthAction::HeartbeatRequest(req.clone()),
            TEMPLATE_HEARTBEAT_REQUEST,
            corr_id,
            img_corr_id,
            resp_stream_id,
            &resp_ch,
            is_ipc_ctrl,
            &creds,
            now_ns,
        );
    }

    fn send_heartbeat_response_authorized(&mut self, req: &HeartbeatRequest) {
        if req.response_channel.is_empty() || req.response_stream_id == 0 {
            return;
        }
        self.encode_buf.clear();
        HeartbeatResponse {
            correlation_id: req.correlation_id,
        }
        .encode(&mut self.encode_buf);
        self.enqueue_control_response(
            &req.response_channel,
            req.response_stream_id,
            self.encode_buf.clone(),
        );
    }

    fn send_redirect_event(
        &mut self,
        correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
        leader_ingress_ep: &str,
    ) {
        self.send_single_session_event(
            NULL_VALUE_I64,
            correlation_id,
            response_stream_id,
            response_channel,
            EventCode::Redirect,
            leader_ingress_ep,
        );
    }

    fn send_single_session_event(
        &mut self,
        cluster_session_id: i64,
        correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
        code: EventCode,
        detail: &str,
    ) {
        if response_channel.is_empty() || response_stream_id == 0 {
            return;
        }
        self.encode_buf.clear();
        SessionEvent {
            cluster_session_id,
            correlation_id,
            leadership_term_id: self.leadership_term_id,
            leader_member_id: self.leader_member_id,
            code,
            version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
            leader_heartbeat_timeout_ns: self.ctx.leader_heartbeat_timeout_ns,
            detail: detail.to_string(),
        }
        .encode(&mut self.encode_buf);

        self.enqueue_control_response(
            response_channel,
            response_stream_id,
            self.encode_buf.clone(),
        );
    }

    fn poll_local_recording_pos(&mut self, session_id: i32) -> Option<i64> {
        if self.log_recording_id == NULL_VALUE_I64 {
            self.recording_pos_counter_id = NULL_COUNTER_ID;
            return None;
        }
        let reader = self.aeron.counters_reader();
        if self.recording_pos_counter_id != NULL_COUNTER_ID
            && !RecordingPos::is_active(&reader, self.recording_pos_counter_id, self.log_recording_id)
        {
            self.recording_pos_counter_id = NULL_COUNTER_ID;
        }
        if self.recording_pos_counter_id == NULL_COUNTER_ID {
            let cid = RecordingPos::find_counter_id_by_session(
                &reader,
                session_id,
                self.archive.archive_id(),
            );
            if cid != NULL_COUNTER_ID
                && RecordingPos::get_recording_id(&reader, cid) == self.log_recording_id
            {
                self.recording_pos_counter_id = cid;
            }
        }
        let cid = self.recording_pos_counter_id;
        if cid != NULL_COUNTER_ID {
            let val = reader.get_counter_value(cid).ok();
            if RecordingPos::is_active(&reader, cid, self.log_recording_id) {
                return val;
            }
            self.recording_pos_counter_id = NULL_COUNTER_ID;
        }
        None
    }

    fn offer_log_two_blocking(pub_: &mut ExclusivePublication, a: &[u8], b: &[u8]) -> Result<i64> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match pub_.offer_two(a, b, None) {
                Ok(pos) => return Ok(pos),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ClusterError::Timeout(
                            "timed out appending to cluster log".into(),
                        ));
                    }
                    std::thread::yield_now();
                }
                Err(OfferError::Closed) => return Err(ClusterError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ClusterError::Protocol {
                        code: EventCode::Error,
                        message: "cluster log max position exceeded".into(),
                    })
                }
            }
        }
    }

    fn offer_log_blocking(pub_: &mut ExclusivePublication, data: &[u8]) -> Result<i64> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match pub_.offer(data) {
                Ok(pos) => return Ok(pos),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ClusterError::Timeout(
                            "timed out appending to cluster log".into(),
                        ));
                    }
                    std::thread::yield_now();
                }
                Err(OfferError::Closed) => return Err(ClusterError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ClusterError::Protocol {
                        code: EventCode::Error,
                        message: "cluster log max position exceeded".into(),
                    })
                }
            }
        }
    }

    #[inline]
    pub fn role(&self) -> ClusterRole {
        self.role
    }

    #[inline]
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    pub fn close(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.terminated = true;
        if self.commit_position > self.last_persisted_commit_position
            && self
                .recording_log
                .commit_log_position(self.leadership_term_id, self.commit_position)
                .is_ok()
        {
            self.last_persisted_commit_position = self.commit_position;
        }
        self.pending_backup_responses.clear();
        if let Some(mut ext) = self.extension.take() {
            ext.close();
        }
        if let Some(sub) = self.leader_log_subscription.take() {
            if let Ok(s) = Arc::try_unwrap(sub) {
                let _ = s.close();
            }
        }
        if let Some(pub_arc) = self.leader_publication.take() {
            if let Ok(mut pub_) = pub_arc.lock() {
                let _ = pub_.close();
            }
        }
        if let Some(sub) = self.follower_subscription.take() {
            let _ = sub.close();
        }
        if let Some(sub) = self.ingress_subscription.take() {
            let _ = sub.close();
        }
        for m in &mut self.members {
            m.close_publications();
        }
        let mut drop_unauth = Vec::new();
        for s in self.sessions.values_mut() {
            s.close_response();
            s.ingress_image_correlation_id = None;
            if !s.is_open && s.challenge_token.is_some() {
                drop_unauth.push(s.id);
            }
        }
        for sid in drop_unauth {
            self.sessions.remove(sid);
        }
        let _ = self.service_publication.close();
        let _ = self.cm_subscription.close();
        let _ = self.consensus_subscription.close();
        self.archive.close();
        self.mark_file.close();
    }
}

impl Drop for ConsensusModuleAgent {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

struct AgentControl<'a>(&'a mut ConsensusModuleAgent);

impl<'a> ConsensusModuleControl for AgentControl<'a> {
    fn member_id(&self) -> i32 {
        self.0.ctx.member_id
    }

    fn time(&self) -> i64 {
        self.0.cluster_time()
    }

    fn time_unit(&self) -> ClusterTimeUnit {
        self.0.ctx.time_unit
    }

    fn idle_strategy(&self) -> Box<dyn IdleStrategy> {
        Box::new(YieldingIdleStrategy)
    }

    fn context(&self) -> &ConsensusModuleContext {
        &self.0.ctx
    }

    fn aeron(&self) -> &Arc<Aeron> {
        &self.0.aeron
    }

    fn archive(&mut self) -> &mut AeronArchive {
        &mut self.0.archive
    }

    fn authorisation_service(&self) -> &Arc<dyn AuthorisationService> {
        &self.0.ctx.authorisation_service
    }

    fn get_client_session(&self, cluster_session_id: i64) -> Option<ClusterClientSessionInfo> {
        self.0
            .sessions
            .get(cluster_session_id)
            .map(|s| ClusterClientSessionInfo {
                id: s.id,
                is_open: s.is_open,
                time_of_last_activity_ns: s.time_of_last_activity_ns,
            })
    }

    fn set_client_session_activity_ns(&mut self, cluster_session_id: i64, now_ns: i64) {
        if let Some(s) = self.0.sessions.get_mut(cluster_session_id) {
            s.time_of_last_activity_ns = now_ns;
        }
    }

    fn close_cluster_session(&mut self, cluster_session_id: i64) -> Result<()> {
        self.0
            .close_session_in_log(cluster_session_id, CloseReason::ServiceAction)
    }

    fn commit_position_counter_id(&self) -> i32 {
        self.0.counters.commit_position.id()
    }

    fn cluster_id(&self) -> i32 {
        self.0.ctx.cluster_id
    }

    fn cluster_member(&self) -> Option<ClusterMember> {
        self.0
            .members
            .iter()
            .find(|m| m.id == self.0.ctx.member_id)
            .map(|m| ClusterMember {
                id: m.id,
                ingress_endpoint: m.ingress_endpoint.clone(),
                consensus_endpoint: m.consensus_endpoint.clone(),
                log_endpoint: m.log_endpoint.clone(),
                catchup_endpoint: m.catchup_endpoint.clone(),
                archive_endpoint: m.archive_endpoint.clone(),
                archive_response_endpoint: m.archive_response_endpoint.clone(),
                egress_response_endpoint: m.egress_response_endpoint.clone(),
                is_leader: m.is_leader,
                is_ballot_sent: m.is_ballot_sent,
                vote: m.vote,
                candidate_term_id: m.candidate_term_id,
                leadership_term_id: m.leadership_term_id,
                log_position: m.log_position,
                time_of_last_append_ns: m.time_of_last_append_ns,
                has_terminated: m.has_terminated,
                catchup_replay_session_id: m.catchup_replay_session_id,
                publication: None,
                pub_reg: None,
            })
    }

    fn handle(&self) -> ConsensusControlHandle {
        self.0.control_handle.clone()
    }

    fn client_session_principal(&self, cluster_session_id: i64) -> Option<Vec<u8>> {
        self.0
            .sessions
            .get(cluster_session_id)
            .map(|s| s.encoded_principal.clone())
    }
}

/// ConsensusModule host running [`ConsensusModuleAgent`].
pub struct ConsensusModule {
    ctx: ConsensusModuleContext,
    agent: Option<ConsensusModuleAgent>,
    stop_flag: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ConsensusModule {
    pub fn launch(ctx: ConsensusModuleContext) -> Result<Self> {
        let mut agent = ConsensusModuleAgent::start(ctx.clone())?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();
        let handle = std::thread::Builder::new()
            .name(format!("consensus-module-{}", ctx.member_id))
            .spawn(move || {
                let mut idle = YieldingIdleStrategy;
                while !stop_clone.load(Ordering::Acquire) && !agent.is_terminated() {
                    match agent.do_work() {
                        Ok(work) => idle.idle(work),
                        Err(e) => {
                            eprintln!("[ConsensusModule] thread exiting on error: {e}");
                            break;
                        }
                    }
                }
                agent.close();
                running_clone.store(false, Ordering::Release);
            })?;

        Ok(Self {
            ctx,
            agent: None,
            stop_flag,
            running,
            handle: Some(handle),
        })
    }

    pub fn launch_invoked(ctx: ConsensusModuleContext) -> Result<Self> {
        let agent = ConsensusModuleAgent::start(ctx.clone())?;
        Ok(Self {
            ctx,
            agent: Some(agent),
            stop_flag: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(true)),
            handle: None,
        })
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
            && self
                .agent
                .as_ref()
                .map(|a| !a.is_terminated())
                .unwrap_or(true)
    }

    #[inline]
    pub fn context(&self) -> &ConsensusModuleContext {
        &self.ctx
    }

    pub fn do_work(&mut self) -> Result<usize> {
        match self.agent.as_mut() {
            Some(agent) => agent.do_work(),
            None => Ok(0),
        }
    }

    pub fn close(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Some(agent) = self.agent.take() {
            agent.close();
        }
        self.running.store(false, Ordering::Release);
    }
}

impl Drop for ConsensusModule {
    fn drop(&mut self) {
        self.close();
    }
}

/// Combined MediaDriver + Archive + ConsensusModule with deterministic reverse-order teardown.
pub struct ClusteredMediaDriver {
    consensus_module: Option<ConsensusModule>,
    archiving_media_driver: Option<ArchivingMediaDriver>,
}

impl ClusteredMediaDriver {
    pub fn launch(
        driver_ctx: DriverContext,
        archive_ctx: ArchiveContext,
        mut consensus_ctx: ConsensusModuleContext,
    ) -> Result<Self> {
        let archiving = ArchivingMediaDriver::launch(driver_ctx, archive_ctx)?;
        let aeron_dir = archiving.driver().context().aeron_dir().to_path_buf();
        consensus_ctx = consensus_ctx.aeron_dir(aeron_dir);
        let cm = ConsensusModule::launch(consensus_ctx)?;
        Ok(Self {
            consensus_module: Some(cm),
            archiving_media_driver: Some(archiving),
        })
    }

    #[inline]
    pub fn consensus_module(&self) -> Option<&ConsensusModule> {
        self.consensus_module.as_ref()
    }

    #[inline]
    pub fn archiving_media_driver(&self) -> Option<&ArchivingMediaDriver> {
        self.archiving_media_driver.as_ref()
    }

    #[inline]
    pub fn aeron_dir(&self) -> Option<PathBuf> {
        self.archiving_media_driver
            .as_ref()
            .map(|a| a.driver().context().aeron_dir().to_path_buf())
    }

    pub fn close(&mut self) {
        if let Some(mut cm) = self.consensus_module.take() {
            cm.close();
        }
        if let Some(mut amd) = self.archiving_media_driver.take() {
            amd.close();
        }
    }
}

impl Drop for ClusteredMediaDriver {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standby::context::ClusterStandbyContext;

    #[test]
    fn hostname_endpoint_enforcement_in_contexts() {
        let mut cm_bad = ConsensusModuleContext::new()
            .cluster_members("0,127.0.0.1:9010,node-0:9020,node-0:9030,node-0:9040,node-0:8010")
            .require_hostname_endpoints(true);
        assert!(matches!(cm_bad.conclude(), Err(ClusterError::Configuration(_))));

        let tmp = std::env::temp_dir().join(format!("aeron-cm-host-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let mut cm_ok = ConsensusModuleContext::new()
            .cluster_dir(&tmp)
            .cluster_members("0,node-0:9010,node-0:9020,node-0:9030,node-0:9040,node-0:8010")
            .require_hostname_endpoints(true);
        cm_ok.conclude().unwrap();

        let mut stby_bad = ClusterStandbyContext::new()
            .cluster_member_id(1)
            .standby_dir(tmp.join("stby-bad"))
            .cluster_consensus_endpoints("127.0.0.1:9020")
            .response_endpoint("standby-0:0")
            .require_hostname_endpoints(true);
        assert!(matches!(
            stby_bad.conclude(),
            Err(ClusterError::Configuration(_))
        ));

        let mut stby_ok = ClusterStandbyContext::new()
            .cluster_member_id(1)
            .standby_dir(tmp.join("stby-ok"))
            .cluster_consensus_endpoints("node-0:9020")
            .response_endpoint("standby-0:0")
            .standby_archive_endpoint("standby-0:8010")
            .require_hostname_endpoints(true);
        stby_ok.conclude().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cm_snapshot_pending_message_tracker_round_trip_and_bounds_check() {
        let dir = std::env::temp_dir().join(format!("aeron-cm-snap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let drv_dir = dir.join("driver");
        let arch_dir = dir.join("archive");

        let d_ctx = DriverContext::new()
            .set_aeron_dir(&drv_dir)
            .small_buffers()
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true);
        let a_ctx = ArchiveContext::new()
            .small_buffers()
            .archive_dir(&arch_dir)
            .control_channel(IPC_CHANNEL)
            .control_stream_id(LOCAL_CONTROL_STREAM_ID_DEFAULT)
            .recording_events_enabled(false)
            .delete_archive_on_start(true);
        let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

        let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&drv_dir)).unwrap();
        let mut archive = AeronArchive::connect(
            AeronArchiveContext::new()
                .aeron_directory_name(drv_dir.to_string_lossy().as_ref())
                .control_request_channel(IPC_CHANNEL)
                .control_request_stream_id(LOCAL_CONTROL_STREAM_ID_DEFAULT)
                .control_response_channel(IPC_CHANNEL)
                .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT + 33),
        )
        .unwrap();

        let mut timers = IndexedHeapTimerService::new();
        timers.schedule_timer(77, 99_000);
        let state = CmSnapshotState {
            sessions: vec![CmSnapshotSession {
                id: 5,
                correlation_id: 500,
                response_stream_id: 102,
                response_channel: "aeron:udp?endpoint=client-host:9999".to_string(),
                open_log_position: 1280,
                time_of_last_activity_ns: 42_000,
            }],
            timers,
            next_session_id: 42,
            next_service_session_id: SERVICE_SESSION_ID_BASE + 5,
            log_service_session_id: SERVICE_SESSION_ID_BASE + 4,
            pending_message_capacity: 64,
            service_trackers: vec![
                PendingTrackerState {
                    service_id: 0,
                    next_service_session_id: SERVICE_SESSION_ID_BASE + 3,
                    log_service_session_id: SERVICE_SESSION_ID_BASE + 2,
                    pending_message_capacity: 64,
                },
                PendingTrackerState {
                    service_id: 1,
                    next_service_session_id: SERVICE_SESSION_ID_BASE + 5,
                    log_service_session_id: SERVICE_SESSION_ID_BASE + 4,
                    pending_message_capacity: 64,
                },
            ],
        };
        let meta = CmSnapshotMeta {
            log_position: 2048,
            leadership_term_id: 1,
            term_base_log_position: 0,
            time_unit: ClusterTimeUnit::Millis,
            app_version: 1,
            snapshot_channel: IPC_CHANNEL.to_string(),
            snapshot_stream_id: CM_SNAPSHOT_STREAM_ID_DEFAULT,
        };

        let rec_id = write_cm_snapshot_to_archive(
            &aeron,
            &mut archive,
            &meta,
            &state,
            Duration::from_secs(5),
            |_| Ok(()),
        )
        .unwrap();

        let (loaded, _) = load_cm_snapshot_state(
            &mut archive,
            rec_id,
            2,
            IPC_CHANNEL,
            REPLAY_STREAM_ID_DEFAULT,
            123_456,
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(loaded.next_session_id, 42);
        assert_eq!(loaded.pending_message_capacity, 64);
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(loaded.sessions[0].id, 5);
        assert_eq!(
            loaded.sessions[0].response_channel,
            "aeron:udp?endpoint=client-host:9999"
        );
        assert!(!loaded.timers.is_empty());
        assert_eq!(loaded.service_trackers, state.service_trackers);

        let err = load_cm_snapshot_state(
            &mut archive,
            rec_id,
            1,
            IPC_CHANNEL,
            REPLAY_STREAM_ID_DEFAULT + 1,
            123_456,
            Duration::from_secs(5),
            false,
        );
        assert!(matches!(err, Err(ClusterError::InvalidState(_))));

        drop(archive);
        drop(aeron);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clus2_04_challenge_response_requires_pending_session_and_matching_image() {
        let mut sess = ConsensusSession {
            id: 7,
            correlation_id: 42,
            response_stream_id: 101,
            response_channel: "aeron:udp?endpoint=127.0.0.1:4001".to_string(),
            encoded_principal: Vec::new(),
            challenge_token: Some(b"chal".to_vec()),
            is_open: false,
            open_committed: false,
            open_log_position: NULL_VALUE_I64,
            time_of_last_activity_ns: 100,
            ingress_image_correlation_id: Some(9001),
            response_publication: None,
        };
        assert!(ConsensusModuleAgent::is_valid_challenge_response_session(
            &sess, 42, 9001
        ));
        assert!(!ConsensusModuleAgent::is_valid_challenge_response_session(
            &sess, 42, 9002
        ));
        assert!(!ConsensusModuleAgent::is_valid_challenge_response_session(
            &sess, 43, 9001
        ));
        sess.is_open = true;
        assert!(!ConsensusModuleAgent::is_valid_challenge_response_session(
            &sess, 42, 9001
        ));
    }

    #[test]
    fn clus2_08_response_channel_validation() {
        assert!(!is_valid_response_channel("", false));
        assert!(!is_valid_response_channel("aeron:ipc", false));
        assert!(is_valid_response_channel("aeron:ipc", true));
        assert!(!is_valid_response_channel(
            "aeron-spy:aeron:udp?endpoint=127.0.0.1:4000",
            false
        ));
        assert!(!is_valid_response_channel("aeron-spy:aeron:ipc", true));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=224.0.1.1:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=0.0.0.0:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:0",
            false
        ));
        assert!(is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000",
            false
        ));
        assert!(is_valid_response_channel(
            "aeron:udp?endpoint=client-host:9999",
            true
        ));
        assert!(is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000|ats=true",
            false
        ));
        assert!(!is_valid_response_channel(" aeron:ipc ", false));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=[::ffff:224.0.0.1]:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=[::ffff:0.0.0.0]:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=255.255.255.255:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=[ff02::1%eth0]:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=3758096385:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=0177.0.0.1:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.1:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=[127.0.0.1:4000",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000|control=224.0.1.1:4001",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000|interface=0.0.0.0",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000|response-endpoint=127.0.0.1:4002",
            false
        ));
        assert!(!is_valid_response_channel(
            "aeron:udp?endpoint=127.0.0.1:4000|ats=false",
            false
        ));
    }

    #[test]
    fn clus2_10_standby_snapshot_batch_validation() {
        let valid_batch = StandbySnapshot {
            correlation_id: 1,
            version: 1,
            response_stream_id: 101,
            response_channel: "aeron:udp?endpoint=127.0.0.1:4001".to_string(),
            encoded_credentials: Vec::new(),
            snapshots: vec![
                StandbySnapshotEntry {
                    recording_id: 1,
                    leadership_term_id: 2,
                    term_base_log_position: 0,
                    log_position: 1024,
                    timestamp: 99,
                    service_id: CONSENSUS_MODULE_SERVICE_ID,
                    archive_endpoint: "127.0.0.1:8010".to_string(),
                },
                StandbySnapshotEntry {
                    recording_id: 2,
                    leadership_term_id: 2,
                    term_base_log_position: 0,
                    log_position: 1024,
                    timestamp: 99,
                    service_id: 0,
                    archive_endpoint: "127.0.0.1:8010".to_string(),
                },
            ],
        };
        assert!(ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &valid_batch,
            1,
            2,
            false
        ));
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &valid_batch,
            1,
            2,
            true
        ));

        let mut future_term = valid_batch.clone();
        future_term.snapshots[0].leadership_term_id = 3;
        future_term.snapshots[1].leadership_term_id = 3;
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &future_term,
            1,
            2,
            false
        ));

        let mut mismatched_ep = valid_batch.clone();
        mismatched_ep.snapshots[1].archive_endpoint = "127.0.0.1:8011".to_string();
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &mismatched_ep,
            1,
            2,
            false
        ));

        let mut neg_base = valid_batch.clone();
        neg_base.snapshots[0].term_base_log_position = -1;
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &neg_base,
            1,
            2,
            false
        ));

        let mut dup_rec = valid_batch.clone();
        dup_rec.snapshots[1].recording_id = 1;
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &dup_rec,
            1,
            2,
            false
        ));

        let mut extra_svc = valid_batch;
        extra_svc.snapshots.push(StandbySnapshotEntry {
            recording_id: 3,
            leadership_term_id: 2,
            term_base_log_position: 0,
            log_position: 1024,
            timestamp: 99,
            service_id: 0,
            archive_endpoint: "127.0.0.1:8010".to_string(),
        });
        assert!(!ConsensusModuleAgent::is_valid_standby_snapshot_batch(
            &extra_svc,
            1,
            2,
            false
        ));
    }

    #[test]
    fn position_log_channel_sets_and_overwrites_term_params() {
        // Intra-term position on IPC.
        let ipc = position_log_channel("aeron:ipc", 2048, 100, 64 * 1024, None).unwrap();
        let ipc_uri = ChannelUri::parse(&ipc).unwrap();
        assert_eq!(ipc_uri.get(INITIAL_TERM_ID_PARAM_NAME), Some("100"));
        assert_eq!(ipc_uri.get(TERM_ID_PARAM_NAME), Some("100"));
        assert_eq!(ipc_uri.get(TERM_OFFSET_PARAM_NAME), Some("2048"));
        assert_eq!(ipc_uri.get(TERM_LENGTH_PARAM_NAME), Some("65536"));
        assert_eq!(ipc_uri.get(MTU_LENGTH_PARAM_NAME), None);

        // Cross-term position on manual UDP with pre-existing positioning params and small MTU clamp.
        let udp_pos = (64 * 1024 * 3) + 512;
        let udp = position_log_channel(
            "aeron:udp?control-mode=manual|ssc=true|init-term-id=1|term-id=1|term-offset=0|term-length=65536",
            udp_pos,
            42,
            64 * 1024,
            Some(512),
        )
        .unwrap();
        let udp_uri = ChannelUri::parse(&udp).unwrap();
        assert_eq!(udp_uri.get("control-mode"), Some("manual"));
        assert_eq!(udp_uri.get("ssc"), Some("true"));
        assert_eq!(udp_uri.get(INITIAL_TERM_ID_PARAM_NAME), Some("42"));
        assert_eq!(udp_uri.get(TERM_ID_PARAM_NAME), Some("45"));
        assert_eq!(udp_uri.get(TERM_OFFSET_PARAM_NAME), Some("512"));
        assert_eq!(udp_uri.get(TERM_LENGTH_PARAM_NAME), Some("65536"));
        assert_eq!(udp_uri.get(MTU_LENGTH_PARAM_NAME), Some("1408"));
        assert_eq!(udp.matches("init-term-id=").count(), 1);
        assert_eq!(udp.matches("|term-id=").count(), 1);
        assert_eq!(udp.matches("term-offset=").count(), 1);
        assert_eq!(udp.matches("term-length=").count(), 1);
        assert_eq!(
            udp_uri
                .params()
                .iter()
                .filter(|(k, _)| k.as_str() == TERM_ID_PARAM_NAME)
                .count(),
            1
        );

        // Reject negative and unaligned positions.
        assert!(position_log_channel("aeron:ipc", -32, 1, 64 * 1024, None).is_err());
        assert!(position_log_channel("aeron:ipc", 17, 1, 64 * 1024, None).is_err());
    }
}
