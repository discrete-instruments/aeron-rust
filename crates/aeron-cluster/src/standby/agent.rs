use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{
    AeronArchive, AuthOutcome, RecordingSignal, ReplicationParams, NULL_COUNTER_ID,
    NULL_RECORDING_ID,
};
use aeron_client::{
    Aeron, Context as ClientContext, Counter, ExclusivePublication, Subscription,
};
use aeron_common::bitutil::{
    crypto_random_i64, crypto_random_u64, randomised_int32, NULL_VALUE, NULL_VALUE_I64,
};
use aeron_common::channel_uri::ChannelUri;
use aeron_common::concurrent::{Agent, AgentRunner};
use aeron_common::error::OfferError;

use crate::codecs::{
    is_service_session_id, BackupQuery, BackupResponse, BackupSnapshotEntry, CancelTimer,
    Challenge, ChallengeResponse, ClusterAction, ClusterActionRequest, ClusterComponentType,
    EventCode, HeartbeatRequest, HeartbeatResponse, JoinLog, NewLeadershipTermEvent,
    RequestServiceAck, SbeMessageHeader, ScheduleTimer, ServiceAck, ServiceTerminationPosition,
    SessionAssembler, SessionCloseEvent, SessionEvent, SessionMessageHeader, SessionOpenEvent,
    StandbySnapshot, StandbySnapshotEntry, TimerEvent, CLIENT_PROTOCOL_SEMANTIC_VERSION,
    CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT, CLUSTER_SCHEMA_ID, CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
    CONSENSUS_MODULE_SERVICE_ID, TEMPLATE_BACKUP_QUERY, TEMPLATE_BACKUP_RESPONSE,
    TEMPLATE_CANCEL_TIMER, TEMPLATE_CHALLENGE, TEMPLATE_CHALLENGE_RESPONSE,
    TEMPLATE_CLUSTER_ACTION_REQUEST, TEMPLATE_HEARTBEAT_REQUEST, TEMPLATE_HEARTBEAT_RESPONSE,
    TEMPLATE_NEW_LEADERSHIP_TERM_EVENT, TEMPLATE_SCHEDULE_TIMER, TEMPLATE_SERVICE_ACK,
    TEMPLATE_SESSION_CLOSE_EVENT, TEMPLATE_SESSION_EVENT, TEMPLATE_SESSION_MESSAGE_HEADER,
    TEMPLATE_SESSION_OPEN_EVENT, TEMPLATE_TIMER_EVENT,
};
use crate::consensus::{
    load_cm_snapshot_state, replicate_recording_to_completion, resolve_wildcard_response_channel,
    write_cm_snapshot_to_archive, CmSnapshotMeta, CmSnapshotSession, CmSnapshotState,
    PendingOutboundQueue,
};
use crate::counters::{ClusterRole, RecoveryState, StandbyCounters, ToggleState};
use crate::error::{ClusterError, Result};
use crate::member::ClusterMember;
use crate::state_files::{
    ClusterMarkFile, RecordingLog, ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_STANDBY_SNAPSHOT,
};
use crate::timer::TimerService;

use super::context::ClusterStandbyContext;

const MAX_REPLAY_POLL_WORK: usize = 32;
const MAX_PENDING_OUTBOUND: usize = 32;
const MAX_PENDING_DAISY_AUTH: usize = 64;
const DAISY_AUTH_TIMEOUT_NS: i64 = 5_000_000_000;

#[derive(Clone, Copy)]
enum DaisyAuthKind {
    BackupQuery,
    HeartbeatRequest,
}

struct PendingDaisyAuth {
    correlation_id: i64,
    cluster_session_id: i64,
    ingress_image_correlation_id: i64,
    template_id: u16,
    response_stream_id: i32,
    response_channel: String,
    kind: DaisyAuthKind,
    deadline_ns: i64,
}

struct PendingStandbySnapshot {
    log_position: i64,
    leadership_term_id: i64,
    term_base_log_position: i64,
    timestamp: i64,
    deadline: Instant,
    service_recording_ids: Vec<Option<i64>>,
}

fn build_service_snapshot_ids(recording_log: &RecordingLog, service_count: usize) -> Vec<i64> {
    let snaps = recording_log.latest_snapshots(service_count);
    (0..service_count as i32)
        .map(|sid| {
            snaps
                .iter()
                .find(|s| s.service_id == sid)
                .map(|s| s.recording_id)
                .or_else(|| {
                    recording_log
                        .entries()
                        .iter()
                        .rev()
                        .find(|e| {
                            e.is_valid
                                && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                                    || e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT)
                                && e.service_id == sid
                                && e.recording_id >= 0
                        })
                        .map(|e| e.recording_id)
                })
                .unwrap_or(NULL_VALUE_I64)
        })
        .collect()
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterStandbyState {
    SetupLog = 0,
    Standby = 1,
    CoolDown = 2,
    Transitioning = 3,
    Consensus = 4,
    Closed = 5,
}

/// Optional callback surface driven by [`ClusterStandbyAgent`] for offloaded queries or standby snapshots.
pub trait StandbyLogHandler: Send {
    fn on_log_fragment(&mut self, _template_id: u16, _payload: &[u8]) {}
    fn on_standby_snapshot_taken(&mut self, _log_position: i64) -> Result<Vec<StandbySnapshotEntry>> {
        Ok(Vec::new())
    }
    fn on_close_sessions(&mut self) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpStandbyLogHandler;
impl StandbyLogHandler for NoOpStandbyLogHandler {}

/// Pure standby agent replicating cluster log + snapshots without voting or backpressuring the cluster.
pub struct ClusterStandbyAgent {
    ctx: ClusterStandbyContext,
    aeron: Aeron,
    archive: AeronArchive,
    counters: StandbyCounters,
    mark_file: ClusterMarkFile,
    recording_log: RecordingLog,
    handler: Box<dyn StandbyLogHandler>,

    state: ClusterStandbyState,
    cool_down_until_ns: i64,
    next_query_deadline_ns: i64,
    last_progress_ns: i64,
    endpoint_index: usize,
    excluded_endpoints: HashSet<String>,

    response_sub: Subscription,
    response_assembler: SessionAssembler,
    daisy_sub: Option<Subscription>,
    daisy_assembler: SessionAssembler,

    cluster_members: Vec<ClusterMember>,
    leader_member_id: i32,
    source_member_id: i32,
    remote_log_recording_id: i64,
    local_log_recording_id: i64,
    replication_id: i64,
    replay_session_id: i32,
    log_position: i64,
    leadership_term_id: i64,
    term_base_log_position: i64,

    snapshot_map: HashMap<(i32, i64, i64), i64>,
    replay_sub: Option<Subscription>,
    replay_assembler: SessionAssembler,
    replay_active_session_id: i64,
    replay_image_seen: bool,
    last_standby_snapshot_pos: i64,
    cm_state: CmSnapshotState,
    deferred_replay_frames: VecDeque<(i64, Vec<u8>)>,
    service_publication: Option<ExclusivePublication>,
    cm_subscription: Option<Subscription>,
    cm_assembler: SessionAssembler,
    _recovery_state: Option<Counter>,
    initial_service_acks: Vec<bool>,
    restart_service_acks: Vec<bool>,
    pending_replay_restart: bool,
    pending_join_log: Option<Vec<u8>>,
    svc_replay_active_session_id: i64,
    pending_standby_snapshot: Option<PendingStandbySnapshot>,
    early_service_snapshot_acks: HashMap<(i32, i64), i64>,

    pending_query_corr_id: Option<i64>,
    pending_heartbeat_corr_id: Option<i64>,
    query_sent_ns: i64,
    query_pub: Option<ExclusivePublication>,
    active_query_endpoint: Option<String>,
    pending_challenge: Option<Challenge>,
    sessions_closed: bool,
    last_heartbeat_sent_ns: i64,
    awaiting_heartbeat_since_ns: Option<i64>,
    last_slow_tick_ns: i64,
    local_max_recorded_pos: i64,
    last_replicate_end_position: i64,
    idle_replicate_backoff_ns: i64,
    pending_outbound: PendingOutboundQueue,
    pending_daisy_auth: Vec<PendingDaisyAuth>,
    last_error: Option<String>,
    mark_update_deadline_ns: i64,
}

impl ClusterStandbyAgent {
    pub fn start(
        mut ctx: ClusterStandbyContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        ctx.conclude()?;

        let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&ctx.aeron_dir))?;
        let mut archive = AeronArchive::connect(ctx.archive_context())?;

        let mark_path = ctx.standby_dir.join("cluster-mark.dat");
        let mark_file = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::Standby,
            ctx.error_buffer_length,
            ctx.liveness_timeout_ms,
            ctx.epoch_clock.clone(),
            ctx.archive_control_request_stream_id,
            ctx.snapshot_stream_id,
            ctx.consensus_stream_id,
            0,
            ctx.cluster_member_id,
            NULL_VALUE,
            ctx.cluster_id,
            &ctx.aeron_dir.to_string_lossy(),
            ctx.resolved_consensus_response_endpoint(),
            "",
            "standby",
        )?;

        let counters = StandbyCounters::allocate(&aeron, ctx.cluster_id, ctx.cluster_member_id)?;
        let recording_log = RecordingLog::open(&ctx.standby_dir, true, 0)?;

        // Spec §6: if recordingId is already known at startup, stop the stale recording first
        // so standby restarts against a live local archive do not accumulate recordings.
        let mut local_log_recording_id = NULL_RECORDING_ID;
        let mut leadership_term_id = NULL_VALUE_I64;
        let mut term_base_log_position = 0i64;
        if let Some(last_term) = recording_log.find_last_term() {
            local_log_recording_id = last_term.recording_id;
            leadership_term_id = last_term.leadership_term_id;
            term_base_log_position = last_term.term_base_log_position;
            let _ = archive.stop_recording_by_identity(local_log_recording_id);
        }

        let mut snapshot_map = HashMap::new();
        for e in recording_log.entries() {
            if e.is_valid
                && (e.entry_type == ENTRY_TYPE_SNAPSHOT || e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT)
            {
                snapshot_map.insert(
                    (e.service_id, e.leadership_term_id, e.log_position),
                    e.recording_id,
                );
            }
        }

        let service_count = ctx.service_count.max(0) as usize;
        let mut cm_state = CmSnapshotState::new(service_count, ctx.pending_message_capacity);
        let mut log_position = 0i64;
        if let Some(cm_entry) = recording_log
            .entries()
            .iter()
            .rev()
            .find(|e| {
                e.is_valid
                    && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                        || e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT)
                    && e.service_id == CONSENSUS_MODULE_SERVICE_ID
                    && e.recording_id >= 0
            })
        {
            log_position = cm_entry.log_position.max(0);
            let recs = archive.list_recordings(cm_entry.recording_id, 1)?;
            if recs.is_empty() {
                return Err(ClusterError::InvalidState(format!(
                    "missing local standby CM snapshot recording {}",
                    cm_entry.recording_id
                )));
            }
            let rep_timeout =
                Duration::from_nanos(ctx.snapshot_replication_timeout_ns.max(1) as u64);
            let (loaded, _) = load_cm_snapshot_state(
                &mut archive,
                cm_entry.recording_id,
                service_count,
                &ctx.replay_channel,
                ctx.replay_stream_id,
                ctx.nano_clock.nano_time(),
                rep_timeout,
                false,
            )?;
            cm_state = loaded;
        }

        let cons_resp_ep = ctx.resolved_consensus_response_endpoint();
        let resp_ch = format!("aeron:udp?endpoint={cons_resp_ep}");
        let response_sub = aeron.add_subscription(&resp_ch, ctx.consensus_stream_id)?;

        let daisy_sub = if let Some(daisy_ep) = ctx.standby_consensus_endpoint.as_deref() {
            let ep = daisy_ep.trim();
            if ep.is_empty() {
                None
            } else {
                let ch = format!("aeron:udp?endpoint={ep}");
                Some(aeron.add_subscription(&ch, ctx.consensus_stream_id)?)
            }
        } else {
            None
        };

        let now_ns = ctx.nano_clock.nano_time();
        mark_file.signal_ready(ctx.epoch_clock.time());
        counters
            .standby_state
            .atomic()
            .set_ordered(ClusterStandbyState::SetupLog as i64);
        counters
            .source_member_id
            .atomic()
            .set_ordered(NULL_VALUE as i64);

        Ok(Self {
            ctx,
            aeron,
            archive,
            counters,
            mark_file,
            recording_log,
            handler,
            state: ClusterStandbyState::SetupLog,
            cool_down_until_ns: 0,
            next_query_deadline_ns: now_ns,
            last_progress_ns: now_ns,
            endpoint_index: 0,
            excluded_endpoints: HashSet::new(),
            response_sub,
            response_assembler: SessionAssembler::new(),
            daisy_sub,
            daisy_assembler: SessionAssembler::new(),
            cluster_members: Vec::new(),
            leader_member_id: NULL_VALUE,
            source_member_id: NULL_VALUE,
            remote_log_recording_id: NULL_RECORDING_ID,
            local_log_recording_id,
            replication_id: NULL_VALUE_I64,
            replay_session_id: randomised_int32(),
            log_position,
            leadership_term_id,
            term_base_log_position,
            snapshot_map,
            replay_sub: None,
            replay_assembler: SessionAssembler::new(),
            replay_active_session_id: NULL_VALUE_I64,
            replay_image_seen: false,
            last_standby_snapshot_pos: NULL_VALUE_I64,
            cm_state,
            deferred_replay_frames: VecDeque::new(),
            service_publication: None,
            cm_subscription: None,
            cm_assembler: SessionAssembler::new(),
            _recovery_state: None,
            initial_service_acks: vec![false; service_count],
            restart_service_acks: vec![false; service_count],
            pending_replay_restart: false,
            pending_join_log: None,
            svc_replay_active_session_id: NULL_VALUE_I64,
            pending_standby_snapshot: None,
            early_service_snapshot_acks: HashMap::new(),
            pending_query_corr_id: None,
            pending_heartbeat_corr_id: None,
            query_sent_ns: 0,
            query_pub: None,
            active_query_endpoint: None,
            pending_challenge: None,
            sessions_closed: false,
            last_heartbeat_sent_ns: now_ns,
            awaiting_heartbeat_since_ns: None,
            last_slow_tick_ns: 0,
            local_max_recorded_pos: 0,
            last_replicate_end_position: -1,
            idle_replicate_backoff_ns: 25_000_000,
            pending_outbound: PendingOutboundQueue::new(MAX_PENDING_OUTBOUND),
            pending_daisy_auth: Vec::new(),
            last_error: None,
            mark_update_deadline_ns: 0,
        })
    }

    #[inline]
    pub fn state(&self) -> ClusterStandbyState {
        self.state
    }

    #[inline]
    pub fn recording_log(&self) -> &RecordingLog {
        &self.recording_log
    }

    #[inline]
    pub fn log_position(&self) -> i64 {
        self.log_position
    }

    #[inline]
    pub fn local_log_recording_id(&self) -> i64 {
        self.local_log_recording_id
    }

    #[inline]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn close_sessions_for_transition(&mut self) {
        self.cm_state.sessions.clear();
        if !self.sessions_closed {
            self.sessions_closed = true;
            self.handler.on_close_sessions();
        }
        if !self.ctx.attach_service_containers || self.ctx.service_count <= 0 {
            return;
        }
        let Some(pub_) = self.service_publication.as_mut() else {
            return;
        };
        let mut buf = Vec::with_capacity(32);
        ServiceTerminationPosition {
            log_position: self.log_position,
            ack_required: true,
        }
        .encode(&mut buf);
        let dl = Instant::now() + Duration::from_millis(500);
        let mut offered = false;
        while Instant::now() < dl {
            if pub_.is_connected() && pub_.offer(&buf).is_ok() {
                offered = true;
                break;
            }
            std::thread::sleep(Duration::from_micros(250));
        }
        if !offered {
            return;
        }
        let mut acked = vec![false; self.ctx.service_count as usize];
        let dl = Instant::now() + Duration::from_millis(500);
        while Instant::now() < dl && !acked.iter().all(|&b| b) {
            let Some(sub) = self.cm_subscription.as_ref() else {
                break;
            };
            self.cm_assembler.poll(sub, 8, |data, _| {
                if let Ok(sh) = SbeMessageHeader::decode(data) {
                    if sh.schema_id == CLUSTER_SCHEMA_ID
                        && sh.template_id == TEMPLATE_SERVICE_ACK
                    {
                        if let Ok(ack) = ServiceAck::decode(data) {
                            if let Some(slot) = acked.get_mut(ack.service_id as usize) {
                                *slot = true;
                            }
                        }
                    }
                }
            });
            if !acked.iter().all(|&b| b) {
                std::thread::sleep(Duration::from_micros(250));
            }
        }
    }

    pub fn set_state(&mut self, next: ClusterStandbyState) {
        self.state = next;
        self.counters
            .standby_state
            .atomic()
            .set_ordered(next as i64);
        if next == ClusterStandbyState::Standby {
            ToggleState::activate(&self.counters.control_toggle.atomic());
        }
    }

    fn exclude_active_query_endpoint(&mut self) {
        if let Some(mut p) = self.query_pub.take() {
            let _ = p.close();
        }
        if self.ctx.parsed_consensus_endpoints().len() > 1 {
            if let Some(ep) = self.active_query_endpoint.take() {
                self.excluded_endpoints.insert(ep);
            }
        } else {
            self.active_query_endpoint = None;
        }
    }

    fn stop_local_replays(&mut self) {
        if self.svc_replay_active_session_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replay(self.svc_replay_active_session_id);
            self.svc_replay_active_session_id = NULL_VALUE_I64;
        }
        if self.replay_active_session_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replay(self.replay_active_session_id);
            self.replay_active_session_id = NULL_VALUE_I64;
        }
        if let Some(sub) = self.replay_sub.take() {
            let _ = sub.close();
        }
    }

    fn require_standby_archive_endpoint(&self) -> Result<String> {
        self.ctx
            .standby_archive_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                ClusterError::InvalidState(
                    "standby_archive_endpoint must be configured to take standby CM snapshot".into(),
                )
            })
    }

    fn enter_cool_down(&mut self, now_ns: i64, reason: &str) {
        self.last_error = Some(reason.to_string());
        self.mark_file.error_log().record(-1, reason);
        self.counters.error_count.atomic().increment_ordered();
        ToggleState::deactivate(&self.counters.control_toggle.atomic());
        self.pending_query_corr_id = None;
        self.pending_challenge = None;
        self.active_query_endpoint = None;
        self.pending_standby_snapshot = None;
        self.awaiting_heartbeat_since_ns = None;
        self.replay_image_seen = false;
        self.pending_replay_restart = false;
        self.deferred_replay_frames.clear();
        if let Some(mut p) = self.query_pub.take() {
            let _ = p.close();
        }
        self.last_replicate_end_position = -1;
        self.idle_replicate_backoff_ns = 25_000_000;
        self.stop_local_replays();
        if self.replication_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replication(self.replication_id);
            self.replication_id = NULL_VALUE_I64;
        }
        self.cool_down_until_ns = now_ns + self.ctx.cool_down_interval_ns;
        self.next_query_deadline_ns = self.cool_down_until_ns;
        self.set_state(ClusterStandbyState::CoolDown);
    }

    fn resolve_bound_response_channel(&self) -> String {
        let ep = self.ctx.resolved_consensus_response_endpoint();
        let raw = format!("aeron:udp?endpoint={ep}");
        resolve_wildcard_response_channel(&self.aeron, &self.response_sub, &raw)
    }

    fn send_next_backup_query(&mut self, now_ns: i64) -> Result<usize> {
        let endpoints = self.ctx.parsed_consensus_endpoints();
        if endpoints.is_empty() {
            return Err(ClusterError::Configuration(
                "no consensus endpoints configured".into(),
            ));
        }

        let mut selected_existing = self
            .active_query_endpoint
            .as_ref()
            .filter(|ep| !self.excluded_endpoints.contains(ep.as_str()))
            .and_then(|ep| {
                let pub_ = self.query_pub.take()?;
                if pub_.is_closed() {
                    let mut closed = pub_;
                    let _ = closed.close();
                    None
                } else {
                    Some((ep.clone(), pub_))
                }
            });

        let (target_ep, mut pub_) = if let Some(pair) = selected_existing.take() {
            pair
        } else {
            if let Some(mut stale) = self.query_pub.take() {
                let _ = stale.close();
            }
            let mut selected: Option<String> = None;
            for step in 0..endpoints.len() {
                let idx = (self.endpoint_index + step) % endpoints.len();
                let ep = &endpoints[idx];
                if !self.excluded_endpoints.contains(ep) {
                    self.endpoint_index = (idx + 1) % endpoints.len();
                    selected = Some(ep.clone());
                    break;
                }
            }
            let ep = match selected {
                Some(ep) => ep,
                None => {
                    self.excluded_endpoints.clear();
                    endpoints[0].clone()
                }
            };
            let pub_ch = format!("aeron:udp?endpoint={ep}");
            let pub_ = self
                .aeron
                .add_exclusive_publication(&pub_ch, self.ctx.consensus_stream_id)
                .map_err(|e| {
                    ClusterError::InvalidState(format!(
                        "failed to resolve/open standby publication to '{ep}': {e}"
                    ))
                })?;
            (ep, pub_)
        };

        let corr_id = crypto_random_i64();
        let resp_ch = self.resolve_bound_response_channel();
        let mut buf = Vec::with_capacity(128);
        BackupQuery {
            correlation_id: corr_id,
            response_stream_id: self.ctx.consensus_stream_id,
            version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
            log_position: i64::MAX,
            response_channel: resp_ch,
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut buf);

        let dl = Instant::now() + Duration::from_millis(250);
        while !pub_.is_connected() && Instant::now() < dl {
            std::thread::sleep(Duration::from_micros(200));
        }
        if pub_.offer(&buf).is_err() {
            self.excluded_endpoints.insert(target_ep);
            self.active_query_endpoint = None;
            let _ = pub_.close();
            return Ok(0);
        }

        self.active_query_endpoint = Some(target_ep);
        self.query_pub = Some(pub_);
        self.pending_query_corr_id = Some(corr_id);
        self.query_sent_ns = now_ns;
        Ok(1)
    }

    fn send_heartbeat_request(&mut self, now_ns: i64) -> usize {
        let Some(ep) = self.active_query_endpoint.clone() else {
            return 0;
        };
        let target_ch = format!("aeron:udp?endpoint={ep}");
        let corr_id = crypto_random_i64();
        self.pending_heartbeat_corr_id = Some(corr_id);
        let mut buf = Vec::with_capacity(96);
        HeartbeatRequest {
            correlation_id: corr_id,
            response_stream_id: self.ctx.consensus_stream_id,
            response_channel: self.resolve_bound_response_channel(),
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut buf);
        self.enqueue_outbound(&target_ch, self.ctx.consensus_stream_id, buf);
        self.last_heartbeat_sent_ns = now_ns;
        self.awaiting_heartbeat_since_ns.get_or_insert(now_ns);
        1
    }

    fn poll_response_channel(&mut self, now_ns: i64) -> Result<usize> {
        let mut packets = Vec::new();
        let n = self.response_assembler.poll(&self.response_sub, 16, |data, _| {
            packets.push(data.to_vec());
        });

        for data in packets {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_CHALLENGE => {
                    if let Ok(ch) = Challenge::decode(&data) {
                        if Some(ch.correlation_id) == self.pending_query_corr_id {
                            self.pending_challenge = Some(ch);
                        }
                    }
                }
                TEMPLATE_SESSION_EVENT => {
                    if let Ok(ev) = SessionEvent::decode(&data) {
                        if Some(ev.correlation_id) != self.pending_query_corr_id {
                            continue;
                        }
                        match ev.code {
                            EventCode::AuthenticationRejected => {
                                let msg = format!(
                                    "standby authentication rejected by cluster peer: {}",
                                    ev.detail
                                );
                                self.last_error = Some(msg.clone());
                                self.mark_file.error_log().record(-1, &msg);
                                self.pending_query_corr_id = None;
                                self.exclude_active_query_endpoint();
                                self.next_query_deadline_ns = now_ns
                                    + self.ctx.backup_response_timeout_ns.min(500_000_000);
                                if let Some(mut p) = self.query_pub.take() {
                                    let _ = p.close();
                                }
                            }
                            EventCode::Error => {
                                let msg = format!(
                                    "standby received error from cluster peer: {}",
                                    ev.detail
                                );
                                self.last_error = Some(msg.clone());
                                self.mark_file.error_log().record(-1, &msg);
                                self.pending_query_corr_id = None;
                                self.exclude_active_query_endpoint();
                                self.next_query_deadline_ns = now_ns
                                    + self.ctx.backup_response_timeout_ns.min(500_000_000);
                                if let Some(mut p) = self.query_pub.take() {
                                    let _ = p.close();
                                }
                            }
                            EventCode::Redirect => {
                                self.pending_query_corr_id = None;
                                self.exclude_active_query_endpoint();
                                self.next_query_deadline_ns = now_ns;
                                if let Some(mut p) = self.query_pub.take() {
                                    let _ = p.close();
                                }
                            }
                            _ => {}
                        }
                    }
                }
                TEMPLATE_HEARTBEAT_RESPONSE => {
                    if let Ok(hb) = HeartbeatResponse::decode(&data) {
                        if Some(hb.correlation_id) == self.pending_heartbeat_corr_id {
                            self.pending_heartbeat_corr_id = None;
                            self.last_progress_ns = now_ns;
                            self.awaiting_heartbeat_since_ns = None;
                            self.counters.heartbeat_responses.atomic().increment_ordered();
                        }
                    }
                }
                TEMPLATE_BACKUP_RESPONSE => {
                    if let Ok(resp) = BackupResponse::decode(&data) {
                        if Some(resp.correlation_id) == self.pending_query_corr_id {
                            self.pending_query_corr_id = None;
                            self.on_backup_response(resp, now_ns)?;
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(ch) = self.pending_challenge.take() {
            if let Some(pub_) = self.query_pub.as_mut() {
                let mut buf = Vec::with_capacity(128);
                ChallengeResponse {
                    correlation_id: ch.correlation_id,
                    cluster_session_id: ch.cluster_session_id,
                    encoded_credentials: self
                        .ctx
                        .credentials_supplier
                        .on_challenge(&ch.encoded_challenge),
                }
                .encode(&mut buf);
                match pub_.offer(&buf) {
                    Ok(_) => {}
                    Err(
                        OfferError::BackPressured
                        | OfferError::AdminAction
                        | OfferError::NotConnected,
                    ) => {
                        self.pending_challenge = Some(ch);
                    }
                    Err(e) => {
                        return Err(ClusterError::InvalidState(format!(
                            "failed sending ChallengeResponse: {e}"
                        )));
                    }
                }
            }
        }

        Ok(n)
    }

    fn reject_backup_peer(&mut self, now_ns: i64, msg: Option<String>, min_backoff_ns: i64) {
        if let Some(m) = msg {
            self.last_error = Some(m.clone());
            self.mark_file.error_log().record(-1, &m);
        }
        self.exclude_active_query_endpoint();
        self.next_query_deadline_ns = if min_backoff_ns > 0 {
            now_ns + self.ctx.backup_response_timeout_ns.min(min_backoff_ns)
        } else {
            now_ns
        };
    }

    fn same_strict_endpoint(a: &str, b: &str) -> bool {
        match (
            crate::consensus::parse_strict_unicast_endpoint(a),
            crate::consensus::parse_strict_unicast_endpoint(b),
        ) {
            (Some(pa), Some(pb)) => pa == pb,
            _ => false,
        }
    }

    fn on_backup_response(&mut self, resp: BackupResponse, now_ns: i64) -> Result<()> {
        // Spec §5.2 & §13: responder with memberId/leaderMemberId == NULL_VALUE is rejected and retried against next peer.
        let min_term = self.leadership_term_id.max(0);
        if resp.member_id == NULL_VALUE
            || resp.leader_member_id == NULL_VALUE
            || resp.log_leadership_term_id < min_term
            || resp.log_term_base_log_position < 0
            || (resp.log_recording_id != NULL_RECORDING_ID && resp.log_recording_id < 0)
            || resp.snapshots.iter().any(|s| {
                s.recording_id < 0
                    || s.leadership_term_id < 0
                    || s.term_base_log_position < 0
                    || s.log_position < s.term_base_log_position
                    || s.timestamp < 0
            })
        {
            self.reject_backup_peer(now_ns, None, 0);
            return Ok(());
        }

        let configured_eps = self.ctx.parsed_consensus_endpoints();
        let allowed_hosts: HashSet<String> = self
            .active_query_endpoint
            .iter()
            .chain(configured_eps.iter())
            .filter_map(|ep| {
                crate::consensus::parse_strict_unicast_endpoint(ep.trim()).map(|(h, _)| h)
            })
            .collect();

        let parsed_members = if !resp.cluster_members.is_empty() {
            match ClusterMember::parse(&resp.cluster_members) {
                Ok(parsed) => parsed,
                Err(e) => {
                    let msg = format!("invalid clusterMembers in BackupResponse: {e}");
                    self.last_error = Some(msg.clone());
                    self.mark_file.error_log().record(-1, &msg);
                    self.exclude_active_query_endpoint();
                    self.next_query_deadline_ns =
                        now_ns + self.ctx.backup_response_timeout_ns.min(500_000_000);
                    return Ok(());
                }
            }
        } else {
            Vec::new()
        };

        if let Some(active_ep) = self.active_query_endpoint.clone() {
            let active_trimmed = active_ep.trim();
            if !parsed_members.is_empty() {
                let responder_ok = parsed_members
                    .iter()
                    .find(|m| m.id == resp.member_id)
                    .is_some_and(|r| {
                        Self::same_strict_endpoint(&r.consensus_endpoint, active_trimmed)
                    });
                if !responder_ok {
                    self.reject_backup_peer(
                        now_ns,
                        Some(format!(
                            "rejecting BackupResponse responder member_id={} mismatched/missing for active '{}'",
                            resp.member_id, active_trimmed
                        )),
                        500_000_000,
                    );
                    return Ok(());
                }
            }
        }

        if !parsed_members.is_empty() {
            let require_hostname = self.ctx.require_hostname_endpoints;
            let active_host = self
                .active_query_endpoint
                .as_deref()
                .and_then(|ep| crate::consensus::parse_strict_unicast_endpoint(ep.trim()))
                .map(|(h, _)| h);
            let verified: Vec<ClusterMember> = parsed_members
                .into_iter()
                .filter(|m| {
                    let arch = m.archive_endpoint.as_str();
                    let Some((arch_host, _)) = crate::consensus::parse_strict_unicast_endpoint(arch)
                    else {
                        return false;
                    };
                    if require_hostname && crate::member::is_ip_literal_endpoint(arch) {
                        return false;
                    }
                    let cons = m.consensus_endpoint.as_str();
                    let Some((cons_host, _)) = crate::consensus::parse_strict_unicast_endpoint(cons)
                    else {
                        return false;
                    };
                    let cons_ok = configured_eps
                        .iter()
                        .any(|ep| Self::same_strict_endpoint(ep.trim(), cons))
                        || self
                            .active_query_endpoint
                            .as_deref()
                            .is_some_and(|ep| Self::same_strict_endpoint(ep.trim(), cons));
                    let host_ok = arch_host == cons_host
                        && (active_host.as_deref().is_some_and(|h| h == arch_host)
                            || allowed_hosts.contains(&arch_host));
                    cons_ok && host_ok
                })
                .collect();
            if verified.is_empty() {
                self.reject_backup_peer(
                    now_ns,
                    Some("rejecting BackupResponse with zero verified cluster members".into()),
                    500_000_000,
                );
                return Ok(());
            }
            self.cluster_members = verified;
        }

        let active_host = self
            .active_query_endpoint
            .as_deref()
            .and_then(|ep| crate::consensus::parse_strict_unicast_endpoint(ep.trim()))
            .map(|(h, _)| h);
        let src_archive_ep = self
            .cluster_members
            .iter()
            .find(|m| m.id == resp.member_id)
            .filter(|m| {
                crate::consensus::parse_strict_unicast_endpoint(m.archive_endpoint.trim())
                    .map(|(h, _)| h)
                    .is_some_and(|h| active_host.as_deref().is_none_or(|ah| ah == h))
            })
            .or_else(|| self.cluster_members.iter().find(|m| m.id == resp.leader_member_id))
            .map(|m| m.archive_endpoint.trim().to_string())
            .filter(|s| {
                (!self.ctx.require_hostname_endpoints
                    || !crate::member::is_ip_literal_endpoint(s))
                    && crate::consensus::parse_strict_unicast_endpoint(s)
                        .map(|(h, _)| h)
                        .is_some_and(|h| {
                            active_host.as_deref().is_some_and(|ah| ah == h)
                                || allowed_hosts.contains(&h)
                        })
            });

        let Some(archive_ep) = src_archive_ep else {
            self.reject_backup_peer(now_ns, None, 500_000_000);
            return Ok(());
        };
        self.leader_member_id = resp.leader_member_id;
        self.source_member_id = resp.member_id;
        self.counters
            .source_member_id
            .atomic()
            .set_ordered(resp.member_id as i64);
        self.last_progress_ns = now_ns;

        let src_control_ch = match ChannelUri::create_destination_uri("aeron:udp", &archive_ep) {
            Ok(ch) => ch,
            Err(e) => {
                self.reject_backup_peer(
                    now_ns,
                    Some(format!("invalid archive endpoint URI '{archive_ep}': {e}")),
                    500_000_000,
                );
                return Ok(());
            }
        };

        // Replicate missing snapshots; skip snapshots already present locally at same (serviceId, termId, logPosition) (§5.2).
        for snap in &resp.snapshots {
            if self.snapshot_map.contains_key(&(
                snap.service_id,
                snap.leadership_term_id,
                snap.log_position,
            )) {
                continue;
            }
            let local_rec_id = match self.replicate_snapshot_from(snap, &src_control_ch) {
                Ok(id) => id,
                Err(e) => {
                    let msg = format!(
                        "transient snapshot replication failure recordingId={} from '{}': {e}",
                        snap.recording_id, archive_ep
                    );
                    self.last_error = Some(msg.clone());
                    self.mark_file.error_log().record(-1, &msg);
                    self.exclude_active_query_endpoint();
                    self.next_query_deadline_ns =
                        now_ns + self.ctx.backup_response_timeout_ns.min(500_000_000);
                    return Ok(());
                }
            };
            self.recording_log.append_snapshot(
                local_rec_id,
                snap.leadership_term_id,
                snap.term_base_log_position,
                snap.log_position,
                snap.timestamp,
                snap.service_id,
            )?;
            self.snapshot_map.insert(
                (snap.service_id, snap.leadership_term_id, snap.log_position),
                local_rec_id,
            );
            if snap.service_id == CONSENSUS_MODULE_SERVICE_ID {
                let svc_count = self.ctx.service_count.max(0) as usize;
                let timeout =
                    Duration::from_nanos(self.ctx.snapshot_replication_timeout_ns.max(1) as u64);
                let (loaded, _) = match load_cm_snapshot_state(
                    &mut self.archive,
                    local_rec_id,
                    svc_count,
                    &self.ctx.replay_channel,
                    self.ctx.replay_stream_id,
                    now_ns,
                    timeout,
                    false,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        self.reject_backup_peer(
                            now_ns,
                            Some(format!("failed loading replicated CM snapshot {local_rec_id}: {e}")),
                            500_000_000,
                        );
                        return Ok(());
                    }
                };
                if snap.log_position >= self.log_position {
                    self.cm_state = loaded;
                    if self.replay_sub.is_none() {
                        self.log_position = self.log_position.max(snap.log_position.max(0));
                    }
                }
            }
        }

        if resp.log_recording_id != NULL_RECORDING_ID
            && self.remote_log_recording_id != NULL_RECORDING_ID
            && resp.log_recording_id != self.remote_log_recording_id
        {
            if self.replication_id != NULL_VALUE_I64 {
                let _ = self.archive.stop_replication(self.replication_id);
                self.replication_id = NULL_VALUE_I64;
            }
            self.local_log_recording_id = NULL_RECORDING_ID;
            self.last_replicate_end_position = -1;
            self.idle_replicate_backoff_ns = 25_000_000;
        }

        if resp.log_recording_id == NULL_RECORDING_ID {
            self.exclude_active_query_endpoint();
            self.next_query_deadline_ns =
                now_ns + self.ctx.backup_response_timeout_ns.min(500_000_000);
        } else if self.replication_id == NULL_VALUE_I64 {
            let rep_ep = self.ctx.resolved_catchup_endpoint();
            let rep_ch = format!("aeron:udp?endpoint={rep_ep}");
            let arch_resp_ep = self.ctx.resolved_archive_response_endpoint();
            let mut params = ReplicationParams::new()
                .dst_recording_id(self.local_log_recording_id)
                .replication_channel(&rep_ch)
                .replication_session_id(randomised_int32());
            if !arch_resp_ep.is_empty() {
                params = params.src_response_channel(format!("aeron:udp?endpoint={arch_resp_ep}"));
            }
            self.remote_log_recording_id = resp.log_recording_id;
            match self.archive.replicate(
                resp.log_recording_id,
                self.ctx.remote_archive_control_stream_id,
                &src_control_ch,
                &params,
            ) {
                Ok(rep_id) => {
                    self.replication_id = rep_id;
                    self.leadership_term_id = resp.log_leadership_term_id;
                    self.term_base_log_position = resp.log_term_base_log_position;
                }
                Err(e) => {
                    self.remote_log_recording_id = NULL_RECORDING_ID;
                    self.reject_backup_peer(
                        now_ns,
                        Some(format!("failed starting log replication from '{archive_ep}': {e}")),
                        500_000_000,
                    );
                    return Ok(());
                }
            }
        }

        Ok(())
    }

    fn replicate_snapshot_from(
        &mut self,
        snap: &BackupSnapshotEntry,
        src_control_ch: &str,
    ) -> Result<i64> {
        let rep_ch = format!("aeron:udp?endpoint={}", self.ctx.resolved_catchup_endpoint());
        let mut params = ReplicationParams::new()
            .replication_channel(&rep_ch)
            .live_destination("")
            .replication_session_id(randomised_int32());
        let arch_resp = self.ctx.resolved_archive_response_endpoint();
        if !arch_resp.is_empty() {
            params = params.src_response_channel(format!("aeron:udp?endpoint={arch_resp}"));
        }
        let timeout = Duration::from_nanos(self.ctx.snapshot_replication_timeout_ns.max(1) as u64);
        replicate_recording_to_completion(
            &mut self.archive,
            snap.recording_id,
            self.ctx.remote_archive_control_stream_id,
            src_control_ch,
            &params,
            timeout,
            &format!(
                "failed to replicate cluster-named snapshot recordingId={}",
                snap.recording_id
            ),
        )
    }

    fn poll_cm_subscription(&mut self) -> Result<usize> {
        let Some(sub) = self.cm_subscription.as_ref() else {
            return Ok(0);
        };
        let mut msgs = Vec::new();
        let n = self.cm_assembler.poll(sub, 16, |data, _| {
            msgs.push(data.to_vec());
        });
        for data in msgs {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_SCHEDULE_TIMER => {
                    if let Ok(st) = ScheduleTimer::decode(&data) {
                        self.cm_state
                            .timers
                            .schedule_timer(st.correlation_id, st.deadline);
                    }
                }
                TEMPLATE_CANCEL_TIMER => {
                    if let Ok(ct) = CancelTimer::decode(&data) {
                        self.cm_state.timers.cancel_timer(ct.correlation_id);
                    }
                }
                TEMPLATE_SERVICE_ACK => {
                    if let Ok(ack) = ServiceAck::decode(&data) {
                        let idx = ack.service_id as usize;
                        if let Some(pending) = self.pending_standby_snapshot.as_mut() {
                            if ack.log_position == pending.log_position
                                && ack.relevant_id >= 0
                                && idx < pending.service_recording_ids.len()
                            {
                                pending.service_recording_ids[idx] = Some(ack.relevant_id);
                                continue;
                            }
                        }
                        if ack.relevant_id >= 0 && idx < self.ctx.service_count.max(0) as usize {
                            self.early_service_snapshot_acks
                                .insert((ack.service_id, ack.log_position), ack.relevant_id);
                            continue;
                        }
                        if self.pending_replay_restart
                            && idx < self.restart_service_acks.len()
                            && ack.log_position >= self.log_position
                        {
                            self.restart_service_acks[idx] = true;
                        } else if idx < self.initial_service_acks.len() {
                            self.initial_service_acks[idx] = true;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(n)
    }

    fn flush_pending_join_log(&mut self) -> Result<usize> {
        let Some(buf) = self.pending_join_log.take() else {
            return Ok(0);
        };
        let Some(pub_) = self.service_publication.as_mut() else {
            self.pending_join_log = Some(buf);
            return Ok(0);
        };
        if !pub_.is_connected() {
            self.pending_join_log = Some(buf);
            return Ok(0);
        }
        match pub_.offer(&buf) {
            Ok(_) => Ok(1),
            Err(OfferError::BackPressured | OfferError::AdminAction | OfferError::NotConnected) => {
                self.pending_join_log = Some(buf);
                Ok(0)
            }
            Err(OfferError::Closed) => Err(ClusterError::Closed),
            Err(OfferError::MaxPositionExceeded) => Err(ClusterError::InvalidState(
                "standby service_publication max position exceeded offering JoinLog".into(),
            )),
        }
    }

    fn record_standby_cm_snapshot(
        &mut self,
        log_position: i64,
        leadership_term_id: i64,
        term_base_log_position: i64,
    ) -> Result<i64> {
        let meta = CmSnapshotMeta {
            log_position,
            leadership_term_id,
            term_base_log_position,
            time_unit: self.ctx.cluster_clock.time_unit(),
            app_version: self.ctx.app_version,
            snapshot_channel: self.ctx.cm_snapshot_channel.clone(),
            snapshot_stream_id: self.ctx.cm_snapshot_stream_id,
        };
        let timeout = Duration::from_nanos(self.ctx.snapshot_replication_timeout_ns.max(1) as u64);
        write_cm_snapshot_to_archive(
            &self.aeron,
            &mut self.archive,
            &meta,
            &self.cm_state,
            timeout,
            |_| Ok(()),
        )
    }

    fn persist_and_notify_standby_entries(
        &mut self,
        entries: Vec<StandbySnapshotEntry>,
    ) -> Result<()> {
        for e in &entries {
            self.recording_log.append_standby_snapshot(
                e.recording_id,
                e.leadership_term_id,
                e.term_base_log_position,
                e.log_position,
                e.timestamp,
                e.service_id,
                &e.archive_endpoint,
            )?;
            self.snapshot_map.insert(
                (e.service_id, e.leadership_term_id, e.log_position),
                e.recording_id,
            );
        }
        if self.ctx.standby_snapshot_notifications_enabled {
            self.notify_cluster_members_standby_snapshot(entries);
        }
        Ok(())
    }

    fn finalize_pending_standby_snapshot(&mut self, now_ns: i64) -> Result<bool> {
        let Some(pending) = self.pending_standby_snapshot.as_ref() else {
            return Ok(false);
        };
        let all_acked = pending.service_recording_ids.iter().all(|r| r.is_some());
        if !all_acked {
            if Instant::now() >= pending.deadline {
                self.pending_standby_snapshot = None;
                return Err(ClusterError::Timeout(
                    "timed out waiting for attached standby service snapshot acks".into(),
                ));
            }
            return Ok(false);
        }

        let pending = self.pending_standby_snapshot.take().unwrap();
        let local_ep = self.require_standby_archive_endpoint()?;
        let cm_rec_id = self.record_standby_cm_snapshot(
            pending.log_position,
            pending.leadership_term_id,
            pending.term_base_log_position,
        )?;
        let service_count = self.ctx.service_count.max(0) as usize;
        let mut entries = Vec::with_capacity(service_count + 1);
        for sid in (0..service_count).rev() {
            entries.push(StandbySnapshotEntry {
                recording_id: pending.service_recording_ids[sid].expect("checked all_acked"),
                leadership_term_id: pending.leadership_term_id,
                term_base_log_position: pending.term_base_log_position,
                log_position: pending.log_position,
                timestamp: pending.timestamp,
                service_id: sid as i32,
                archive_endpoint: local_ep.clone(),
            });
        }
        entries.push(StandbySnapshotEntry {
            recording_id: cm_rec_id,
            leadership_term_id: pending.leadership_term_id,
            term_base_log_position: pending.term_base_log_position,
            log_position: pending.log_position,
            timestamp: pending.timestamp,
            service_id: CONSENSUS_MODULE_SERVICE_ID,
            archive_endpoint: local_ep,
        });
        self.persist_and_notify_standby_entries(entries)?;
        self.last_standby_snapshot_pos = pending.log_position;
        self.last_progress_ns = now_ns;
        Ok(true)
    }

    fn apply_log_event_to_cm_state(
        &mut self,
        template_id: u16,
        data: &[u8],
        end_pos: i64,
        _now_ns: i64,
    ) {
        match template_id {
            TEMPLATE_SESSION_OPEN_EVENT => {
                if let Ok(ev) = SessionOpenEvent::decode(data) {
                    self.cm_state.upsert_session(CmSnapshotSession {
                        id: ev.cluster_session_id,
                        correlation_id: ev.correlation_id,
                        response_stream_id: ev.response_stream_id,
                        response_channel: ev.response_channel,
                        open_log_position: end_pos,
                        time_of_last_activity_ns: ev.timestamp,
                    });
                }
            }
            TEMPLATE_SESSION_CLOSE_EVENT => {
                if let Ok(ev) = SessionCloseEvent::decode(data) {
                    self.cm_state.remove_session(ev.cluster_session_id);
                }
            }
            TEMPLATE_SESSION_MESSAGE_HEADER => {
                if let Ok(hdr) = SessionMessageHeader::decode(data) {
                    if is_service_session_id(hdr.cluster_session_id) {
                        let svc_idx = if self.ctx.service_count == 1 {
                            Some(0)
                        } else {
                            None
                        };
                        self.cm_state
                            .advance_negative_session_id(svc_idx, hdr.cluster_session_id);
                    }
                }
            }
            TEMPLATE_TIMER_EVENT => {
                if let Ok(ev) = TimerEvent::decode(data) {
                    self.cm_state.timers.cancel_timer(ev.correlation_id);
                }
            }
            _ => {}
        }
    }

    fn start_local_replay(&mut self, now_ns: i64, is_startup: bool) -> Result<()> {
        self.stop_local_replays();
        self.replay_assembler = SessionAssembler::new();
        self.replay_image_seen = false;
        self.replay_session_id = randomised_int32();

        let replay_ch =
            ChannelUri::add_session_id(&self.ctx.replay_channel, self.replay_session_id)?;
        let sub = self
            .aeron
            .add_subscription(&replay_ch, self.ctx.replay_stream_id)?;
        let replay_sid = self.archive.start_replay(
            self.local_log_recording_id,
            self.log_position,
            i64::MAX,
            &replay_ch,
            self.ctx.replay_stream_id,
        )?;
        self.replay_sub = Some(sub);
        self.replay_active_session_id = replay_sid;

        if self.ctx.attach_service_containers && self.ctx.service_count > 0 {
            let svc_replay_stream_id = self.ctx.resolved_service_replay_stream_id();
            let svc_replay_sid = self.archive.start_replay(
                self.local_log_recording_id,
                self.log_position,
                i64::MAX,
                &self.ctx.replay_channel,
                svc_replay_stream_id,
            )?;
            self.svc_replay_active_session_id = svc_replay_sid;
            let mut join_buf = Vec::with_capacity(128);
            JoinLog {
                log_position: self.log_position,
                max_log_position: i64::MAX,
                member_id: self.ctx.cluster_member_id,
                log_session_id: svc_replay_sid as i32,
                log_stream_id: svc_replay_stream_id,
                is_startup,
                role: ClusterRole::Follower as i32,
                is_standby: true,
                log_channel: self.ctx.replay_channel.clone(),
            }
            .encode(&mut join_buf);
            self.pending_join_log = Some(join_buf);
            self.flush_pending_join_log()?;
        }

        self.last_progress_ns = now_ns;
        Ok(())
    }

    fn poll_log_setup_and_replay(&mut self, now_ns: i64) -> Result<usize> {
        let mut work = 0usize;
        if let Ok(Some(err)) = self.archive.check_for_error_response() {
            return Err(ClusterError::InvalidState(format!(
                "local archive error: {}",
                err.error_message
            )));
        }

        let slow_tick_due =
            now_ns.saturating_sub(self.last_slow_tick_ns) >= self.ctx.slow_tick_interval_ns;
        if slow_tick_due {
            self.last_slow_tick_ns = now_ns;
            if self.replication_id != NULL_VALUE_I64 {
                for sig in self.archive.poll_for_recording_signals() {
                    if sig.correlation_id != 0 && sig.correlation_id != self.replication_id {
                        continue;
                    }
                    if self.local_log_recording_id == NULL_RECORDING_ID && sig.recording_id >= 0 {
                        self.local_log_recording_id = sig.recording_id;
                        self.recording_log.append_term(
                            self.local_log_recording_id,
                            self.leadership_term_id.max(0),
                            self.term_base_log_position.max(0),
                            self.ctx.epoch_clock.time(),
                        )?;
                        self.last_progress_ns = now_ns;
                        work += 1;
                    } else if self.local_log_recording_id == NULL_RECORDING_ID
                        && !self.ctx.attach_service_containers
                        && matches!(
                            sig.signal,
                            RecordingSignal::ReplicateEnd | RecordingSignal::Stop
                        )
                    {
                        // Empty source log (0 bytes at current term): transition into Standby cleanly.
                        self.replication_id = NULL_VALUE_I64;
                        self.log_position = self.log_position.max(sig.position.max(0));
                        self.last_progress_ns = now_ns;
                        if self.state == ClusterStandbyState::SetupLog {
                            self.set_state(ClusterStandbyState::Standby);
                        }
                        work += 1;
                        break;
                    }

                    if self.local_log_recording_id != NULL_RECORDING_ID
                        && sig.recording_id == self.local_log_recording_id
                        && matches!(
                            sig.signal,
                            RecordingSignal::ReplicateEnd | RecordingSignal::Stop
                        )
                    {
                        let _ = self.archive.stop_replication(self.replication_id);
                        self.replication_id = NULL_VALUE_I64;
                        let end_pos = sig.position.max(self.local_max_recorded_pos);
                        if end_pos > self.last_replicate_end_position {
                            self.last_replicate_end_position = end_pos;
                            self.idle_replicate_backoff_ns = 25_000_000;
                        } else {
                            let max_idle_ns = self
                                .ctx
                                .heartbeat_interval_ns
                                .min(self.ctx.backup_interval_ns)
                                .clamp(25_000_000, 500_000_000);
                            self.idle_replicate_backoff_ns = self
                                .idle_replicate_backoff_ns
                                .saturating_mul(2)
                                .clamp(25_000_000, max_idle_ns);
                        }
                        self.next_query_deadline_ns = self
                            .next_query_deadline_ns
                            .min(now_ns.saturating_add(self.idle_replicate_backoff_ns));
                        self.last_progress_ns = now_ns;
                        work += 1;
                        break;
                    }
                }
            }
            if self.local_log_recording_id != NULL_RECORDING_ID {
                if let Ok(rec_pos) = self
                    .archive
                    .get_max_recorded_position(self.local_log_recording_id)
                {
                    self.local_max_recorded_pos = rec_pos;
                }
            }
        }

        if self.state == ClusterStandbyState::SetupLog
            && self.local_log_recording_id != NULL_RECORDING_ID
        {
            let rec_pos = if slow_tick_due {
                self.local_max_recorded_pos
            } else {
                self.archive
                    .get_max_recorded_position(self.local_log_recording_id)
                    .inspect(|&p| {
                        self.local_max_recorded_pos = p;
                    })
                    .unwrap_or(-1)
            };
            if rec_pos >= 0 {
                if self.ctx.attach_service_containers {
                    let service_count = self.ctx.service_count.max(0) as usize;
                    if self._recovery_state.is_none() {
                        let service_snapshot_ids =
                            build_service_snapshot_ids(&self.recording_log, service_count);
                        let snapshot_ts = self
                            .recording_log
                            .get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID)
                            .map(|s| s.timestamp)
                            .unwrap_or(0);
                        let recovery_state = RecoveryState::allocate(
                            &self.aeron,
                            self.leadership_term_id.max(0),
                            self.log_position,
                            snapshot_ts,
                            self.ctx.cluster_id,
                            &service_snapshot_ids,
                        )?;
                        self.service_publication = Some(self.aeron.add_exclusive_publication(
                            &self.ctx.service_channel,
                            self.ctx.service_stream_id,
                        )?);
                        self.cm_subscription = Some(self.aeron.add_subscription(
                            &self.ctx.consensus_module_channel,
                            self.ctx.consensus_module_stream_id,
                        )?);
                        self._recovery_state = Some(recovery_state);
                        self.initial_service_acks = vec![false; service_count];
                        return Ok(work + 1);
                    }
                    if !self.initial_service_acks.iter().all(|&b| b) {
                        return Ok(work);
                    }
                    if service_count > 0
                        && !self
                            .service_publication
                            .as_ref()
                            .is_some_and(|p| p.is_connected())
                    {
                        return Ok(work);
                    }
                }

                if self.replay_sub.is_none() {
                    self.start_local_replay(now_ns, true)?;
                    if rec_pos == 0 {
                        self.set_state(ClusterStandbyState::Standby);
                    }
                    work += 1;
                } else {
                    if let Some(sub) = self.replay_sub.as_ref() {
                        if !sub.images().is_empty() {
                            self.replay_image_seen = true;
                        }
                    }
                    if rec_pos == 0 || self.replay_image_seen {
                        self.set_state(ClusterStandbyState::Standby);
                        work += 1;
                    }
                }
            }
        }

        if self.state == ClusterStandbyState::Standby {
            if self.ctx.attach_service_containers {
                work += self.flush_pending_join_log()?;
                if self.finalize_pending_standby_snapshot(now_ns)? {
                    work += 1;
                }
                if self.pending_standby_snapshot.is_some() || self.pending_join_log.is_some() {
                    return Ok(work);
                }
            }

            if self.deferred_replay_frames.is_empty() {
                if let Some(sub) = self.replay_sub.as_ref() {
                    if !sub.images().is_empty() {
                        self.replay_image_seen = true;
                    }
                    let queued = &mut self.deferred_replay_frames;
                    let n = self.replay_assembler.poll(sub, MAX_REPLAY_POLL_WORK, |data, hdr| {
                        queued.push_back((hdr.position(), data.to_vec()));
                    });
                    work += n;
                }
            }

            while let Some((end_pos, data)) = self.deferred_replay_frames.pop_front() {
                self.last_progress_ns = now_ns;
                self.log_position = self.log_position.max(end_pos);
                let cur_log_pos = self.log_position;
                self.early_service_snapshot_acks
                    .retain(|&(_, pos), _| pos >= cur_log_pos);
                if let Ok(sh) = SbeMessageHeader::decode(&data) {
                    if sh.schema_id == CLUSTER_SCHEMA_ID {
                        self.apply_log_event_to_cm_state(sh.template_id, &data, end_pos, now_ns);
                        match sh.template_id {
                            TEMPLATE_CLUSTER_ACTION_REQUEST => {
                                if let Ok(act) = ClusterActionRequest::decode(&data) {
                                    if act.action == ClusterAction::Snapshot
                                        && (act.flags & CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT) != 0
                                        && self.ctx.standby_snapshots_enabled
                                        && end_pos > self.last_standby_snapshot_pos
                                    {
                                        if self.ctx.attach_service_containers {
                                            self.require_standby_archive_endpoint()?;
                                            let timeout = Duration::from_nanos(
                                                self.ctx.snapshot_replication_timeout_ns.max(1)
                                                    as u64,
                                            );
                                            let service_count =
                                                self.ctx.service_count.max(0) as usize;
                                            let pre_acked: Vec<Option<i64>> = (0..service_count)
                                                .map(|sid| {
                                                    self.early_service_snapshot_acks
                                                        .remove(&(sid as i32, end_pos))
                                                })
                                                .collect();
                                            self.pending_standby_snapshot =
                                                Some(PendingStandbySnapshot {
                                                    log_position: end_pos,
                                                    leadership_term_id: act.leadership_term_id,
                                                    term_base_log_position: act
                                                        .term_base_log_position,
                                                    timestamp: act.timestamp,
                                                    deadline: Instant::now() + timeout,
                                                    service_recording_ids: pre_acked,
                                                });
                                            self.handler.on_log_fragment(sh.template_id, &data);
                                            self.finalize_pending_standby_snapshot(now_ns)?;
                                            work += 1;
                                            if self.pending_standby_snapshot.is_some() {
                                                break;
                                            }
                                            continue;
                                        }
                                        self.take_and_notify_standby_snapshot(end_pos)?;
                                        self.last_standby_snapshot_pos = end_pos;
                                        work += 1;
                                    }
                                }
                            }
                            TEMPLATE_NEW_LEADERSHIP_TERM_EVENT => {
                                if let Ok(ev) = NewLeadershipTermEvent::decode(&data) {
                                    self.leadership_term_id = ev.leadership_term_id;
                                    self.term_base_log_position = ev.term_base_log_position;
                                    if self.local_log_recording_id != NULL_RECORDING_ID
                                        && ev.leadership_term_id >= 0
                                        && self
                                            .recording_log
                                            .find_last_term()
                                            .is_none_or(|last| {
                                                ev.leadership_term_id > last.leadership_term_id
                                            })
                                    {
                                        if let Some(last) = self.recording_log.find_last_term() {
                                            if ev.term_base_log_position > last.log_position {
                                                let prev_term = last.leadership_term_id;
                                                self.recording_log.commit_log_position(
                                                    prev_term,
                                                    ev.term_base_log_position,
                                                )?;
                                            }
                                        }
                                        self.recording_log.append_term(
                                            self.local_log_recording_id,
                                            ev.leadership_term_id,
                                            ev.term_base_log_position,
                                            ev.timestamp,
                                        )?;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    self.handler.on_log_fragment(sh.template_id, &data);
                }
            }

            if self.deferred_replay_frames.is_empty()
                && self.pending_standby_snapshot.is_none()
                && self.pending_join_log.is_none()
                && self.local_log_recording_id != NULL_RECORDING_ID
            {
                let replay_ended = self.replay_sub.as_ref().is_none_or(|sub| {
                    let imgs = sub.images();
                    if imgs.is_empty() {
                        self.replay_image_seen
                    } else {
                        imgs.iter()
                            .all(|img| img.is_end_of_stream() || img.is_closed())
                    }
                });
                if replay_ended && self.local_max_recorded_pos > self.log_position {
                    let service_count = self.ctx.service_count.max(0) as usize;
                    if !self.ctx.attach_service_containers || service_count == 0 {
                        self.start_local_replay(now_ns, false)?;
                        work += 1;
                    } else {
                        if !self.pending_replay_restart {
                            if let Some(pub_) = self.service_publication.as_mut().filter(|p| p.is_connected()) {
                                let mut req = Vec::with_capacity(32);
                                RequestServiceAck {
                                    log_position: self.log_position,
                                }
                                .encode(&mut req);
                                if pub_.offer(&req).is_ok() {
                                    self.pending_replay_restart = true;
                                    self.restart_service_acks = vec![false; service_count];
                                }
                            }
                        }
                        if self.pending_replay_restart
                            && self.restart_service_acks.iter().all(|&b| b)
                        {
                            self.pending_replay_restart = false;
                            self.start_local_replay(now_ns, false)?;
                            work += 1;
                        }
                    }
                }
            }
        }

        Ok(work)
    }

    pub fn take_and_notify_standby_snapshot(&mut self, log_position: i64) -> Result<()> {
        if !self.ctx.standby_snapshots_enabled {
            return Err(ClusterError::InvalidState(
                "standby snapshots are disabled".into(),
            ));
        }
        if self.ctx.attach_service_containers {
            return Err(ClusterError::InvalidState(
                "standby snapshot with attached service containers must be triggered via the leader standby-snapshot log barrier".into(),
            ));
        }

        let mut entries = self.handler.on_standby_snapshot_taken(log_position)?;
        let has_cm = entries
            .iter()
            .any(|e| e.service_id == CONSENSUS_MODULE_SERVICE_ID);

        let ordered_entries = if has_cm {
            entries
        } else {
            let local_ep = self.require_standby_archive_endpoint()?;
            let service_count = self.ctx.service_count.max(0) as usize;
            for sid in 0..service_count as i32 {
                if !entries
                    .iter()
                    .any(|e| e.service_id == sid && e.recording_id >= 0)
                {
                    return Err(ClusterError::InvalidState(format!(
                        "standby snapshot handler missing service snapshot for service_id={sid}"
                    )));
                }
            }
            let term_id = self.leadership_term_id.max(0);
            let term_base = self.term_base_log_position.max(0);
            let cm_rec_id = self.record_standby_cm_snapshot(log_position, term_id, term_base)?;
            let ts = self.ctx.cluster_clock.time();

            let mut out = Vec::with_capacity(service_count + 1);
            for sid in (0..service_count as i32).rev() {
                let idx = entries
                    .iter()
                    .position(|e| e.service_id == sid && e.recording_id >= 0)
                    .expect("validated above");
                let mut svc = entries.swap_remove(idx);
                if svc.archive_endpoint.trim().is_empty() {
                    svc.archive_endpoint = local_ep.clone();
                }
                out.push(svc);
            }
            out.push(StandbySnapshotEntry {
                recording_id: cm_rec_id,
                leadership_term_id: term_id,
                term_base_log_position: term_base,
                log_position,
                timestamp: ts,
                service_id: CONSENSUS_MODULE_SERVICE_ID,
                archive_endpoint: local_ep,
            });
            out
        };

        self.persist_and_notify_standby_entries(ordered_entries)
    }

    /// Fans out `StandbySnapshot` (`81`) to each cluster member using a **per-member** timeout (§7).
    pub fn notify_cluster_members_standby_snapshot(&mut self, entries: Vec<StandbySnapshotEntry>) {
        if entries.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(256);
        StandbySnapshot {
            correlation_id: self.aeron.next_correlation_id(),
            version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
            response_stream_id: self.ctx.consensus_stream_id,
            snapshots: entries,
            response_channel: self.resolve_bound_response_channel(),
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut buf);

        let per_member_timeout = Duration::from_nanos(
            self.ctx.standby_snapshot_notification_timeout_ns.max(1_000_000) as u64,
        );
        for ep in self.ctx.parsed_consensus_endpoints() {
            let ch = format!("aeron:udp?endpoint={ep}");
            let Ok(mut pub_) = self
                .aeron
                .add_exclusive_publication(&ch, self.ctx.consensus_stream_id)
            else {
                // Spec §7 & §11: unresolvable/unreachable endpoint skipped per member.
                continue;
            };
            let dl = Instant::now() + per_member_timeout;
            while Instant::now() < dl {
                if pub_.is_connected() {
                    match pub_.offer(&buf) {
                        Ok(_) => break,
                        Err(
                            OfferError::BackPressured
                            | OfferError::AdminAction
                            | OfferError::NotConnected,
                        ) => {}
                        Err(_) => break,
                    }
                }
                std::thread::sleep(Duration::from_micros(250));
            }
            let _ = pub_.close();
        }
    }

    fn enqueue_outbound(&mut self, channel: &str, stream_id: i32, payload: Vec<u8>) {
        self.pending_outbound
            .enqueue(&self.aeron, channel, stream_id, payload);
    }

    fn drain_pending_outbound(&mut self) -> usize {
        self.pending_outbound.drain()
    }

    fn enqueue_daisy_auth_rejection(
        &mut self,
        cluster_session_id: i64,
        correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
    ) {
        if response_stream_id == 0
            || !crate::consensus::is_valid_response_channel(response_channel, false)
        {
            return;
        }
        let mut buf = Vec::with_capacity(96);
        SessionEvent {
            cluster_session_id,
            correlation_id,
            leadership_term_id: self.leadership_term_id,
            leader_member_id: self.ctx.cluster_member_id,
            code: EventCode::AuthenticationRejected,
            version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
            leader_heartbeat_timeout_ns: self.ctx.backup_response_timeout_ns,
            detail: "authentication rejected".to_string(),
        }
        .encode(&mut buf);
        self.enqueue_outbound(response_channel, response_stream_id, buf);
    }

    fn build_daisy_backup_response_bytes(&self, correlation_id: i64) -> Vec<u8> {
        let snapshots: Vec<BackupSnapshotEntry> = self
            .recording_log
            .entries()
            .iter()
            .filter(|e| {
                e.is_valid
                    && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                        || e.entry_type == ENTRY_TYPE_STANDBY_SNAPSHOT)
            })
            .map(|e| BackupSnapshotEntry {
                recording_id: e.recording_id,
                leadership_term_id: e.leadership_term_id,
                term_base_log_position: e.term_base_log_position,
                log_position: e.log_position,
                timestamp: e.timestamp,
                service_id: e.service_id,
            })
            .collect();

        let self_ep = self
            .ctx
            .standby_consensus_endpoint
            .clone()
            .unwrap_or_default();
        let self_arch = self
            .ctx
            .standby_archive_endpoint
            .clone()
            .unwrap_or_default();
        let member_str = format!(
            "{},{self_ep},{self_ep},{self_ep},{self_ep},{self_arch}",
            self.ctx.cluster_member_id
        );

        let mut buf = Vec::with_capacity(256);
        BackupResponse {
            correlation_id,
            log_recording_id: self.local_log_recording_id,
            log_leadership_term_id: self.leadership_term_id.max(0),
            log_term_base_log_position: self.term_base_log_position.max(0),
            last_leadership_term_id: self.leadership_term_id.max(0),
            last_term_base_log_position: self.term_base_log_position.max(0),
            commit_position_counter_id: NULL_COUNTER_ID,
            leader_member_id: self.ctx.cluster_member_id,
            member_id: self.ctx.cluster_member_id,
            snapshots,
            cluster_members: member_str,
        }
        .encode(&mut buf);
        buf
    }

    fn dispatch_daisy_authorized(
        &mut self,
        kind: DaisyAuthKind,
        correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
    ) {
        match kind {
            DaisyAuthKind::BackupQuery => {
                let buf = self.build_daisy_backup_response_bytes(correlation_id);
                self.enqueue_outbound(response_channel, response_stream_id, buf);
            }
            DaisyAuthKind::HeartbeatRequest => {
                let mut buf = Vec::with_capacity(32);
                HeartbeatResponse { correlation_id }.encode(&mut buf);
                self.enqueue_outbound(response_channel, response_stream_id, buf);
            }
        }
    }

    fn finish_daisy_auth(
        &mut self,
        outcome: AuthOutcome,
        pending: PendingDaisyAuth,
        now_ns: i64,
    ) {
        match outcome {
            AuthOutcome::Authenticated(principal) => {
                if self.ctx.authorisation_service.is_authorised(
                    CLUSTER_SCHEMA_ID as i32,
                    pending.template_id,
                    &principal,
                ) {
                    self.dispatch_daisy_authorized(
                        pending.kind,
                        pending.correlation_id,
                        pending.response_stream_id,
                        &pending.response_channel,
                    );
                } else {
                    self.enqueue_daisy_auth_rejection(
                        pending.cluster_session_id,
                        pending.correlation_id,
                        pending.response_stream_id,
                        &pending.response_channel,
                    );
                }
            }
            AuthOutcome::Challenge(encoded_challenge) => {
                if pending.response_stream_id == 0
                    || !crate::consensus::is_valid_response_channel(
                        &pending.response_channel,
                        false,
                    )
                    || self.pending_daisy_auth.len() >= MAX_PENDING_DAISY_AUTH
                {
                    return;
                }
                let mut ch_buf = Vec::with_capacity(96);
                Challenge {
                    correlation_id: pending.correlation_id,
                    cluster_session_id: pending.cluster_session_id,
                    encoded_challenge,
                }
                .encode(&mut ch_buf);
                self.enqueue_outbound(
                    &pending.response_channel,
                    pending.response_stream_id,
                    ch_buf,
                );
                self.pending_daisy_auth.push(PendingDaisyAuth {
                    deadline_ns: now_ns.saturating_add(DAISY_AUTH_TIMEOUT_NS),
                    ..pending
                });
            }
            AuthOutcome::Rejected => {
                self.enqueue_daisy_auth_rejection(
                    pending.cluster_session_id,
                    pending.correlation_id,
                    pending.response_stream_id,
                    &pending.response_channel,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn authenticate_daisy_request(
        &mut self,
        kind: DaisyAuthKind,
        template_id: u16,
        correlation_id: i64,
        ingress_image_correlation_id: i64,
        response_stream_id: i32,
        response_channel: &str,
        encoded_credentials: &[u8],
        now_ns: i64,
    ) {
        if response_stream_id == 0
            || !crate::consensus::is_valid_response_channel(response_channel, false)
        {
            return;
        }
        if self.pending_daisy_auth.len() >= MAX_PENDING_DAISY_AUTH {
            self.enqueue_daisy_auth_rejection(
                NULL_VALUE_I64,
                correlation_id,
                response_stream_id,
                response_channel,
            );
            return;
        }
        let mut cluster_session_id = ((crypto_random_u64() & (i64::MAX as u64)).max(1)) as i64;
        let mut probe_attempts = 0usize;
        while self
            .pending_daisy_auth
            .iter()
            .any(|p| p.cluster_session_id == cluster_session_id)
        {
            probe_attempts += 1;
            if probe_attempts >= 64 {
                self.enqueue_daisy_auth_rejection(
                    NULL_VALUE_I64,
                    correlation_id,
                    response_stream_id,
                    response_channel,
                );
                return;
            }
            cluster_session_id = if cluster_session_id == i64::MAX {
                1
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
        self.finish_daisy_auth(
            outcome,
            PendingDaisyAuth {
                correlation_id,
                cluster_session_id,
                ingress_image_correlation_id,
                template_id,
                response_stream_id,
                response_channel: response_channel.to_string(),
                kind,
                deadline_ns: 0,
            },
            now_ns,
        );
    }

    /// Serves downstream daisy-chained standbys querying channel `d` (spec §3 & §6).
    fn poll_daisy_chain(&mut self, now_ns: i64) -> Result<usize> {
        self.pending_daisy_auth
            .retain(|entry| now_ns < entry.deadline_ns);
        let Some(sub) = self.daisy_sub.as_ref() else {
            return Ok(0);
        };
        let mut frames = Vec::new();
        let n = self.daisy_assembler.poll_with_image(sub, 8, |data, _, img_corr_id| {
            frames.push((img_corr_id, data.to_vec()));
        });
        for (img_corr_id, data) in frames {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_BACKUP_QUERY => {
                    if let Ok(q) = BackupQuery::decode(&data) {
                        self.authenticate_daisy_request(
                            DaisyAuthKind::BackupQuery,
                            TEMPLATE_BACKUP_QUERY,
                            q.correlation_id,
                            img_corr_id,
                            q.response_stream_id,
                            &q.response_channel,
                            &q.encoded_credentials,
                            now_ns,
                        );
                    }
                }
                TEMPLATE_HEARTBEAT_REQUEST => {
                    if let Ok(req) = HeartbeatRequest::decode(&data) {
                        self.authenticate_daisy_request(
                            DaisyAuthKind::HeartbeatRequest,
                            TEMPLATE_HEARTBEAT_REQUEST,
                            req.correlation_id,
                            img_corr_id,
                            req.response_stream_id,
                            &req.response_channel,
                            &req.encoded_credentials,
                            now_ns,
                        );
                    }
                }
                TEMPLATE_CHALLENGE_RESPONSE => {
                    if let Ok(resp) = ChallengeResponse::decode(&data) {
                        if let Some(pos) = self.pending_daisy_auth.iter().position(|p| {
                            p.correlation_id == resp.correlation_id
                                && p.cluster_session_id == resp.cluster_session_id
                                && p.ingress_image_correlation_id == img_corr_id
                        }) {
                            let pending = self.pending_daisy_auth.remove(pos);
                            let now_ms = self.ctx.epoch_clock.time();
                            let outcome = self.ctx.authenticator.on_challenge_response(
                                pending.cluster_session_id,
                                &resp.encoded_credentials,
                                now_ms,
                            );
                            self.finish_daisy_auth(outcome, pending, now_ns);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(n)
    }
}

impl Agent for ClusterStandbyAgent {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let cycle_start = self.ctx.nano_clock.nano_time();
        let mut ping_failed: Option<String> = None;
        if cycle_start >= self.mark_update_deadline_ns {
            self.mark_update_deadline_ns = cycle_start + 1_000_000_000;
            self.mark_file
                .update_activity_timestamp(self.ctx.epoch_clock.time());
            if let Err(e) = self.archive.ping() {
                ping_failed = Some(format!("local archive disconnected: {e}"));
            }
        }

        let mut work = 0usize;
        let step_res: Result<usize> = (|| {
            if let Some(msg) = ping_failed {
                return Err(ClusterError::AgentTermination(msg));
            }
            if self.state == ClusterStandbyState::CoolDown {
                if cycle_start < self.cool_down_until_ns {
                    work += self.drain_pending_outbound();
                    return Ok(work);
                }
                self.last_progress_ns = cycle_start;
                self.set_state(ClusterStandbyState::SetupLog);
            }

            work += self.drain_pending_outbound();
            work += self.poll_response_channel(cycle_start)?;
            work += self.poll_daisy_chain(cycle_start)?;
            work += self.poll_cm_subscription()?;

            if let Some(_corr) = self.pending_query_corr_id {
                if cycle_start.saturating_sub(self.query_sent_ns)
                    >= self.ctx.backup_response_timeout_ns
                {
                    self.pending_query_corr_id = None;
                    if let Some(mut p) = self.query_pub.take() {
                        let _ = p.close();
                    }
                    self.exclude_active_query_endpoint();
                    self.next_query_deadline_ns = cycle_start;
                }
            } else if cycle_start >= self.next_query_deadline_ns {
                work += self.send_next_backup_query(cycle_start)?;
                if self.pending_query_corr_id.is_some() {
                    self.next_query_deadline_ns = cycle_start + self.ctx.backup_interval_ns;
                } else {
                    self.next_query_deadline_ns = cycle_start;
                }
            }

            if self.state == ClusterStandbyState::Standby
                && self.active_query_endpoint.is_some()
                && self.pending_query_corr_id.is_none()
                && cycle_start.saturating_sub(self.last_heartbeat_sent_ns)
                    >= self.ctx.heartbeat_interval_ns
            {
                work += self.send_heartbeat_request(cycle_start);
            }

            work += self.poll_log_setup_and_replay(cycle_start)?;

            if ToggleState::from_i64(self.counters.control_toggle.get()) == ToggleState::Snapshot {
                ToggleState::reset(&self.counters.control_toggle.atomic());
                if self.ctx.standby_snapshots_enabled {
                    self.take_and_notify_standby_snapshot(self.log_position)?;
                }
            }

            let heartbeat_stalled = self.awaiting_heartbeat_since_ns.is_some_and(|t| {
                self.ctx.backup_progress_timeout_ns > 0
                    && cycle_start.saturating_sub(t) >= self.ctx.backup_progress_timeout_ns
            });
            let operation_in_flight = self.state == ClusterStandbyState::SetupLog
                || self.pending_query_corr_id.is_some()
                || self.pending_standby_snapshot.is_some()
                || self.local_max_recorded_pos > self.log_position
                || heartbeat_stalled;
            if matches!(
                self.state,
                ClusterStandbyState::SetupLog | ClusterStandbyState::Standby
            ) && operation_in_flight
                && self.ctx.backup_progress_timeout_ns > 0
                && cycle_start.saturating_sub(self.last_progress_ns)
                    >= self.ctx.backup_progress_timeout_ns
            {
                return Err(ClusterError::Timeout("progress has stalled".into()));
            }
            Ok(work)
        })();

        if let Err(err) = step_res {
            let msg = err.to_string();
            match err {
                ClusterError::AuthenticationRejected(_) | ClusterError::AgentTermination(_) => {
                    self.last_error = Some(msg.clone());
                    self.mark_file.error_log().record(-1, &msg);
                    self.counters.error_count.atomic().increment_ordered();
                    self.set_state(ClusterStandbyState::Closed);
                    return Err(aeron_common::AeronError::AgentTermination(msg));
                }
                _ => self.enter_cool_down(cycle_start, &msg),
            }
        }

        let elapsed = self.ctx.nano_clock.nano_time().saturating_sub(cycle_start);
        let max_c = self.counters.max_cycle_time.atomic();
        if elapsed > max_c.get() {
            max_c.set_ordered(elapsed);
        }
        if self.ctx.standby_cycle_threshold_ns > 0 && elapsed > self.ctx.standby_cycle_threshold_ns {
            self.counters.cycle_time_exceeded.atomic().increment_ordered();
        }
        Ok(work)
    }

    fn on_close(&mut self) {
        self.set_state(ClusterStandbyState::Closed);
        ToggleState::deactivate(&self.counters.control_toggle.atomic());
        self.pending_outbound.clear();
        self.pending_daisy_auth.clear();
        self.stop_local_replays();
        if self.replication_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replication(self.replication_id);
        }
        if let Some(mut p) = self.query_pub.take() {
            let _ = p.close();
        }
        self.pending_standby_snapshot = None;
        self.early_service_snapshot_acks.clear();
        self.pending_replay_restart = false;
        self.replay_image_seen = false;
        self.pending_join_log = None;
        self.deferred_replay_frames.clear();
        if let Some(mut p) = self.service_publication.take() {
            let _ = p.close();
        }
        if let Some(s) = self.cm_subscription.take() {
            let _ = s.close();
        }
        if let Some(s) = self.daisy_sub.take() {
            let _ = s.close();
        }
        self._recovery_state = None;
        if !self.sessions_closed {
            self.sessions_closed = true;
            self.handler.on_close_sessions();
        }
        self.mark_file.close();
    }

    fn role_name(&self) -> &str {
        "cluster-standby"
    }
}

/// Handle owning a running [`ClusterStandbyAgent`] thread.
pub struct ClusterStandby {
    _runner: AgentRunner,
}

impl ClusterStandby {
    pub fn launch(
        ctx: ClusterStandbyContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        let idle = (ctx.idle_strategy_factory)();
        let agent = ClusterStandbyAgent::start(ctx, handler)?;
        let runner = AgentRunner::start(
            agent,
            idle,
            Arc::new(|err| eprintln!("ClusterStandby error: {err}")),
        )?;
        Ok(Self { _runner: runner })
    }

    pub fn close(self) {
        drop(self._runner);
    }
}
