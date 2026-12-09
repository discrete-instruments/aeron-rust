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
use aeron_common::bitutil::{NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::{ChannelUri, IPC_CHANNEL};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::{IdleStrategy, YieldingIdleStrategy};
use aeron_common::error::OfferError;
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
    RequestServiceAck, RequestVote, SbeMessageHeader, ScheduleTimer, ServiceAck,
    ServiceTerminationPosition, SessionCloseEvent, SessionCloseRequest, SessionConnectRequest,
    SessionEvent, SessionKeepAlive, SessionMessageHeader, SessionOpenEvent, SnapshotMark,
    SnapshotMarker, StandbySnapshot, StandbySnapshotEntry, TerminationPosition, TimerEvent,
    TimerSnapshot, Vote, CLIENT_PROTOCOL_SEMANTIC_VERSION, CLUSTER_ACTION_FLAGS_DEFAULT,
    CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT, CLUSTER_SCHEMA_ID, CM_SNAPSHOT_STREAM_ID_DEFAULT,
    CM_SNAPSHOT_TYPE_ID, CONSENSUS_MODULE_SERVICE_ID, CONSENSUS_MODULE_STREAM_ID_DEFAULT,
    CONSENSUS_STREAM_ID_DEFAULT, INGRESS_STREAM_ID_DEFAULT, LOG_STREAM_ID_DEFAULT,
    REPLAY_STREAM_ID_DEFAULT, SBE_MESSAGE_HEADER_LENGTH, SERVICE_SESSION_ID_BASE,
    SERVICE_STREAM_ID_DEFAULT, SESSION_HEADER_LENGTH, TEMPLATE_ADMIN_REQUEST,
    TEMPLATE_APPEND_POSITION, TEMPLATE_BACKUP_QUERY, TEMPLATE_CANCEL_TIMER,
    TEMPLATE_CANVASS_POSITION, TEMPLATE_CHALLENGE_RESPONSE, TEMPLATE_CLOSE_SESSION,
    TEMPLATE_CLUSTER_ACTION_REQUEST, TEMPLATE_CLUSTER_MEMBERS_QUERY, TEMPLATE_CLUSTER_SESSION,
    TEMPLATE_COMMIT_POSITION, TEMPLATE_CONSENSUS_MODULE, TEMPLATE_HEARTBEAT_REQUEST,
    TEMPLATE_NEW_LEADERSHIP_TERM, TEMPLATE_REQUEST_VOTE, TEMPLATE_SCHEDULE_TIMER,
    TEMPLATE_SERVICE_ACK, TEMPLATE_SESSION_CLOSE_EVENT, TEMPLATE_SESSION_CLOSE_REQUEST,
    TEMPLATE_SESSION_CONNECT_REQUEST, TEMPLATE_SESSION_KEEP_ALIVE,
    TEMPLATE_SESSION_MESSAGE_HEADER, TEMPLATE_SESSION_OPEN_EVENT, TEMPLATE_SNAPSHOT_MARKER,
    TEMPLATE_STANDBY_SNAPSHOT, TEMPLATE_TERMINATION_POSITION, TEMPLATE_TIMER,
    TEMPLATE_TIMER_EVENT,
};
use crate::counters::{
    ClusterCounters, ClusterRole, ConsensusModuleState, ElectionState, RecoveryState, ToggleState,
};
use crate::election::{Election, ElectionHost};
use crate::error::{ClusterError, Result};
use crate::extension::{
    ClusterClientSessionInfo, ConsensusControlHandle, ConsensusControlState,
    ConsensusModuleControl, ConsensusModuleExtension, ConsensusModuleExtensionFactory,
    EXTENSION_PROPERTY_NAME,
};
use crate::member::{
    has_active_quorum_in_term, quorum_position_in_term, ClusterClock, ClusterMember,
    MicrosecondClusterClock, NanosecondClusterClock,
};
use crate::state_files::{ClusterMarkFile, NodeStateFile, RecordingLog, RecoveryPlan};
use crate::timer::{IndexedHeapTimerService, TimerService};

const FRAGMENT_LIMIT: usize = 50;
const HEARTBEAT_INTERVAL_NS: i64 = 100_000_000; // 100ms

#[inline]
fn is_ipc_channel(ch: &str) -> bool {
    ch.starts_with(IPC_CHANNEL)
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

struct PendingBackupResponse {
    reg: Option<AsyncRegistration<ExclusivePublication>>,
    pub_: Option<ExclusivePublication>,
    payload: Vec<u8>,
    deadline: Instant,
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
    let mut recording_log = RecordingLog::open(cluster_dir, false, 0)?;
    replicate_standby_snapshots_with_log(
        &mut recording_log,
        archive,
        service_count,
        replication_channel,
        src_response_channel,
    )
}

fn replicate_standby_snapshots_with_log(
    recording_log: &mut RecordingLog,
    archive: &mut AeronArchive,
    service_count: usize,
    replication_channel: &str,
    src_response_channel: &str,
) -> Result<usize> {
    let standby_snaps = recording_log.latest_standby_snapshots(service_count);
    let Some(standby_cm) = standby_snaps
        .iter()
        .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
    else {
        return Ok(0);
    };
    let local_cm = recording_log.get_latest_snapshot(CONSENSUS_MODULE_SERVICE_ID);
    if local_cm.is_some_and(|l| l.log_position >= standby_cm.log_position) {
        return Ok(0);
    }

    let mut replicated = 0usize;
    for entry in &standby_snaps {
        if entry.archive_endpoint.is_empty() {
            continue;
        }
        let mut src_ch = ChannelUri::parse("aeron:udp")?;
        src_ch.put(aeron_common::channel_uri::ENDPOINT_PARAM_NAME, &entry.archive_endpoint);
        let src_control_ch = src_ch.to_string();

        let mut params = ReplicationParams::new().live_destination("");
        if !replication_channel.is_empty() {
            params = params.replication_channel(replication_channel);
        }
        if !src_response_channel.is_empty() {
            params = params.src_response_channel(src_response_channel);
        }
        let rep_id = archive.replicate(
            entry.recording_id,
            CONTROL_STREAM_ID_DEFAULT,
            &src_control_ch,
            &params,
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut local_rec_id = NULL_RECORDING_ID;
        let mut done = false;
        while !done {
            for sig in archive.poll_for_recording_signals() {
                if local_rec_id == NULL_RECORDING_ID && sig.recording_id >= 0 {
                    local_rec_id = sig.recording_id;
                }
                if sig.signal == RecordingSignal::Stop && sig.recording_id == local_rec_id {
                    let _ = archive.stop_replication(rep_id);
                    done = true;
                    break;
                }
            }
            if done {
                break;
            }
            if local_rec_id != NULL_RECORDING_ID && Instant::now() >= deadline {
                let _ = archive.stop_replication(rep_id);
                break;
            }
            if local_rec_id == NULL_RECORDING_ID && Instant::now() >= deadline {
                let _ = archive.stop_replication(rep_id);
                return Err(ClusterError::Timeout(
                    "timed out replicating standby snapshot".into(),
                ));
            }
            if local_rec_id != NULL_RECORDING_ID {
                if let Ok(descs) = archive.list_recordings(local_rec_id, 1) {
                    if let Some(d) = descs.first() {
                        if d.stop_position != aeron_archive::NULL_POSITION {
                            let _ = archive.stop_replication(rep_id);
                            break;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(250));
        }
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
    Ok(replicated)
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
    pub snapshot_duration_threshold_ns: i64,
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
            snapshot_duration_threshold_ns: 1_000_000_000,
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

    pub fn snapshot_duration_threshold_ns(mut self, threshold_ns: i64) -> Self {
        self.snapshot_duration_threshold_ns = threshold_ns;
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
        if let Some(name) = store.get(EXTENSION_PROPERTY_NAME) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                self.consensus_module_extension_name = Some(trimmed.to_string());
            }
        }
    }

    pub fn conclude(&mut self) -> Result<()> {
        if let Some(ref name) = self.consensus_module_extension_name {
            if self.consensus_module_extension_factory.is_none() {
                return Err(ClusterError::Configuration(format!(
                    "no ConsensusModuleExtension factory registered for '{name}'"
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

    pending_snapshot: Option<PendingSnapshot>,
    pending_termination: Option<PendingTermination>,
    pending_standby_snapshots: Vec<PendingStandbySnapshot>,
    pending_backup_responses: VecDeque<PendingBackupResponse>,
    pending_service_messages: VecDeque<Vec<u8>>,
    initial_service_acks: Vec<bool>,

    extension: Option<Box<dyn ConsensusModuleExtension>>,
    control_handle: ConsensusControlHandle,
    slow_tick_deadline_ns: i64,
    ingress_controlled_builders: Prim2ObjectHashMap<i32, (Vec<u8>, i32)>,
    follower_controlled_builders: Prim2ObjectHashMap<i32, (Vec<u8>, i32)>,
    pending_egress_retry: VecDeque<(i64, Vec<u8>)>,
    pending_close_ids: Vec<i64>,
    cached_ingress_endpoints: String,
    quorum_buf: Vec<i64>,
    consensus_msgs: Vec<Vec<u8>>,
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
    role: &'a mut ClusterRole,
    services_ready: bool,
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
            if log.stop_position == term_base_log_position && log.stop_position > log.start_position
            {
                let term_length = log.term_buffer_length.max(64 * 1024) as usize;
                let bits = (term_length as u32).trailing_zeros();
                let term_count = (term_base_log_position >> bits) as i32;
                let term_id = log.initial_term_id.wrapping_add(term_count);
                let term_offset = (term_base_log_position as usize) & (term_length - 1);
                is_extended = true;
                let sep = if base_log_ch.contains('?') { "|" } else { "?" };
                format!(
                    "{base_log_ch}{sep}init-term-id={}|term-id={}|term-offset={}|term-length={}|mtu={}",
                    log.initial_term_id, term_id, term_offset, term_length, log.mtu_length.max(1408)
                )
            } else {
                base_log_ch.clone()
            }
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

        let mut fragments = HashMap::<i32, (Vec<u8>, i32)>::new();
        let mut timer_events: Vec<(i64, i64)> = Vec::new();
        let mut prev_frame_end_pos = start_position;
        let no_services = self.ctx.service_count <= 0;
        let mut replay_err: Option<ClusterError> = None;
        while image.position() < stop_position {
            let n = image.bounded_controlled_poll(
                |data, header| {
                    if replay_err.is_some() {
                        return ControlledAction::Break;
                    }
                    let flags = header.flags();
                    let sid = header.session_id();
                    let mut assembled_keep: Option<(usize, i32, Vec<u8>)> = None;
                    let is_frag = (flags & UNFRAGMENTED) != UNFRAGMENTED;
                    let payload: &[u8] = if !is_frag {
                        if let Some((buf, next_off)) = fragments.get_mut(&sid) {
                            buf.clear();
                            *next_off = -1;
                        }
                        data
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        let entry = fragments.entry(sid).or_insert_with(|| (Vec::new(), -1));
                        entry.0.clear();
                        entry.0.extend_from_slice(data);
                        entry.1 = header.next_term_offset();
                        return ControlledAction::Continue;
                    } else if let Some((buf, next_off)) = fragments.get_mut(&sid) {
                        if *next_off < 0 || header.term_offset() != *next_off {
                            buf.clear();
                            *next_off = -1;
                            return ControlledAction::Continue;
                        }
                        let prev_len = buf.len();
                        let prev_next_off = *next_off;
                        buf.extend_from_slice(data);
                        if (flags & END_FRAG_FLAG) != 0 {
                            *next_off = -1;
                            let owned = std::mem::take(buf);
                            fragments.remove(&sid);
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
                                        *self.next_session_id =
                                            (*self.next_session_id).max(ev.cluster_session_id + 1);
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
                                                response_publication: None,
                                            },
                                        );
                                        if let Some(ref mut ext) = *self.extension {
                                            if let Err(e) =
                                                ext.on_session_opened(ev.cluster_session_id)
                                            {
                                                replay_err = Some(e);
                                                action = ControlledAction::Break;
                                            }
                                        }
                                    }
                                }
                                TEMPLATE_SESSION_CLOSE_EVENT => {
                                    if let Ok(ev) = SessionCloseEvent::decode(payload) {
                                        if let Some(mut s) =
                                            self.sessions.remove(ev.cluster_session_id)
                                        {
                                            s.close_response();
                                        }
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
                            fragments.insert(sid, (owned, prev_next_off));
                        }
                    } else {
                        prev_frame_end_pos = header.position();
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
}

impl ConsensusModuleAgent {
    pub fn start(mut ctx: ConsensusModuleContext) -> Result<Self> {
        ctx.conclude()?;

        let client_ctx = ClientContext::new().set_aeron_dir(&ctx.aeron_dir);
        let aeron = Arc::new(Aeron::connect(client_ctx)?);
        let mut archive = AeronArchive::connect(ctx.archive_context())?;

        let members = ClusterMember::parse(&ctx.cluster_members)?;
        let election_members = ClusterMember::parse(&ctx.cluster_members)?;
        let self_ingress_ep = members
            .iter()
            .find(|m| m.id == ctx.member_id)
            .map(|m| m.ingress_endpoint.clone())
            .unwrap_or_default();
        let self_consensus_ep = members
            .iter()
            .find(|m| m.id == ctx.member_id)
            .map(|m| m.consensus_endpoint.clone())
            .unwrap_or_default();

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
            let _ = replicate_standby_snapshots_with_log(
                &mut recording_log,
                &mut archive,
                ctx.service_count.max(0) as usize,
                &ctx.replication_channel,
                &ctx.src_response_channel,
            );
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
        let extension = ctx.consensus_module_extension_factory.as_ref().map(|f| f());

        // Load ConsensusModule snapshot if present in RecoveryPlan.
        let mut snapshot_replay = if let Some(cm_snap) = recovery_plan
            .snapshots
            .iter()
            .find(|s| s.service_id == CONSENSUS_MODULE_SERVICE_ID)
        {
            Self::load_cm_snapshot(
                &ctx,
                &aeron,
                &mut archive,
                cm_snap.recording_id,
                &mut sessions,
                &mut timers,
                &mut next_session_id,
                &mut next_service_session_id,
                &mut log_service_session_id,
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
            term_base_log_position: 0,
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
            pending_snapshot: None,
            pending_termination: None,
            pending_standby_snapshots: Vec::new(),
            pending_backup_responses: VecDeque::new(),
            pending_service_messages: VecDeque::new(),
            initial_service_acks: vec![false; service_ack_len],
            extension,
            control_handle,
            slow_tick_deadline_ns: 0,
            ingress_controlled_builders: Prim2ObjectHashMap::new(),
            follower_controlled_builders: Prim2ObjectHashMap::new(),
            pending_egress_retry: VecDeque::new(),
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
        aeron: &Aeron,
        archive: &mut AeronArchive,
        recording_id: i64,
        sessions: &mut Prim2ObjectHashMap<i64, ConsensusSession>,
        timers: &mut IndexedHeapTimerService,
        next_session_id: &mut i64,
        next_service_session_id: &mut i64,
        log_service_session_id: &mut i64,
        has_extension: bool,
    ) -> Result<Option<(i64, Subscription, Arc<Image>)>> {
        let (replay_sid, sub) = archive.replay(
            recording_id,
            0,
            NULL_LENGTH,
            &ctx.replay_channel,
            ctx.replay_stream_id,
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let image = loop {
            if let Some(img) = sub.image_by_session_id(replay_sid as i32) {
                break img;
            }
            if Instant::now() >= deadline {
                let _ = archive.stop_replay(replay_sid);
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM snapshot replay".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        };

        let seen_end = std::cell::Cell::new(false);
        let mut assembler = ImageControlledFragmentAssembler::new(|data, _header| {
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id != CLUSTER_SCHEMA_ID {
                    return ControlledAction::Continue;
                }
                match sh.template_id {
                    TEMPLATE_SNAPSHOT_MARKER => {
                        if let Ok(m) = SnapshotMarker::decode(data) {
                            if m.mark == SnapshotMark::End {
                                seen_end.set(true);
                                return ControlledAction::Break;
                            }
                        }
                    }
                    TEMPLATE_CONSENSUS_MODULE => {
                        if let Ok(cm) = ConsensusModuleSnapshot::decode(data) {
                            *next_session_id = cm.next_session_id.max(1);
                            if cm.next_service_session_id < 0 {
                                *next_service_session_id = cm.next_service_session_id;
                            }
                            if cm.log_service_session_id < 0 {
                                *log_service_session_id = cm.log_service_session_id;
                            }
                        }
                    }
                    TEMPLATE_CLUSTER_SESSION => {
                        if let Ok(s) = ClusterSessionSnapshot::decode(data) {
                            *next_session_id = (*next_session_id).max(s.cluster_session_id + 1);
                            sessions.put(
                                s.cluster_session_id,
                                ConsensusSession {
                                    id: s.cluster_session_id,
                                    correlation_id: s.correlation_id,
                                    response_stream_id: s.response_stream_id,
                                    response_channel: s.response_channel,
                                    encoded_principal: Vec::new(),
                                    challenge_token: None,
                                    is_open: true,
                                    open_committed: true,
                                    open_log_position: s.opened_log_position,
                                    time_of_last_activity_ns: ctx.nano_clock.nano_time(),
                                    response_publication: None,
                                },
                            );
                        }
                    }
                    TEMPLATE_TIMER => {
                        if let Ok(t) = TimerSnapshot::decode(data) {
                            timers.schedule_timer(t.correlation_id, t.deadline);
                        }
                    }
                    _ => {}
                }
            }
            ControlledAction::Continue
        });
        while !seen_end.get() {
            let n = image.controlled_poll(|data, header| assembler.on_fragment(data, header), 1);
            if n == 0 {
                if image.is_end_of_stream() || image.is_closed() {
                    break;
                }
                if Instant::now() >= deadline {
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
        let _ = aeron;
        if has_extension {
            Ok(Some((replay_sid, sub, image)))
        } else {
            let _ = archive.stop_replay(replay_sid);
            let _ = sub.close();
            Ok(None)
        }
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
            let _ = self.archive.ping();
            if self.election.is_none() {
                let _ = self.archive.poll_for_recording_signals();
            }
        }

        let mut work = 0usize;
        match self.do_work_step(now_ns, &mut work) {
            Ok(()) => Ok(work),
            Err(ClusterError::AgentTermination(reason)) => {
                eprintln!("[ConsensusModule] AgentTermination: {reason}");
                self.terminated = true;
                Ok(work)
            }
            Err(e) => Err(e),
        }
    }

    fn do_work_step(&mut self, now_ns: i64, work: &mut usize) -> Result<()> {
        self.refresh_control_handle(now_ns);
        *work += self.drain_control_handle()?;
        *work += self.drain_pending_backup_responses();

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

    fn authenticate_and_authorise(&self, template_id: u16, encoded_credentials: &[u8]) -> bool {
        let now_ms = self.ctx.epoch_clock.time();
        match self
            .ctx
            .authenticator
            .on_connect_request(0, encoded_credentials, now_ms)
        {
            AuthOutcome::Authenticated(principal) => self.ctx.authorisation_service.is_authorised(
                CLUSTER_SCHEMA_ID as i32,
                template_id,
                &principal,
            ),
            AuthOutcome::Challenge(_) | AuthOutcome::Rejected => false,
        }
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
        let latest_ack = self.latest_quorum_ack_ns(now_ns);
        self.control_handle.update_quorum_state(
            is_leader,
            self.leadership_term_id,
            self.commit_position,
            self.ctx.epoch_clock.time(),
            latest_ack,
        );
    }

    fn drain_control_handle(&mut self) -> Result<usize> {
        if self.pending_egress_retry.is_empty() && !self.control_handle.has_pending() {
            return Ok(0);
        }
        let mut work = 0usize;
        self.control_handle
            .drain_pending_egress_into(&mut self.pending_egress_retry);
        while let Some((sid, frame)) = self.pending_egress_retry.pop_front() {
            let Some(sess) = self.sessions.get_mut(sid) else {
                continue;
            };
            let _ = sess.connect_response(&self.aeron);
            if let Some(pub_) = sess.response_publication.as_mut() {
                match pub_.offer(&frame) {
                    Ok(_) => work += 1,
                    Err(OfferError::BackPressured)
                    | Err(OfferError::AdminAction)
                    | Err(OfferError::NotConnected) => {
                        self.pending_egress_retry.push_front((sid, frame));
                        break;
                    }
                    Err(_) => {}
                }
            } else {
                self.pending_egress_retry.push_front((sid, frame));
                break;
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
                role: &mut self.role,
                services_ready,
            };
            election.do_work(
                now_ns,
                &mut host,
                &self.consensus_subscription,
                &mut self.consensus_assembler,
            )?
        };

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
            self.ingress_controlled_builders.clear();
            self.follower_controlled_builders.clear();
            self.role = out.role;
            self.leadership_term_id = out.leadership_term_id;
            self.term_base_log_position = out.term_base_log_position;
            self.appended_position = out.appended_position;
            self.durable_append_position = out.appended_position.max(0);
            self.commit_position = out.committed_position;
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
        if self.commit_position > self.last_persisted_commit_position
            && self
                .recording_log
                .commit_log_position(self.leadership_term_id, self.commit_position)
                .is_ok()
        {
            self.last_persisted_commit_position = self.commit_position;
        }
        self.ingress_controlled_builders.clear();
        self.follower_controlled_builders.clear();
        self.pending_egress_retry.clear();
        self.pending_service_messages.clear();
        self.pending_snapshot = None;
        self.pending_termination = None;
        self.shutdown_after_snapshot = false;
        self.pending_open_sessions = 0;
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
        let applied_pos = if self.role == ClusterRole::Follower {
            self.follower_subscription
                .as_ref()
                .and_then(|s| s.image_by_session_id(self.log_session_id))
                .map(|img| img.position().min(self.commit_position))
                .unwrap_or_else(|| self.durable_append_position.min(self.commit_position))
        } else {
            self.durable_append_position.min(self.commit_position)
        };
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
        for s in self.sessions.values_mut() {
            s.close_response();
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
        let n = self.consensus_assembler.poll(
            &self.consensus_subscription,
            FRAGMENT_LIMIT,
            |data, _| {
                let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
                buf.clear();
                buf.extend_from_slice(data);
                msgs.push(buf);
            },
        );
        if msgs.is_empty() {
            self.consensus_msgs = msgs;
            return Ok(n);
        }

        let mut start_election = false;
        for data in &msgs {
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
                        {
                            start_election = true;
                            break;
                        }
                    }
                }
                TEMPLATE_BACKUP_QUERY => {
                    if let Ok(msg) = BackupQuery::decode(data) {
                        self.handle_backup_query(&msg);
                    }
                }
                TEMPLATE_HEARTBEAT_REQUEST => {
                    if let Ok(msg) = HeartbeatRequest::decode(data) {
                        self.send_heartbeat_response(&msg);
                    }
                }
                TEMPLATE_STANDBY_SNAPSHOT => {
                    if let Ok(msg) = StandbySnapshot::decode(data) {
                        self.on_standby_snapshot_notification(msg, now_ns);
                    }
                }
                _ => {}
            }
        }
        for mut b in msgs.drain(..) {
            b.clear();
            self.consensus_pool.push(b);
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
        let n = self.consensus_assembler.poll(
            &self.consensus_subscription,
            FRAGMENT_LIMIT,
            |data, _| {
                let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
                buf.clear();
                buf.extend_from_slice(data);
                msgs.push(buf);
            },
        );
        if msgs.is_empty() {
            self.consensus_msgs = msgs;
            return Ok(n);
        }

        let mut start_election = false;
        let mut term_pos: Option<i64> = None;
        for data in &msgs {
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
                TEMPLATE_BACKUP_QUERY => {
                    if let Ok(msg) = BackupQuery::decode(data) {
                        self.handle_backup_query(&msg);
                    }
                }
                TEMPLATE_HEARTBEAT_REQUEST => {
                    if let Ok(msg) = HeartbeatRequest::decode(data) {
                        self.send_heartbeat_response(&msg);
                    }
                }
                TEMPLATE_STANDBY_SNAPSHOT => {
                    if let Ok(msg) = StandbySnapshot::decode(data) {
                        self.on_standby_snapshot_notification(msg, now_ns);
                    }
                }
                _ => {}
            }
        }
        for mut b in msgs.drain(..) {
            b.clear();
            self.consensus_pool.push(b);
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
        let current_pos = image.position();
        let mut total_polled = 0usize;
        let mut ext_err: Option<ClusterError> = None;
        let mut rounds = 0usize;

        while current_pos < limit_pos && total_polled < FRAGMENT_LIMIT && rounds < 8 {
            rounds += 1;
            let remaining = FRAGMENT_LIMIT - total_polled;
            let mut ext_opt = self.extension.take();
            let mut builtin_msgs: Vec<(Vec<u8>, i64)> = Vec::new();
            let mut saw_ext = false;
            let mut saw_switch = false;
            let mut aborted_or_broken = false;
            let builders = &mut self.follower_controlled_builders;
            let polled = image.bounded_controlled_poll(
                |data, header| {
                    if ext_err.is_some() || saw_switch {
                        return ControlledAction::Abort;
                    }
                    let flags = header.flags();
                    let sid = header.session_id();
                    let is_frag = (flags & UNFRAGMENTED) != UNFRAGMENTED;
                    let mut prev_len_on_end: Option<(usize, i32)> = None;
                    let payload: &[u8] = if !is_frag {
                        if let Some((buf, next_off)) = builders.get_mut(sid) {
                            buf.clear();
                            *next_off = -1;
                        }
                        data
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        if !builders.contains_key(sid) {
                            builders.put(sid, (Vec::new(), -1));
                        }
                        let (buf, next_off) = builders.get_mut(sid).expect("inserted");
                        buf.clear();
                        buf.extend_from_slice(data);
                        *next_off = header.next_term_offset();
                        return ControlledAction::Continue;
                    } else if let Some((buf, next_off)) = builders.get_mut(sid) {
                        if *next_off < 0 || header.term_offset() != *next_off {
                            buf.clear();
                            *next_off = -1;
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
                                builtin_msgs.push((payload.to_vec(), header.position()));
                            }
                        } else if !builtin_msgs.is_empty() {
                            saw_switch = true;
                            action = ControlledAction::Abort;
                        } else if let Some(ref mut ext) = ext_opt {
                            saw_ext = true;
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
                        if let Some((buf, next_off)) = builders.get_mut(sid) {
                            if action == ControlledAction::Abort {
                                buf.truncate(prev_len);
                                *next_off = prev_next_off;
                            } else {
                                buf.clear();
                                *next_off = -1;
                            }
                        }
                    }
                    action
                },
                limit_pos,
                remaining,
            );
            total_polled += polled;

            let mut opened_sessions: Vec<i64> = Vec::new();
            let mut closed_sessions: Vec<(i64, CloseReason)> = Vec::new();
            for (data, pos) in builtin_msgs {
                if let Ok(sh) = SbeMessageHeader::decode(&data) {
                    match sh.template_id {
                        TEMPLATE_SESSION_OPEN_EVENT => {
                            if let Ok(ev) = SessionOpenEvent::decode(&data) {
                                self.next_session_id =
                                    self.next_session_id.max(ev.cluster_session_id + 1);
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
                                        response_publication: None,
                                    },
                                );
                                opened_sessions.push(ev.cluster_session_id);
                            }
                        }
                        TEMPLATE_SESSION_CLOSE_EVENT => {
                            if let Ok(ev) = SessionCloseEvent::decode(&data) {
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
                        if let Err(e) = ext.on_session_opened(sid) {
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
            let mut builtin_msgs: Vec<Vec<u8>> = Vec::new();
            let mut saw_switch = false;
            let mut aborted_or_broken = false;

            let mut ext_opt = self.extension.take();
            let builders = &mut self.ingress_controlled_builders;
            let n = sub.controlled_poll(
                |data, header| {
                    if ext_err.is_some() || saw_switch {
                        return ControlledAction::Abort;
                    }
                    let flags = header.flags();
                    let sid = header.session_id();
                    let mut prev_len_on_end: Option<(usize, i32)> = None;
                    let is_frag = (flags & UNFRAGMENTED) != UNFRAGMENTED;
                    let payload: &[u8] = if !is_frag {
                        if let Some((buf, next_off)) = builders.get_mut(sid) {
                            buf.clear();
                            *next_off = -1;
                        }
                        data
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        if !builders.contains_key(sid) {
                            builders.put(sid, (Vec::new(), -1));
                        }
                        let (buf, next_off) = builders.get_mut(sid).expect("inserted");
                        buf.clear();
                        buf.extend_from_slice(data);
                        *next_off = header.next_term_offset();
                        return ControlledAction::Continue;
                    } else if let Some((buf, next_off)) = builders.get_mut(sid) {
                        if *next_off < 0 || header.term_offset() != *next_off {
                            buf.clear();
                            *next_off = -1;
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
                            builtin_msgs.push(payload.to_vec());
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
                            eprintln!(
                                "[ConsensusModule] expected schemaId={CLUSTER_SCHEMA_ID}, actual={}",
                                sh.schema_id
                            );
                        }
                    }

                    if let Some((prev_len, prev_next_off)) = prev_len_on_end {
                        if let Some((buf, next_off)) = builders.get_mut(sid) {
                            if action == ControlledAction::Abort {
                                buf.truncate(prev_len);
                                *next_off = prev_next_off;
                            } else {
                                buf.clear();
                                *next_off = -1;
                            }
                        }
                    }
                    action
                },
                remaining,
            );
            self.extension = ext_opt;
            total_polled += n;

            for data in builtin_msgs {
                if let Err(e) = self.handle_builtin_ingress(data, now_ns) {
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

    fn handle_builtin_ingress(&mut self, data: Vec<u8>, now_ns: i64) -> Result<()> {
        let Ok(sh) = SbeMessageHeader::decode(&data) else {
            return Ok(());
        };
        if sh.schema_id != CLUSTER_SCHEMA_ID {
            return Ok(());
        }
        match sh.template_id {
            TEMPLATE_SESSION_CONNECT_REQUEST => {
                if let Ok(req) = SessionConnectRequest::decode(&data) {
                    self.handle_connect_request(req, now_ns)?;
                }
            }
            TEMPLATE_CHALLENGE_RESPONSE => {
                if let Ok(resp) = ChallengeResponse::decode(&data) {
                    self.handle_challenge_response(resp, now_ns)?;
                }
            }
            TEMPLATE_SESSION_KEEP_ALIVE => {
                if let Ok(ka) = SessionKeepAlive::decode(&data) {
                    if let Some(sess) = self.sessions.get_mut(ka.cluster_session_id) {
                        sess.time_of_last_activity_ns = now_ns;
                    }
                }
            }
            TEMPLATE_SESSION_CLOSE_REQUEST => {
                if let Ok(req) = SessionCloseRequest::decode(&data) {
                    self.close_session_in_log(req.cluster_session_id, CloseReason::ClientAction)?;
                }
            }
            TEMPLATE_SESSION_MESSAGE_HEADER => {
                if data.len() >= SESSION_HEADER_LENGTH {
                    if let Ok(hdr) = SessionMessageHeader::decode(&data) {
                        let is_valid = self
                            .sessions
                            .get(hdr.cluster_session_id)
                            .map(|s| s.is_open)
                            .unwrap_or(false);
                        if is_valid {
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
                                    &data[SESSION_HEADER_LENGTH..],
                                )?;
                                self.appended_position = self.appended_position.max(pos);
                            }
                        }
                    }
                }
            }
            TEMPLATE_ADMIN_REQUEST => {
                if let Ok(req) = AdminRequest::decode(&data) {
                    self.handle_admin_request(req)?;
                }
            }
            TEMPLATE_CLUSTER_MEMBERS_QUERY => {
                if let Ok(q) = ClusterMembersQuery::decode(&data) {
                    self.send_cluster_members_response(&q);
                }
            }
            TEMPLATE_BACKUP_QUERY => {
                if let Ok(q) = BackupQuery::decode(&data) {
                    self.handle_backup_query(&q);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn poll_ingress_as_follower(&mut self, _now_ns: i64) -> Result<usize> {
        let Some(sub) = self.ingress_subscription.as_ref() else {
            return Ok(0);
        };
        let mut packets = std::mem::take(&mut self.consensus_msgs);
        let pool = &mut self.consensus_pool;
        let n = self.ingress_assembler.poll(sub, FRAGMENT_LIMIT, |data, _| {
            let mut buf = pool.pop().unwrap_or_else(|| Vec::with_capacity(data.len().max(128)));
            buf.clear();
            buf.extend_from_slice(data);
            packets.push(buf);
        });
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

        for data in &packets {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_SESSION_CONNECT_REQUEST => {
                    if let Ok(req) = SessionConnectRequest::decode(data) {
                        self.send_redirect_event(
                            req.correlation_id,
                            req.response_stream_id,
                            &req.response_channel,
                            &leader_ep,
                        );
                    }
                }
                TEMPLATE_BACKUP_QUERY => {
                    if let Ok(q) = BackupQuery::decode(data) {
                        self.handle_backup_query(&q);
                    }
                }
                TEMPLATE_CLUSTER_MEMBERS_QUERY => {
                    if let Ok(q) = ClusterMembersQuery::decode(data) {
                        self.send_cluster_members_response(&q);
                    }
                }
                _ => {}
            }
        }
        for mut b in packets.drain(..) {
            b.clear();
            self.consensus_pool.push(b);
        }
        self.consensus_msgs = packets;
        Ok(n)
    }

    fn handle_connect_request(&mut self, req: SessionConnectRequest, now_ns: i64) -> Result<()> {
        let session_id = self.next_session_id;
        self.next_session_id += 1;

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
                    response_publication: None,
                };
                sess.connect_response(&self.aeron)?;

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
                    response_publication: None,
                };
                sess.connect_response(&self.aeron)?;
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

    fn handle_challenge_response(&mut self, resp: ChallengeResponse, now_ns: i64) -> Result<()> {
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

    fn handle_admin_request(&mut self, req: AdminRequest) -> Result<()> {
        if self.role != ClusterRole::Leader || req.leadership_term_id != self.leadership_term_id {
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

    fn try_offer_service_message(&mut self, payload: &[u8]) -> Option<i64> {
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
        self.appended_position = self.appended_position.max(pos);
        Some(pos)
    }

    fn poll_service_messages(&mut self, _now_ns: i64) -> Result<usize> {
        let mut queued_work = 0usize;
        if self.role == ClusterRole::Leader {
            while let Some(payload) = self.pending_service_messages.pop_front() {
                if self.try_offer_service_message(&payload).is_some() {
                    queued_work += 1;
                } else {
                    self.pending_service_messages.push_front(payload);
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
                TEMPLATE_SESSION_MESSAGE_HEADER
                    if self.role == ClusterRole::Leader
                        && data.len() >= SESSION_HEADER_LENGTH
                        && SessionMessageHeader::decode(&data).is_ok() =>
                {
                    let payload = &data[SESSION_HEADER_LENGTH..];
                    if !self.pending_service_messages.is_empty()
                        || self.try_offer_service_message(payload).is_none()
                    {
                        self.pending_service_messages.push_back(payload.to_vec());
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
            let mut newly_opened = Vec::new();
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
                            newly_opened.push(sess.id);
                            work += 1;
                        }
                    }
                }
            }
            if !newly_opened.is_empty() {
                newly_opened.sort_unstable();
                if let Some(mut ext) = self.extension.take() {
                    let mut res = Ok(());
                    for sid in newly_opened {
                        if let Err(e) = ext.on_session_opened(sid) {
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

    fn check_pending_snapshot(&mut self, _now_ns: i64) -> Result<usize> {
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

        let start_ns = self.ctx.nano_clock.nano_time();
        let snap = self.pending_snapshot.take().unwrap();
        let cm_rec_id = self.write_cm_snapshot(&snap)?;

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

    fn on_standby_snapshot_notification(&mut self, msg: StandbySnapshot, now_ns: i64) {
        if !self.ctx.accept_standby_snapshots || msg.snapshots.is_empty() {
            return;
        }
        if !self.authenticate_and_authorise(TEMPLATE_STANDBY_SNAPSHOT, &msg.encoded_credentials) {
            return;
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
                    if !e.archive_endpoint.is_empty() {
                        self.recording_log.append_standby_snapshot(
                            e.recording_id,
                            e.leadership_term_id,
                            e.term_base_log_position,
                            e.log_position,
                            e.timestamp,
                            e.service_id,
                            &e.archive_endpoint,
                        )?;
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
        let mut pub_ = self
            .aeron
            .add_exclusive_publication(&self.ctx.snapshot_channel, self.ctx.snapshot_stream_id)?;
        let rec_ch = ChannelUri::add_session_id(&self.ctx.snapshot_channel, pub_.session_id())?;
        self.archive.start_recording2(
            &rec_ch,
            self.ctx.snapshot_stream_id,
            SourceLocation::Local,
            true,
        )?;

        let counters = self.aeron.counters_reader();
        let archive_id = self.archive.archive_id();
        let rec_deadline = Instant::now() + Duration::from_secs(10);
        let cid = loop {
            let id = RecordingPos::find_counter_id_by_session(&counters, pub_.session_id(), archive_id);
            if id != NULL_COUNTER_ID {
                break id;
            }
            if let Ok(Some(err_msg)) = self.archive.check_for_error_response() {
                return Err(ClusterError::Archive(aeron_archive::ArchiveError::Protocol {
                    code: aeron_archive::ArchiveErrorCode::Generic,
                    correlation_id: -1,
                    relevant_id: -1,
                    message: err_msg.error_message,
                }));
            }
            if self.aeron.is_closed() || Instant::now() >= rec_deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM snapshot recording position counter".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        };
        let recording_id = RecordingPos::get_recording_id(&counters, cid);

        let mut buf = Vec::with_capacity(256);
        SnapshotMarker {
            type_id: CM_SNAPSHOT_TYPE_ID,
            log_position: snap.log_position,
            leadership_term_id: snap.leadership_term_id,
            index: 0,
            time_unit: self.ctx.time_unit,
            mark: SnapshotMark::Begin,
            app_version: self.ctx.app_version,
            term_base_log_position: snap.term_base_log_position,
        }
        .encode(&mut buf);
        Self::offer_log_blocking(&mut pub_, &buf)?;

        buf.clear();
        ConsensusModuleSnapshot {
            next_session_id: self.next_session_id,
            next_service_session_id: self.next_service_session_id,
            log_service_session_id: self.log_service_session_id,
            pending_message_capacity: 0,
        }
        .encode(&mut buf);
        Self::offer_log_blocking(&mut pub_, &buf)?;

        let mut open_sessions: Vec<&ConsensusSession> =
            self.sessions.values().filter(|s| s.is_open).collect();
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
            Self::offer_log_blocking(&mut pub_, &buf)?;
        }

        let mut timer_err = None;
        self.timers.for_each_timer(|correlation_id, deadline| {
            if timer_err.is_some() {
                return;
            }
            buf.clear();
            TimerSnapshot {
                correlation_id,
                deadline,
            }
            .encode(&mut buf);
            if let Err(e) = Self::offer_log_blocking(&mut pub_, &buf) {
                timer_err = Some(e);
            }
        });
        if let Some(e) = timer_err {
            return Err(e);
        }

        buf.clear();
        SnapshotMarker {
            type_id: CM_SNAPSHOT_TYPE_ID,
            log_position: snap.log_position,
            leadership_term_id: snap.leadership_term_id,
            index: 0,
            time_unit: self.ctx.time_unit,
            mark: SnapshotMark::End,
            app_version: self.ctx.app_version,
            term_base_log_position: snap.term_base_log_position,
        }
        .encode(&mut buf);
        let mut end_pos = Self::offer_log_blocking(&mut pub_, &buf)?;
        if let Some(mut ext) = self.extension.take() {
            let res = ext.on_take_snapshot(&mut pub_);
            self.extension = Some(ext);
            res?;
            end_pos = end_pos.max(pub_.position());
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while counters.get_counter_value(cid).unwrap_or(0) < end_pos {
            if Instant::now() >= deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for CM snapshot recording completion".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }

        let _ = pub_.close();
        Ok(recording_id)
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
        for s in self.sessions.values() {
            if s.is_open && now_ns - s.time_of_last_activity_ns > self.ctx.session_timeout_ns {
                expired.push(s.id);
            }
        }
        if expired.is_empty() {
            return Ok(0);
        }
        expired.sort_unstable();
        let count = expired.len();
        for sid in expired {
            self.close_session_in_log(sid, CloseReason::Timeout)?;
        }
        Ok(count)
    }

    fn close_session_in_log(&mut self, session_id: i64, reason: CloseReason) -> Result<()> {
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

    fn handle_backup_query(&mut self, q: &BackupQuery) {
        if !self.authenticate_and_authorise(TEMPLATE_BACKUP_QUERY, &q.encoded_credentials) {
            if !q.response_channel.is_empty() {
                self.send_single_session_event(
                    NULL_VALUE_I64,
                    q.correlation_id,
                    q.response_stream_id,
                    &q.response_channel,
                    EventCode::AuthenticationRejected,
                    "authentication rejected",
                );
            }
            return;
        }
        let last_term = self.recording_log.find_last_term().cloned();
        let log_rec = self.log_recording_id;
        let snapshots: Vec<BackupSnapshotEntry> = self
            .recording_log
            .entries()
            .iter()
            .filter(|e| e.is_valid && e.entry_type == crate::state_files::ENTRY_TYPE_SNAPSHOT)
            .map(|e| BackupSnapshotEntry {
                recording_id: e.recording_id,
                leadership_term_id: e.leadership_term_id,
                term_base_log_position: e.term_base_log_position,
                log_position: e.log_position,
                timestamp: e.timestamp,
                service_id: e.service_id,
            })
            .collect();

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

        if self.pending_backup_responses.len() >= MAX_PENDING_BACKUP_RESPONSES {
            if let Some(mut evicted) = self.pending_backup_responses.pop_front() {
                if let Some(mut pub_) = evicted.pub_.take() {
                    let _ = pub_.close();
                }
            }
        }
        if let Ok(reg) = self
            .aeron
            .async_add_exclusive_publication(&q.response_channel, q.response_stream_id)
        {
            self.pending_backup_responses.push_back(PendingBackupResponse {
                reg: Some(reg),
                pub_: None,
                payload: self.encode_buf.clone(),
                deadline: Instant::now() + Duration::from_secs(2),
            });
        }
    }

    fn drain_pending_backup_responses(&mut self) -> usize {
        if self.pending_backup_responses.is_empty() {
            return 0;
        }
        let mut work = 0usize;
        let now = Instant::now();
        let count = self.pending_backup_responses.len();
        for _ in 0..count {
            let Some(mut item) = self.pending_backup_responses.pop_front() else {
                break;
            };
            if now >= item.deadline {
                if let Some(mut pub_) = item.pub_.take() {
                    let _ = pub_.close();
                }
                continue;
            }
            if item.pub_.is_none() {
                if let Some(reg) = item.reg.take() {
                    match reg.poll() {
                        Ok(Some(pub_)) => {
                            item.pub_ = Some(pub_);
                            work += 1;
                        }
                        Ok(None) => {
                            item.reg = Some(reg);
                            self.pending_backup_responses.push_back(item);
                            continue;
                        }
                        Err(_) => continue,
                    }
                }
            }
            if let Some(pub_) = item.pub_.as_mut() {
                match pub_.offer(&item.payload) {
                    Ok(_) => {
                        work += 1;
                        if let Some(mut p) = item.pub_.take() {
                            let _ = p.close();
                        }
                    }
                    Err(OfferError::BackPressured)
                    | Err(OfferError::AdminAction)
                    | Err(OfferError::NotConnected) => {
                        self.pending_backup_responses.push_back(item);
                    }
                    Err(_) => {
                        if let Some(mut p) = item.pub_.take() {
                            let _ = p.close();
                        }
                    }
                }
            }
        }
        work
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

    fn send_heartbeat_response(&mut self, req: &HeartbeatRequest) {
        if !self.authenticate_and_authorise(TEMPLATE_HEARTBEAT_REQUEST, &req.encoded_credentials) {
            return;
        }
        if req.response_channel.is_empty() || req.response_stream_id == 0 {
            return;
        }
        self.encode_buf.clear();
        HeartbeatResponse {
            correlation_id: req.correlation_id,
        }
        .encode(&mut self.encode_buf);
        if let Ok(mut pub_) = self
            .aeron
            .add_exclusive_publication(&req.response_channel, req.response_stream_id)
        {
            let deadline = Instant::now() + Duration::from_millis(250);
            while !pub_.is_connected() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_micros(200));
            }
            let _ = pub_.offer(&self.encode_buf);
            let _ = pub_.close();
        }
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

        if let Ok(mut pub_) = self
            .aeron
            .add_exclusive_publication(response_channel, response_stream_id)
        {
            let deadline = Instant::now() + Duration::from_millis(250);
            while !pub_.is_connected() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_micros(200));
            }
            let _ = pub_.offer(&self.encode_buf);
            let _ = pub_.close();
        }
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
        while let Some(mut item) = self.pending_backup_responses.pop_front() {
            if let Some(mut pub_) = item.pub_.take() {
                let _ = pub_.close();
            }
        }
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
        for s in self.sessions.values_mut() {
            s.close_response();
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
}

/// ConsensusModule host running [`ConsensusModuleAgent`].
pub struct ConsensusModule {
    ctx: ConsensusModuleContext,
    agent: Option<ConsensusModuleAgent>,
    stop_flag: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ConsensusModule {
    pub fn launch(ctx: ConsensusModuleContext) -> Result<Self> {
        let mut agent = ConsensusModuleAgent::start(ctx.clone())?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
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
            })?;

        Ok(Self {
            ctx,
            agent: None,
            stop_flag,
            handle: Some(handle),
        })
    }

    pub fn launch_invoked(ctx: ConsensusModuleContext) -> Result<Self> {
        let agent = ConsensusModuleAgent::start(ctx.clone())?;
        Ok(Self {
            ctx,
            agent: Some(agent),
            stop_flag: Arc::new(AtomicBool::new(false)),
            handle: None,
        })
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
