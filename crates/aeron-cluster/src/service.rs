use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use agrona::collections::Prim2ObjectHashMap;

use aeron_archive::codecs::LOCAL_CONTROL_STREAM_ID_DEFAULT;
use aeron_archive::{AeronArchive, AeronArchiveContext, RecordingPos, SourceLocation, NULL_COUNTER_ID};
use aeron_client::{
    Aeron, Context as ClientContext, ExclusivePublication, Image, ImageControlledFragmentAssembler,
    Subscription,
};
use aeron_common::bitutil::{NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::{ChannelUri, IPC_CHANNEL};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::{AtomicCounter, IdleStrategy, YieldingIdleStrategy};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::logbuffer::{ControlledAction, Header};

use crate::codecs::{
    CancelTimer, ClientSessionSnapshot, CloseReason, CloseSession, ClusterAction,
    ClusterActionRequest, ClusterComponentType, ClusterTimeUnit, EventCode, JoinLog,
    MembershipChangeEvent, NewLeadershipTermEvent, RequestServiceAck, SbeMessageHeader,
    ScheduleTimer, ServiceAck, ServiceTerminationPosition, SessionCloseEvent,
    SessionMessageHeader, SessionOpenEvent, SnapshotMark, SnapshotMarker, TimerEvent,
    CLUSTER_SCHEMA_ID, CONSENSUS_MODULE_STREAM_ID_DEFAULT, SERVICE_SNAPSHOT_STREAM_ID_DEFAULT,
    SERVICE_SNAPSHOT_TYPE_ID, SERVICE_STREAM_ID_DEFAULT, TEMPLATE_CLIENT_SESSION,
    TEMPLATE_CLUSTER_ACTION_REQUEST, TEMPLATE_JOIN_LOG, TEMPLATE_MEMBERSHIP_CHANGE_EVENT,
    TEMPLATE_NEW_LEADERSHIP_TERM_EVENT, TEMPLATE_REQUEST_SERVICE_ACK,
    TEMPLATE_SERVICE_TERMINATION_POSITION, TEMPLATE_SESSION_CLOSE_EVENT,
    TEMPLATE_SESSION_MESSAGE_HEADER, TEMPLATE_SESSION_OPEN_EVENT, TEMPLATE_SNAPSHOT_MARKER,
    TEMPLATE_TIMER_EVENT,
};
use crate::counters::{find_cluster_counter_id, ClusterRole, RecoveryState, ServiceCounters};
use crate::error::{ClusterError, Result};
use crate::state_files::ClusterMarkFile;

const FRAGMENT_LIMIT: usize = 50;
const MOCKED_OFFER_POSITION: i64 = 1;
const CONTROL_RESPONSE_BASE_STREAM_ID: i32 = 21;

/// Client session handle exposed to [`ClusteredService`] callbacks.
pub struct ClientSession {
    id: i64,
    response_stream_id: i32,
    response_channel: String,
    encoded_principal: Vec<u8>,
    response_publication: Option<ExclusivePublication>,
    is_closing: bool,
}

impl ClientSession {
    pub fn new(
        id: i64,
        response_stream_id: i32,
        response_channel: String,
        encoded_principal: Vec<u8>,
    ) -> Self {
        Self {
            id,
            response_stream_id,
            response_channel,
            encoded_principal,
            response_publication: None,
            is_closing: false,
        }
    }

    #[inline]
    pub fn id(&self) -> i64 {
        self.id
    }

    #[inline]
    pub fn response_stream_id(&self) -> i32 {
        self.response_stream_id
    }

    #[inline]
    pub fn response_channel(&self) -> &str {
        &self.response_channel
    }

    #[inline]
    pub fn encoded_principal(&self) -> &[u8] {
        &self.encoded_principal
    }

    #[inline]
    pub fn is_closing(&self) -> bool {
        self.is_closing
    }

    pub fn mark_closing(&mut self) {
        self.is_closing = true;
    }

    pub fn is_connected(&self) -> bool {
        self.response_publication
            .as_ref()
            .map(|p| p.is_connected())
            .unwrap_or(false)
    }

    pub(crate) fn connect(&mut self, aeron: &Aeron) -> Result<()> {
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

    pub(crate) fn disconnect(&mut self) {
        if let Some(mut pub_) = self.response_publication.take() {
            let _ = pub_.close();
        }
    }

    /// Sends an egress message back to the client session, prepending the 32-byte
    /// [`SessionMessageHeader`] in a zero-copy vectored write.
    ///
    /// Returns [`MOCKED_OFFER_POSITION`] when called on followers or during recovery replay.
    pub fn offer(
        &mut self,
        leadership_term_id: i64,
        timestamp: i64,
        payload: &[u8],
    ) -> std::result::Result<i64, OfferError> {
        let Some(pub_) = self.response_publication.as_mut() else {
            return Ok(MOCKED_OFFER_POSITION);
        };
        let hdr = SessionMessageHeader {
            leadership_term_id,
            cluster_session_id: self.id,
            timestamp,
        }
        .encode_header_bytes();
        pub_.offer_two(&hdr, payload, None)
    }

    /// Vectored egress offer that prepends the 32-byte [`SessionMessageHeader`] onto `payloads`.
    pub fn offer_vectored(
        &mut self,
        leadership_term_id: i64,
        timestamp: i64,
        payloads: &[&[u8]],
    ) -> std::result::Result<i64, OfferError> {
        let Some(pub_) = self.response_publication.as_mut() else {
            return Ok(MOCKED_OFFER_POSITION);
        };
        let hdr = SessionMessageHeader {
            leadership_term_id,
            cluster_session_id: self.id,
            timestamp,
        }
        .encode_header_bytes();
        if payloads.len() < 8 {
            let mut stack: [&[u8]; 8] = [&[]; 8];
            stack[0] = &hdr;
            stack[1..1 + payloads.len()].copy_from_slice(payloads);
            return pub_.offer_vectored(&stack[..1 + payloads.len()], None);
        }
        let mut vecs: Vec<&[u8]> = Vec::with_capacity(1 + payloads.len());
        vecs.push(&hdr);
        vecs.extend_from_slice(payloads);
        pub_.offer_vectored(&vecs, None)
    }
}

/// Runtime context passed into every [`ClusteredService`] callback.
pub struct Cluster {
    aeron: Arc<Aeron>,
    member_id: i32,
    service_id: i32,
    cluster_id: i32,
    app_version: i32,
    role: ClusterRole,
    leadership_term_id: i64,
    log_position: i64,
    cluster_time: i64,
    time_unit: ClusterTimeUnit,
    is_responding_service: bool,
    sessions: Prim2ObjectHashMap<i64, ClientSession>,
    cm_publication: Option<ExclusivePublication>,
    encode_buf: Vec<u8>,
}

impl Cluster {
    #[inline]
    pub fn aeron(&self) -> &Arc<Aeron> {
        &self.aeron
    }

    #[inline]
    pub fn member_id(&self) -> i32 {
        self.member_id
    }

    #[inline]
    pub fn service_id(&self) -> i32 {
        self.service_id
    }

    #[inline]
    pub fn cluster_id(&self) -> i32 {
        self.cluster_id
    }

    #[inline]
    pub fn app_version(&self) -> i32 {
        self.app_version
    }

    #[inline]
    pub fn role(&self) -> ClusterRole {
        self.role
    }

    #[inline]
    pub fn leadership_term_id(&self) -> i64 {
        self.leadership_term_id
    }

    #[inline]
    pub fn log_position(&self) -> i64 {
        self.log_position
    }

    #[inline]
    pub fn time(&self) -> i64 {
        self.cluster_time
    }

    #[inline]
    pub fn time_unit(&self) -> ClusterTimeUnit {
        self.time_unit
    }

    #[inline]
    pub fn client_session(&self, cluster_session_id: i64) -> Option<&ClientSession> {
        self.sessions.get(cluster_session_id)
    }

    #[inline]
    pub fn client_session_mut(&mut self, cluster_session_id: i64) -> Option<&mut ClientSession> {
        self.sessions.get_mut(cluster_session_id)
    }

    pub fn client_sessions(&self) -> impl Iterator<Item = &ClientSession> {
        let mut sessions: Vec<&ClientSession> = self.sessions.values().collect();
        sessions.sort_by_key(|s| s.id);
        sessions.into_iter()
    }

    pub fn client_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Convenience helper to reply directly to a client session using the current
    /// `leadership_term_id` and `cluster_time`.
    pub fn offer_session(
        &mut self,
        cluster_session_id: i64,
        payload: &[u8],
    ) -> std::result::Result<i64, OfferError> {
        let term_id = self.leadership_term_id;
        let ts = self.cluster_time;
        match self.sessions.get_mut(cluster_session_id) {
            Some(sess) => sess.offer(term_id, ts, payload),
            None => Err(OfferError::NotConnected),
        }
    }

    /// Offers a service-to-cluster message to the ConsensusModule to be appended to the log.
    pub fn offer(&mut self, payload: &[u8]) -> std::result::Result<i64, OfferError> {
        let Some(pub_) = self.cm_publication.as_mut() else {
            return Err(OfferError::NotConnected);
        };
        let hdr = SessionMessageHeader {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: crate::codecs::SERVICE_SESSION_ID_BASE + (self.service_id.max(0) as i64),
            timestamp: self.cluster_time,
        }
        .encode_header_bytes();
        pub_.offer_two(&hdr, payload, None)
    }

    /// Schedules a deterministic cluster timer on the ConsensusModule.
    pub fn schedule_timer(&mut self, correlation_id: i64, deadline: i64) -> bool {
        let Some(pub_) = self.cm_publication.as_mut() else {
            return false;
        };
        self.encode_buf.clear();
        ScheduleTimer {
            correlation_id,
            deadline,
        }
        .encode(&mut self.encode_buf);
        pub_.offer(&self.encode_buf).is_ok()
    }

    /// Cancels a previously scheduled cluster timer.
    pub fn cancel_timer(&mut self, correlation_id: i64) -> bool {
        let Some(pub_) = self.cm_publication.as_mut() else {
            return false;
        };
        self.encode_buf.clear();
        CancelTimer { correlation_id }.encode(&mut self.encode_buf);
        pub_.offer(&self.encode_buf).is_ok()
    }

    /// Requests the ConsensusModule to close a client session.
    pub fn close_client_session(&mut self, cluster_session_id: i64) -> bool {
        let Some(pub_) = self.cm_publication.as_mut() else {
            return false;
        };
        if let Some(sess) = self.sessions.get_mut(cluster_session_id) {
            sess.mark_closing();
        }
        self.encode_buf.clear();
        CloseSession { cluster_session_id }.encode(&mut self.encode_buf);
        pub_.offer(&self.encode_buf).is_ok()
    }

    fn connect_sessions(&mut self) -> Result<()> {
        if !self.is_responding_service {
            return Ok(());
        }
        for sess in self.sessions.values_mut() {
            sess.connect(&self.aeron)?;
        }
        Ok(())
    }

    fn disconnect_sessions(&mut self) {
        for sess in self.sessions.values_mut() {
            sess.disconnect();
        }
    }
}

/// Application state-machine trait implemented by clustered services.
pub trait ClusteredService: Send {
    fn on_start(&mut self, cluster: &mut Cluster, snapshot_image: Option<&Image>);
    fn on_session_open(&mut self, cluster: &mut Cluster, cluster_session_id: i64, timestamp: i64);
    fn on_session_close(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        timestamp: i64,
        close_reason: CloseReason,
    );
    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        timestamp: i64,
        buffer: &[u8],
        header: &Header,
    );
    fn on_timer_event(&mut self, cluster: &mut Cluster, correlation_id: i64, timestamp: i64);
    fn on_take_snapshot(
        &mut self,
        cluster: &mut Cluster,
        snapshot_publication: &mut ExclusivePublication,
    );

    fn on_role_change(&mut self, _cluster: &mut Cluster, _new_role: ClusterRole) {}
    fn on_terminate(&mut self, _cluster: &mut Cluster) {}

    #[allow(clippy::too_many_arguments)]
    fn on_new_leadership_term_event(
        &mut self,
        _cluster: &mut Cluster,
        _leadership_term_id: i64,
        _log_position: i64,
        _timestamp: i64,
        _term_base_log_position: i64,
        _leader_member_id: i32,
        _log_session_id: i32,
        _time_unit: ClusterTimeUnit,
        _app_version: i32,
    ) {
    }

    fn do_background_work(&mut self, _cluster: &mut Cluster, _now_ns: i64) -> i32 {
        0
    }
}

/// Configuration context for [`ClusteredServiceContainer`].
#[derive(Clone)]
pub struct ClusteredServiceContainerContext {
    pub service_id: i32,
    pub cluster_id: i32,
    pub app_version: i32,
    pub service_name: String,
    pub aeron_dir: PathBuf,
    pub cluster_dir: PathBuf,
    pub control_channel: String,
    pub consensus_module_channel: String,
    pub service_stream_id: i32,
    pub consensus_module_stream_id: i32,
    pub snapshot_channel: String,
    pub snapshot_stream_id: i32,
    pub replay_channel: String,
    pub replay_stream_id: i32,
    pub archive_control_request_channel: String,
    pub archive_control_request_stream_id: i32,
    pub archive_control_response_channel: String,
    pub archive_control_response_stream_id: i32,
    pub is_responding_service: bool,
    pub standby_snapshots_enabled: bool,
    pub error_buffer_length: usize,
    pub liveness_timeout_ms: u64,
    pub cycle_threshold_ns: i64,
    pub snapshot_duration_threshold_ns: i64,
    pub mark_file_dir: Option<PathBuf>,
    pub epoch_clock: Arc<dyn EpochClock>,
    pub nano_clock: Arc<dyn NanoClock>,
}

impl Default for ClusteredServiceContainerContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusteredServiceContainerContext {
    pub fn new() -> Self {
        Self {
            service_id: 0,
            cluster_id: 0,
            app_version: 1,
            service_name: "service-0".to_string(),
            aeron_dir: aeron_common::channel_uri::default_aeron_dir(),
            cluster_dir: PathBuf::from("aeron-cluster"),
            control_channel: IPC_CHANNEL.to_string(),
            consensus_module_channel: IPC_CHANNEL.to_string(),
            service_stream_id: SERVICE_STREAM_ID_DEFAULT,
            consensus_module_stream_id: CONSENSUS_MODULE_STREAM_ID_DEFAULT,
            snapshot_channel: IPC_CHANNEL.to_string(),
            snapshot_stream_id: SERVICE_SNAPSHOT_STREAM_ID_DEFAULT,
            replay_channel: IPC_CHANNEL.to_string(),
            replay_stream_id: 200,
            archive_control_request_channel: IPC_CHANNEL.to_string(),
            archive_control_request_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            archive_control_response_channel: IPC_CHANNEL.to_string(),
            archive_control_response_stream_id: CONTROL_RESPONSE_BASE_STREAM_ID,
            is_responding_service: true,
            standby_snapshots_enabled: true,
            error_buffer_length: 1024 * 1024,
            liveness_timeout_ms: 10_000,
            cycle_threshold_ns: 100_000_000,
            snapshot_duration_threshold_ns: 1_000_000_000,
            mark_file_dir: None,
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
        }
    }

    pub fn service_id(mut self, id: i32) -> Self {
        self.service_id = id;
        self.service_name = format!("service-{id}");
        self.replay_stream_id = 200 + id;
        self.archive_control_response_stream_id = CONTROL_RESPONSE_BASE_STREAM_ID + id;
        self
    }

    pub fn cluster_id(mut self, id: i32) -> Self {
        self.cluster_id = id;
        self
    }

    pub fn app_version(mut self, version: i32) -> Self {
        self.app_version = version;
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

    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.service_name = name.into();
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

    pub fn archive_control_response_stream_id(mut self, id: i32) -> Self {
        self.archive_control_response_stream_id = id;
        self
    }

    pub fn is_responding_service(mut self, val: bool) -> Self {
        self.is_responding_service = val;
        self
    }

    pub fn standby_snapshots_enabled(mut self, enabled: bool) -> Self {
        self.standby_snapshots_enabled = enabled;
        self
    }

    pub fn conclude(&mut self) -> Result<()> {
        std::fs::create_dir_all(&self.cluster_dir)?;
        if self.mark_file_dir.is_none() {
            self.mark_file_dir = Some(self.cluster_dir.clone());
        }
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

struct ActiveLogEvent {
    log_position: i64,
    max_log_position: i64,
    member_id: i32,
    log_session_id: i32,
    log_stream_id: i32,
    is_standby: bool,
    role: ClusterRole,
    log_channel: String,
}

/// Fragment assembler supporting `ControlledAction` flow control for bounded log consumption.
struct ControlledSessionAssembler {
    buffers: Prim2ObjectHashMap<i64, (Vec<u8>, i32)>,
    max_message_length: usize,
}

impl ControlledSessionAssembler {
    fn new() -> Self {
        Self {
            buffers: Prim2ObjectHashMap::new(),
            max_message_length: crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH,
        }
    }

    fn clear(&mut self) {
        self.buffers.clear();
    }

    fn retain_images(&mut self, images: &[std::sync::Arc<Image>]) {
        self.buffers
            .retain(|cid, _| images.iter().any(|img| img.correlation_id() == cid));
    }

    fn poll_image<F>(
        &mut self,
        image: &Image,
        max_position: i64,
        fragment_limit: usize,
        mut handler: F,
    ) -> usize
    where
        F: FnMut(&[u8], &Header) -> ControlledAction,
    {
        let corr_id = image.correlation_id();
        let max_message_length = self.max_message_length;
        let buffers = &mut self.buffers;
        image.bounded_controlled_poll(
            |data, header| {
                let flags = header.flags();
                if (flags & UNFRAGMENTED) == UNFRAGMENTED {
                    let drop_oversized = if let Some((buf, next_off)) = buffers.get_mut(corr_id) {
                        let oversized = buf.capacity() > 64 * 1024;
                        buf.clear();
                        *next_off = -1;
                        oversized
                    } else {
                        false
                    };
                    if drop_oversized {
                        buffers.remove(corr_id);
                    }
                    if data.len() > max_message_length {
                        return ControlledAction::Continue;
                    }
                    return handler(data, header);
                }
                if (flags & BEGIN_FRAG_FLAG) != 0 {
                    if data.len() > max_message_length {
                        let drop_oversized = if let Some((buf, next_off)) = buffers.get_mut(corr_id) {
                            let oversized = buf.capacity() > 64 * 1024;
                            buf.clear();
                            *next_off = -1;
                            oversized
                        } else {
                            false
                        };
                        if drop_oversized {
                            buffers.remove(corr_id);
                        }
                        return ControlledAction::Continue;
                    }
                    if !buffers.contains_key(corr_id) {
                        buffers.put(corr_id, (Vec::new(), -1));
                    }
                    let (buf, next_off) = buffers.get_mut(corr_id).expect("inserted");
                    buf.clear();
                    buf.extend_from_slice(data);
                    *next_off = header.next_term_offset();
                    return ControlledAction::Continue;
                }
                let mut drop_oversized = false;
                if let Some((buf, next_off)) = buffers.get_mut(corr_id) {
                    if *next_off >= 0 && header.term_offset() == *next_off {
                        if buf.len().saturating_add(data.len()) > max_message_length {
                            drop_oversized = buf.capacity() > 64 * 1024;
                            buf.clear();
                            *next_off = -1;
                        } else {
                            let prev_len = buf.len();
                            buf.extend_from_slice(data);
                            if (flags & END_FRAG_FLAG) != 0 {
                                let action = handler(buf, header);
                                if action == ControlledAction::Abort {
                                    buf.truncate(prev_len);
                                } else {
                                    drop_oversized = buf.capacity() > 64 * 1024;
                                    buf.clear();
                                    *next_off = -1;
                                }
                                if drop_oversized {
                                    buffers.remove(corr_id);
                                }
                                return action;
                            }
                            *next_off = header.next_term_offset();
                        }
                    } else {
                        drop_oversized = buf.capacity() > 64 * 1024;
                        buf.clear();
                        *next_off = -1;
                    }
                }
                if drop_oversized {
                    buffers.remove(corr_id);
                }
                ControlledAction::Continue
            },
            max_position,
            fragment_limit,
        )
    }
}

/// Core agent driving a [`ClusteredService`] instance.
pub struct ClusteredServiceAgent {
    ctx: ClusteredServiceContainerContext,
    service: Box<dyn ClusteredService>,
    cluster: Cluster,
    mark_file: ClusterMarkFile,
    _counters: ServiceCounters,
    service_subscription: Subscription,
    service_assembler: crate::codecs::SessionAssembler,
    log_subscription: Option<Subscription>,
    log_session_id: i32,
    log_assembler: ControlledSessionAssembler,
    max_log_position: i64,
    commit_pos_counter: Option<AtomicCounter>,
    active_log_event: Option<ActiveLogEvent>,
    requested_ack_position: i64,
    termination_position: i64,
    termination_ack_required: bool,
    startup_snapshot_position: i64,
    ack_id: i64,
    mark_update_deadline_ns: i64,
    is_standby: bool,
    terminated: bool,
}

impl ClusteredServiceAgent {
    pub fn start(
        mut ctx: ClusteredServiceContainerContext,
        mut service: Box<dyn ClusteredService>,
    ) -> Result<Self> {
        ctx.conclude()?;

        let client_ctx = ClientContext::new().set_aeron_dir(&ctx.aeron_dir);
        let aeron = Arc::new(Aeron::connect(client_ctx)?);

        let mark_dir = ctx
            .mark_file_dir
            .clone()
            .unwrap_or_else(|| ctx.cluster_dir.clone());
        let mark_path = mark_dir.join(format!("cluster-mark-service-{}.dat", ctx.service_id));
        let mark_file = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::Container,
            ctx.error_buffer_length,
            ctx.liveness_timeout_ms as i64,
            ctx.epoch_clock.clone(),
            ctx.archive_control_request_stream_id,
            ctx.service_stream_id,
            ctx.consensus_module_stream_id,
            0,
            NULL_VALUE,
            ctx.service_id,
            ctx.cluster_id,
            &ctx.aeron_dir.to_string_lossy(),
            &ctx.control_channel,
            "",
            &ctx.service_name,
        )?;

        let counters = ServiceCounters::allocate(&aeron, ctx.cluster_id, ctx.service_id)?;

        // Wait for RecoveryState counter published by ConsensusModule.
        let deadline = Instant::now() + std::time::Duration::from_millis(ctx.liveness_timeout_ms.max(5_000));
        let reader = aeron.counters_reader();
        let recovery_counter_id = loop {
            let id = RecoveryState::find_counter_id(&reader, ctx.cluster_id);
            if id != NULL_COUNTER_ID {
                break id;
            }
            if Instant::now() >= deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for cluster RecoveryState counter".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        };

        let leadership_term_id = RecoveryState::get_leadership_term_id(&reader, recovery_counter_id);
        let log_position = RecoveryState::get_log_position(&reader, recovery_counter_id);
        let timestamp = RecoveryState::get_timestamp(&reader, recovery_counter_id);
        let snapshot_recording_id =
            RecoveryState::get_snapshot_recording_id(&reader, recovery_counter_id, ctx.service_id);

        let service_subscription = aeron.add_subscription(&ctx.control_channel, ctx.service_stream_id)?;
        let cm_publication =
            aeron.add_exclusive_publication(&ctx.consensus_module_channel, ctx.consensus_module_stream_id)?;

        let mut cluster = Cluster {
            aeron: aeron.clone(),
            member_id: NULL_VALUE,
            service_id: ctx.service_id,
            cluster_id: ctx.cluster_id,
            app_version: ctx.app_version,
            role: ClusterRole::Follower,
            leadership_term_id,
            log_position,
            cluster_time: timestamp,
            time_unit: ClusterTimeUnit::Millis,
            is_responding_service: ctx.is_responding_service,
            sessions: Prim2ObjectHashMap::new(),
            cm_publication: Some(cm_publication),
            encode_buf: Vec::with_capacity(256),
        };

        if snapshot_recording_id != NULL_VALUE_I64 {
            Self::load_snapshot(&ctx, &aeron, snapshot_recording_id, &mut cluster, &mut *service)?;
        } else {
            service.on_start(&mut cluster, None);
        }

        counters.log_position.atomic().set_ordered(cluster.log_position);
        let startup_snapshot_position = cluster.log_position;
        let now_ms = ctx.epoch_clock.time();
        mark_file.signal_ready(now_ms);

        let mut agent = Self {
            ctx,
            service,
            cluster,
            mark_file,
            _counters: counters,
            service_subscription,
            service_assembler: crate::codecs::SessionAssembler::new(),
            log_subscription: None,
            log_session_id: NULL_VALUE,
            log_assembler: ControlledSessionAssembler::new(),
            max_log_position: log_position,
            commit_pos_counter: None,
            active_log_event: None,
            requested_ack_position: NULL_VALUE_I64,
            termination_position: NULL_VALUE_I64,
            termination_ack_required: false,
            startup_snapshot_position,
            ack_id: 0,
            mark_update_deadline_ns: 0,
            is_standby: false,
            terminated: false,
        };

        agent.send_service_ack(log_position, NULL_VALUE_I64)?;
        Ok(agent)
    }

    fn load_snapshot(
        ctx: &ClusteredServiceContainerContext,
        aeron: &Aeron,
        recording_id: i64,
        cluster: &mut Cluster,
        service: &mut dyn ClusteredService,
    ) -> Result<()> {
        let mut archive = AeronArchive::connect(ctx.archive_context())?;
        let replay_session_id = archive.start_replay(
            recording_id,
            0,
            aeron_archive::NULL_LENGTH,
            &ctx.replay_channel,
            ctx.replay_stream_id,
        )?;
        let sub_ch = ChannelUri::add_session_id(&ctx.replay_channel, replay_session_id as i32)?;
        let sub = aeron.add_subscription(&sub_ch, ctx.replay_stream_id)?;

        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let image = loop {
            if let Some(img) = sub.image_by_session_id(replay_session_id as i32) {
                break img;
            }
            if Instant::now() >= deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for service snapshot replay image".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };

        // Read SnapshotMarker::Begin .. SnapshotMarker::End containing ClientSessionSnapshot frames.
        let seen_begin = std::cell::Cell::new(false);
        let seen_end = std::cell::Cell::new(false);
        {
            let mut assembler = ImageControlledFragmentAssembler::with_max_message_length(
                |data, _header| {
                    if let Ok(sh) = SbeMessageHeader::decode(data) {
                        if sh.schema_id == CLUSTER_SCHEMA_ID {
                            match sh.template_id {
                                TEMPLATE_SNAPSHOT_MARKER => {
                                    if let Ok(marker) = SnapshotMarker::decode(data) {
                                        if marker.mark == SnapshotMark::Begin {
                                            seen_begin.set(true);
                                            cluster.time_unit = marker.time_unit;
                                            cluster.log_position = marker.log_position;
                                            cluster.leadership_term_id = marker.leadership_term_id;
                                        } else if marker.mark == SnapshotMark::End
                                            && seen_begin.get()
                                        {
                                            seen_end.set(true);
                                            return ControlledAction::Break;
                                        }
                                    }
                                }
                                TEMPLATE_CLIENT_SESSION if seen_begin.get() => {
                                    if let Ok(snap) = ClientSessionSnapshot::decode(data) {
                                        cluster.sessions.put(
                                            snap.cluster_session_id,
                                            ClientSession::new(
                                                snap.cluster_session_id,
                                                snap.response_stream_id,
                                                snap.response_channel,
                                                snap.encoded_principal,
                                            ),
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    ControlledAction::Continue
                },
                0,
                crate::codecs::DEFAULT_MAX_MESSAGE_LENGTH,
            );
            while !seen_end.get() {
                let read_count = image.controlled_poll(
                    |data, header| assembler.on_fragment(data, header),
                    16,
                );
                if read_count == 0 {
                    if image.is_end_of_stream() || image.is_closed() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = archive.stop_replay(replay_session_id);
                        archive.close();
                        return Err(ClusterError::Timeout(
                            "timed out reading service snapshot header".into(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
            }
        }
        if !seen_end.get() {
            let _ = archive.stop_replay(replay_session_id);
            archive.close();
            return Err(ClusterError::InvalidState(
                "truncated service snapshot stream: missing SnapshotMarker::End".into(),
            ));
        }

        // Now `image` subscriber_position sits right after SnapshotMarker::End,
        // so the service reads only its own application state.
        service.on_start(cluster, Some(&image));

        let _ = archive.stop_replay(replay_session_id);
        archive.close();
        Ok(())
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
            self._counters.error_count.atomic().set_ordered(err_obs);
        }

        let res = (|| -> Result<usize> {
            let mut work_count = 0usize;
            work_count += self.poll_service_control()?;
            work_count += self.join_active_log()?;
            work_count += self.poll_log()?;
            work_count += self.check_ack_and_termination()?;

            let bg = self
                .service
                .do_background_work(&mut self.cluster, now_ns);
            if bg > 0 {
                work_count += bg as usize;
            }
            Ok(work_count)
        })();
        if let Err(ref e) = res {
            self.mark_file.error_log().record(0, &e.to_string());
            let err_obs = self.mark_file.error_log().num_observations() as i64;
            self._counters.error_count.atomic().set_ordered(err_obs);
        }
        let elapsed = self.ctx.nano_clock.nano_time().saturating_sub(now_ns);
        self._counters
            .max_cycle_time
            .atomic()
            .propose_max_ordered(elapsed);
        if self.ctx.cycle_threshold_ns > 0 && elapsed > self.ctx.cycle_threshold_ns {
            self._counters
                .cycle_time_exceeded
                .atomic()
                .increment_ordered();
        }
        res
    }

    #[inline]
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    #[inline]
    pub fn cluster(&self) -> &Cluster {
        &self.cluster
    }

    fn poll_service_control(&mut self) -> Result<usize> {
        let mut events_join: Vec<JoinLog> = Vec::new();
        let mut events_ack: Vec<RequestServiceAck> = Vec::new();
        let mut events_term: Vec<ServiceTerminationPosition> = Vec::new();

        let count = self.service_assembler.poll(
            &self.service_subscription,
            FRAGMENT_LIMIT,
            |data, _header| {
                if let Ok(sh) = SbeMessageHeader::decode(data) {
                    if sh.schema_id != CLUSTER_SCHEMA_ID {
                        return;
                    }
                    match sh.template_id {
                        TEMPLATE_JOIN_LOG => {
                            if let Ok(msg) = JoinLog::decode(data) {
                                events_join.push(msg);
                            }
                        }
                        TEMPLATE_REQUEST_SERVICE_ACK => {
                            if let Ok(msg) = RequestServiceAck::decode(data) {
                                events_ack.push(msg);
                            }
                        }
                        TEMPLATE_SERVICE_TERMINATION_POSITION => {
                            if let Ok(msg) = ServiceTerminationPosition::decode(data) {
                                events_term.push(msg);
                            }
                        }
                        _ => {}
                    }
                }
            },
        );

        for ev in events_join {
            let role = ClusterRole::from_i64(ev.role as i64);
            self.max_log_position = ev.log_position;
            self.active_log_event = Some(ActiveLogEvent {
                log_position: ev.log_position,
                max_log_position: ev.max_log_position,
                member_id: ev.member_id,
                log_session_id: ev.log_session_id,
                log_stream_id: ev.log_stream_id,
                is_standby: ev.is_standby,
                role,
                log_channel: ev.log_channel,
            });
        }
        for ev in events_ack {
            self.requested_ack_position = ev.log_position;
        }
        for ev in events_term {
            self.termination_position = ev.log_position;
            self.termination_ack_required = ev.ack_required;
        }

        Ok(count)
    }

    fn join_active_log(&mut self) -> Result<usize> {
        let Some(ev) = self.active_log_event.as_ref() else {
            return Ok(0);
        };
        if self.log_subscription.is_none() || self.log_session_id != ev.log_session_id {
            if let Some(old_sub) = self.log_subscription.take() {
                let _ = old_sub.close();
            }
            self.log_assembler.clear();
            let sub_ch = ChannelUri::add_session_id(&ev.log_channel, ev.log_session_id)?;
            let sub = self
                .cluster
                .aeron
                .add_subscription(&sub_ch, ev.log_stream_id)?;
            self.log_subscription = Some(sub);
            self.log_session_id = ev.log_session_id;
        }

        let Some(sub) = self.log_subscription.as_ref() else {
            return Ok(0);
        };
        let Some(img) = sub.image_by_session_id(ev.log_session_id) else {
            return Ok(0);
        };
        let ev = self.active_log_event.take().unwrap();
        let cur_pos = img.position();
        let bits = img.position_bits_to_shift();
        let target_pos = ev.log_position.max(self.cluster.log_position);
        if cur_pos < ev.log_position {
            img.set_position(ev.log_position);
        } else if cur_pos > target_pos {
            if target_pos >= 0
                && (cur_pos >> bits) == (target_pos >> bits)
                && img.has_available_data_at(target_pos)
            {
                img.set_position(target_pos);
            } else {
                return Err(ClusterError::InvalidState(format!(
                    "cannot join active log at position {target_pos} (requested {}) from image position {cur_pos} (join_position={}): log gap or term mismatch",
                    ev.log_position,
                    img.join_position(),
                )));
            }
        }
        self.max_log_position = ev.max_log_position;
        self.cluster.member_id = ev.member_id;
        self.is_standby = ev.is_standby;

        if ev.is_standby {
            self.commit_pos_counter = None;
        } else if self.commit_pos_counter.is_none() {
            let reader = self.cluster.aeron.counters_reader();
            let id = find_cluster_counter_id(
                &reader,
                aeron_common::counters::CLUSTER_COMMIT_POSITION_TYPE_ID,
                self.ctx.cluster_id,
            );
            if id != NULL_COUNTER_ID {
                self.commit_pos_counter = Some(AtomicCounter::new(reader.values_buffer(), id)?);
            }
        }

        let prev_role = self.cluster.role;
        self.cluster.role = ev.role;
        if ev.role == ClusterRole::Leader {
            self.cluster.connect_sessions()?;
        } else {
            self.cluster.disconnect_sessions();
        }
        if prev_role != ev.role {
            self.service.on_role_change(&mut self.cluster, ev.role);
        }

        Ok(1)
    }

    fn poll_log(&mut self) -> Result<usize> {
        let Some(sub) = self.log_subscription.as_ref() else {
            return Ok(0);
        };
        let Some(image) = sub.image_by_session_id(self.log_session_id) else {
            return Ok(0);
        };

        let commit_pos = self
            .commit_pos_counter
            .as_ref()
            .map(|c| c.get())
            .unwrap_or(self.max_log_position)
            .max(self.max_log_position);

        let mut limit_pos = commit_pos;
        if self.termination_position != NULL_VALUE_I64 {
            limit_pos = limit_pos.min(self.termination_position);
        }
        if self.requested_ack_position != NULL_VALUE_I64 {
            limit_pos = limit_pos.min(self.requested_ack_position);
        }

        let current_pos = image.position();
        if current_pos >= limit_pos {
            return Ok(0);
        }

        let service = &mut self.service;
        let cluster = &mut self.cluster;
        let ctx = &self.ctx;
        let startup_snapshot_position = self.startup_snapshot_position;
        let is_standby = self.is_standby;
        let standby_snapshots_enabled = self.ctx.standby_snapshots_enabled;
        let mut pending_snapshot: Option<(i64, i64, i64)> = None;

        let polled = self.log_assembler.poll_image(
            &image,
            limit_pos,
            FRAGMENT_LIMIT,
            |data, header| {
                let sh = match SbeMessageHeader::decode(data) {
                    Ok(h) => h,
                    Err(_) => return ControlledAction::Continue,
                };
                if sh.schema_id != CLUSTER_SCHEMA_ID {
                    return ControlledAction::Continue;
                }
                let frame_end_pos = Self::compute_frame_end_position(header);
                if frame_end_pos <= cluster.log_position {
                    return ControlledAction::Continue;
                }

                match sh.template_id {
                    TEMPLATE_SESSION_MESSAGE_HEADER => {
                        let body_off = crate::codecs::SBE_MESSAGE_HEADER_LENGTH
                            + sh.block_length as usize;
                        if data.len() >= body_off {
                            if let Ok(hdr) = SessionMessageHeader::decode(data) {
                                cluster.log_position = frame_end_pos;
                                cluster.cluster_time = hdr.timestamp;
                                let payload = &data[body_off..];
                                service.on_session_message(
                                    cluster,
                                    hdr.cluster_session_id,
                                    hdr.timestamp,
                                    payload,
                                    header,
                                );
                            }
                        }
                    }
                    TEMPLATE_TIMER_EVENT => {
                        if let Ok(ev) = TimerEvent::decode(data) {
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            service.on_timer_event(cluster, ev.correlation_id, ev.timestamp);
                        }
                    }
                    TEMPLATE_SESSION_OPEN_EVENT => {
                        if let Ok(ev) = SessionOpenEvent::decode(data) {
                            let mut sess = ClientSession::new(
                                ev.cluster_session_id,
                                ev.response_stream_id,
                                ev.response_channel,
                                ev.encoded_principal,
                            );
                            if cluster.role == ClusterRole::Leader
                                && cluster.is_responding_service
                            {
                                if let Err(e) = sess.connect(&cluster.aeron) {
                                    eprintln!(
                                        "[ClusteredServiceContainer] ignoring invalid response_channel for committed session {}: {e}",
                                        ev.cluster_session_id
                                    );
                                }
                            }
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            cluster.leadership_term_id = ev.leadership_term_id;
                            cluster.sessions.put(ev.cluster_session_id, sess);
                            service.on_session_open(cluster, ev.cluster_session_id, ev.timestamp);
                        }
                    }
                    TEMPLATE_SESSION_CLOSE_EVENT => {
                        if let Ok(ev) = SessionCloseEvent::decode(data) {
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            if let Some(mut sess) = cluster.sessions.remove(ev.cluster_session_id)
                            {
                                sess.disconnect();
                            }
                            service.on_session_close(
                                cluster,
                                ev.cluster_session_id,
                                ev.timestamp,
                                ev.close_reason,
                            );
                        }
                    }
                    TEMPLATE_NEW_LEADERSHIP_TERM_EVENT => {
                        if let Ok(ev) = NewLeadershipTermEvent::decode(data) {
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            cluster.leadership_term_id = ev.leadership_term_id;
                            cluster.time_unit = ev.time_unit;
                            service.on_new_leadership_term_event(
                                cluster,
                                ev.leadership_term_id,
                                ev.log_position,
                                ev.timestamp,
                                ev.term_base_log_position,
                                ev.leader_member_id,
                                ev.log_session_id,
                                ev.time_unit,
                                ev.app_version,
                            );
                        }
                    }
                    TEMPLATE_MEMBERSHIP_CHANGE_EVENT => {
                        if let Ok(ev) = MembershipChangeEvent::decode(data) {
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            cluster.leadership_term_id = ev.leadership_term_id;
                        }
                    }
                    TEMPLATE_CLUSTER_ACTION_REQUEST => {
                        if let Ok(ev) = ClusterActionRequest::decode(data) {
                            cluster.log_position = frame_end_pos;
                            cluster.cluster_time = ev.timestamp;
                            cluster.leadership_term_id = ev.leadership_term_id;
                            let should_snapshot = if is_standby {
                                standby_snapshots_enabled
                                    && (ev.flags & crate::codecs::CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT)
                                        != 0
                            } else {
                                (ev.flags & crate::codecs::CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT)
                                    == 0
                            };
                            if ev.action == ClusterAction::Snapshot
                                && should_snapshot
                                && frame_end_pos > startup_snapshot_position
                            {
                                pending_snapshot = Some((
                                    ev.leadership_term_id,
                                    ev.term_base_log_position,
                                    frame_end_pos,
                                ));
                                return ControlledAction::Break;
                            }
                        }
                    }
                    _ => {}
                }

                ControlledAction::Continue
            },
        );

        if polled > 0 || image.position() > current_pos {
            self.cluster.log_position = self.cluster.log_position.max(image.position());
            self._counters
                .log_position
                .atomic()
                .set_ordered(self.cluster.log_position);
        }

        if let Some((term_id, term_base_pos, log_pos)) = pending_snapshot {
            let start_ns = ctx.nano_clock.nano_time();
            let rec_id = Self::take_snapshot(
                ctx,
                &mut self.cluster,
                &mut *self.service,
                term_id,
                term_base_pos,
                log_pos,
            )?;
            let elapsed_ns = ctx.nano_clock.nano_time().saturating_sub(start_ns);
            let max_c = self._counters.max_snapshot_duration.atomic();
            if elapsed_ns > max_c.get() {
                max_c.set_ordered(elapsed_ns);
            }
            let threshold = ctx.snapshot_duration_threshold_ns;
            if threshold > 0 && elapsed_ns > threshold {
                self._counters
                    .snapshot_duration_exceeded
                    .atomic()
                    .increment_ordered();
            }
            self.send_service_ack(log_pos, rec_id)?;
        }

        if let Some(sub) = self.log_subscription.as_ref() {
            self.log_assembler.retain_images(&sub.images());
        }
        Ok(polled)
    }

    #[inline]
    fn compute_frame_end_position(header: &Header) -> i64 {
        header.position()
    }

    fn take_snapshot(
        ctx: &ClusteredServiceContainerContext,
        cluster: &mut Cluster,
        service: &mut dyn ClusteredService,
        leadership_term_id: i64,
        term_base_log_position: i64,
        log_position: i64,
    ) -> Result<i64> {
        let mut archive = AeronArchive::connect(ctx.archive_context())?;
        let mut pub_ = cluster
            .aeron
            .add_exclusive_publication(&ctx.snapshot_channel, ctx.snapshot_stream_id)?;
        let rec_ch = ChannelUri::add_session_id(&ctx.snapshot_channel, pub_.session_id())?;
        archive.start_recording2(&rec_ch, ctx.snapshot_stream_id, SourceLocation::Local, true)?;

        let counters = cluster.aeron.counters_reader();
        let rec_deadline = Instant::now() + std::time::Duration::from_secs(10);
        let counter_id = loop {
            let id = RecordingPos::find_counter_id_by_session(
                &counters,
                pub_.session_id(),
                archive.archive_id(),
            );
            if id != NULL_COUNTER_ID {
                break id;
            }
            if let Ok(Some(err_msg)) = archive.check_for_error_response() {
                return Err(ClusterError::Archive(aeron_archive::ArchiveError::Protocol {
                    code: aeron_archive::ArchiveErrorCode::Generic,
                    correlation_id: -1,
                    relevant_id: -1,
                    message: err_msg.error_message,
                }));
            }
            if cluster.aeron.is_closed() || Instant::now() >= rec_deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for service snapshot recording position counter".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        };
        let recording_id = RecordingPos::get_recording_id(&counters, counter_id);

        let mut buf = Vec::with_capacity(256);
        SnapshotMarker {
            type_id: SERVICE_SNAPSHOT_TYPE_ID,
            log_position,
            leadership_term_id,
            index: 0,
            mark: SnapshotMark::Begin,
            time_unit: cluster.time_unit,
            app_version: cluster.app_version,
            term_base_log_position,
        }
        .encode(&mut buf);
        Self::offer_snapshot_blocking(&mut pub_, &buf)?;

        let mut sorted_sessions: Vec<&ClientSession> = cluster.sessions.values().collect();
        sorted_sessions.sort_by_key(|s| s.id);
        for sess in sorted_sessions {
            buf.clear();
            ClientSessionSnapshot {
                cluster_session_id: sess.id,
                response_stream_id: sess.response_stream_id,
                response_channel: sess.response_channel.clone(),
                encoded_principal: sess.encoded_principal.clone(),
            }
            .encode(&mut buf);
            Self::offer_snapshot_blocking(&mut pub_, &buf)?;
        }

        buf.clear();
        SnapshotMarker {
            type_id: SERVICE_SNAPSHOT_TYPE_ID,
            log_position,
            leadership_term_id,
            index: 0,
            mark: SnapshotMark::End,
            time_unit: cluster.time_unit,
            app_version: cluster.app_version,
            term_base_log_position,
        }
        .encode(&mut buf);
        Self::offer_snapshot_blocking(&mut pub_, &buf)?;

        service.on_take_snapshot(cluster, &mut pub_);

        let target_pos = pub_.position();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while counters.get_counter_value(counter_id).unwrap_or(0) < target_pos {
            if Instant::now() >= deadline {
                return Err(ClusterError::Timeout(
                    "timed out waiting for service snapshot recording completion".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }

        let _ = pub_.close();
        archive.close();
        Ok(recording_id)
    }

    fn offer_snapshot_blocking(pub_: &mut ExclusivePublication, data: &[u8]) -> Result<()> {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match pub_.offer(data) {
                Ok(_) => return Ok(()),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ClusterError::Timeout(
                            "timed out offering service snapshot frame".into(),
                        ));
                    }
                    std::thread::yield_now();
                }
                Err(OfferError::Closed) => return Err(ClusterError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ClusterError::Protocol {
                        code: EventCode::Error,
                        message: "snapshot publication max position exceeded".into(),
                    })
                }
            }
        }
    }

    fn check_ack_and_termination(&mut self) -> Result<usize> {
        let mut work = 0usize;
        if self.requested_ack_position != NULL_VALUE_I64
            && self.cluster.log_position >= self.requested_ack_position
        {
            let pos = self.cluster.log_position;
            self.requested_ack_position = NULL_VALUE_I64;
            self.send_service_ack(pos, NULL_VALUE_I64)?;
            work += 1;
        }

        if self.termination_position != NULL_VALUE_I64
            && self.cluster.log_position >= self.termination_position
        {
            let pos = self.termination_position;
            self.termination_position = NULL_VALUE_I64;
            self.service.on_terminate(&mut self.cluster);
            if self.termination_ack_required {
                self.termination_ack_required = false;
                self.send_service_ack(pos, NULL_VALUE_I64)?;
            }
            self.terminated = true;
            work += 1;
        }
        Ok(work)
    }

    fn send_service_ack(&mut self, log_position: i64, relevant_id: i64) -> Result<()> {
        let Some(pub_) = self.cluster.cm_publication.as_mut() else {
            return Err(ClusterError::Closed);
        };
        let ack_id = self.ack_id;
        self.ack_id += 1;
        let mut buf = Vec::with_capacity(64);
        ServiceAck {
            service_id: self.ctx.service_id,
            log_position,
            timestamp: self.cluster.cluster_time,
            ack_id,
            relevant_id,
        }
        .encode(&mut buf);

        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match pub_.offer(&buf) {
                Ok(_) => return Ok(()),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ClusterError::Timeout(
                            "timed out sending ServiceAck to ConsensusModule".into(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                Err(OfferError::Closed) => return Err(ClusterError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ClusterError::Protocol {
                        code: EventCode::Error,
                        message: "ServiceAck max position".into(),
                    })
                }
            }
        }
    }

    pub fn close(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.terminated {
            self.terminated = true;
        }
        self.cluster.disconnect_sessions();
        if let Some(mut pub_) = self.cluster.cm_publication.take() {
            let _ = pub_.close();
        }
        if let Some(sub) = self.log_subscription.take() {
            let _ = sub.close();
        }
        let _ = self.service_subscription.close();
        self.mark_file.close();
    }
}

impl Drop for ClusteredServiceAgent {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Container hosting a [`ClusteredServiceAgent`] on either a background runner thread or via
/// external polling.
pub struct ClusteredServiceContainer {
    ctx: ClusteredServiceContainerContext,
    agent: Option<ClusteredServiceAgent>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ClusteredServiceContainer {
    /// Starts the service agent on a dedicated runner thread.
    pub fn launch(
        ctx: ClusteredServiceContainerContext,
        service: impl ClusteredService + 'static,
    ) -> Result<Self> {
        let mut agent = ClusteredServiceAgent::start(ctx.clone(), Box::new(service))?;
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
        let handle = std::thread::Builder::new()
            .name(format!("cluster-service-{}", ctx.service_id))
            .spawn(move || {
                let mut idle = YieldingIdleStrategy;
                while !stop_clone.load(std::sync::atomic::Ordering::Acquire)
                    && !agent.is_terminated()
                {
                    match agent.do_work() {
                        Ok(work) => idle.idle(work),
                        Err(e) => {
                            eprintln!("[ClusteredServiceContainer-{}] error: {e}", ctx.service_id);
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

    /// Starts the service agent in invoked (non-threaded) mode for deterministic manual stepping.
    pub fn launch_invoked(
        ctx: ClusteredServiceContainerContext,
        service: impl ClusteredService + 'static,
    ) -> Result<Self> {
        let agent = ClusteredServiceAgent::start(ctx.clone(), Box::new(service))?;
        Ok(Self {
            ctx,
            agent: Some(agent),
            stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            handle: None,
        })
    }

    #[inline]
    pub fn context(&self) -> &ClusteredServiceContainerContext {
        &self.ctx
    }

    pub fn do_work(&mut self) -> Result<usize> {
        match self.agent.as_mut() {
            Some(agent) => agent.do_work(),
            None => Ok(0),
        }
    }

    pub fn close(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Some(agent) = self.agent.take() {
            agent.close();
        }
    }
}

impl Drop for ClusteredServiceContainer {
    fn drop(&mut self) {
        self.close();
    }
}
