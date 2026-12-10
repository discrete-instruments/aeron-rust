use std::sync::Arc;

use aeron_client::{Aeron, AsyncRegistration, ExclusivePublication, Subscription};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::{
    ChannelUri, CONTROL_MODE_RESPONSE, ENDPOINT_PARAM_NAME, MDC_CONTROL_MODE_PARAM_NAME,
    SESSION_ID_PARAM_NAME,
};
use aeron_common::clock::EpochClock;
use aeron_common::error::OfferError;

use crate::codecs::{
    AuthConnectRequest, Challenge, ChallengeResponse, CloseSessionRequest, ControlResponse,
    ControlResponseCode, KeepAliveRequest, RecordingDescriptor, RecordingIdRequest,
    RecordingSignal, ReplayRequest, StopReplayRequest, PROTOCOL_SEMANTIC_VERSION,
    REPLAY_ALL_AND_FOLLOW, SBE_MESSAGE_HEADER_LENGTH, TEMPLATE_CHALLENGE,
    TEMPLATE_CONTROL_RESPONSE, TEMPLATE_RECORDING_DESCRIPTOR,
};
use crate::codecs::{SbeMessageHeader, NULL_POSITION, NULL_RECORDING_ID};
use crate::error::{ArchiveError, ArchiveErrorCode, Result};
use crate::security::CredentialsSupplier;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationState {
    ConnectToSource,
    AwaitChallengeOrConnect,
    QueryRecording,
    QueryMaxPosition,
    RequestReplay,
    Replicating,
    AwaitStopOrLive,
    Done,
}

#[derive(Debug, Clone)]
pub enum ReplicationAction {
    CreateOrExtendRecording {
        src_desc: Box<RecordingDescriptor>,
        dst_recording_id: i64,
        channel: String,
        stream_id: i32,
        replay_destination: String,
        live_destination: String,
        channel_tag_id: i64,
        subscription_tag_id: i64,
        auto_stop: bool,
    },
    Signal {
        recording_id: i64,
        subscription_id: i64,
        position: i64,
        signal: RecordingSignal,
    },
    Failed {
        correlation_id: i64,
        code: ArchiveErrorCode,
        message: String,
    },
    Completed,
}

/// Non-blocking state machine coordinating source-archive authentication, descriptor fetch,
/// replay initiation, and progress tracking for `ReplicationSession`.
pub struct ReplicationSession {
    pub replication_id: i64,
    pub correlation_id: i64,
    pub control_session_id: i64,
    pub src_recording_id: i64,
    pub dst_recording_id: i64,
    pub stop_position: i64,
    pub channel_tag_id: i64,
    pub subscription_tag_id: i64,
    pub live_destination: String,
    pub replication_channel: String,
    pub replication_session_id: i32,
    pub file_io_max_length: i32,
    pub encoded_credentials: Vec<u8>,
    pub src_control_channel: String,
    pub src_control_stream_id: i32,
    pub src_response_channel: String,
    pub local_recording_id: i64,
    pub local_subscription_id: i64,
    pub state: ReplicationState,
    pub stopped: bool,
    pub actions: Vec<ReplicationAction>,

    src_pub_reg: Option<AsyncRegistration<ExclusivePublication>>,
    src_sub_reg: Option<AsyncRegistration<Subscription>>,
    src_pub: Option<ExclusivePublication>,
    src_sub: Option<Subscription>,
    src_assembler: crate::archive::SessionAssembler,
    src_control_session_id: i64,
    src_replay_session_id: i64,
    src_desc: Option<RecordingDescriptor>,
    src_max_position: i64,
    replay_position: i64,
    local_subscription_ready: bool,
    local_recording_started: bool,
    local_stopped: bool,
    replay_requested: bool,
    active_corr_id: i64,
    deadline_ms: i64,
    timeout_ms: i64,
    last_keep_alive_ms: i64,
    keep_alive_interval_ms: i64,
    credentials_supplier: Arc<dyn CredentialsSupplier>,
    epoch_clock: Arc<dyn EpochClock>,
    encode_buf: Vec<u8>,
    poll_events: Vec<Vec<u8>>,
    poll_event_pool: Vec<Vec<u8>>,
    pending_send: bool,
}

impl ReplicationSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        replication_id: i64,
        correlation_id: i64,
        control_session_id: i64,
        src_recording_id: i64,
        dst_recording_id: i64,
        stop_position: i64,
        channel_tag_id: i64,
        subscription_tag_id: i64,
        src_control_stream_id: i32,
        file_io_max_length: i32,
        replication_session_id: i32,
        src_control_channel: String,
        live_destination: String,
        replication_channel: String,
        encoded_credentials: Vec<u8>,
        credentials_supplier: Arc<dyn CredentialsSupplier>,
        src_response_channel: String,
        local_existing_stop_pos: Option<i64>,
        default_response_channel: &str,
        aeron: &Aeron,
        timeout_ms: i64,
        epoch_clock: Arc<dyn EpochClock>,
    ) -> Result<Self> {
        let resp_ch = if !src_response_channel.is_empty() {
            src_response_channel.clone()
        } else {
            default_response_channel.to_string()
        };
        let src_sub_reg = aeron.async_add_subscription(&resp_ch, src_control_stream_id + 1)?;
        let src_pub_reg =
            aeron.async_add_exclusive_publication(&src_control_channel, src_control_stream_id)?;

        let replay_pos = local_existing_stop_pos.unwrap_or(0);
        let now_ms = epoch_clock.time();
        let keep_alive_interval_ms = (timeout_ms / 2).max(250);

        Ok(Self {
            replication_id,
            correlation_id,
            control_session_id,
            src_recording_id,
            dst_recording_id,
            stop_position,
            channel_tag_id,
            subscription_tag_id,
            live_destination,
            replication_channel,
            replication_session_id,
            file_io_max_length,
            encoded_credentials,
            src_control_channel,
            src_control_stream_id,
            src_response_channel: resp_ch,
            local_recording_id: dst_recording_id,
            local_subscription_id: NULL_VALUE as i64,
            state: ReplicationState::ConnectToSource,
            stopped: false,
            actions: Vec::new(),
            src_pub_reg: Some(src_pub_reg),
            src_sub_reg: Some(src_sub_reg),
            src_pub: None,
            src_sub: None,
            src_assembler: crate::archive::SessionAssembler::new(),
            src_control_session_id: NULL_VALUE as i64,
            src_replay_session_id: NULL_VALUE as i64,
            src_desc: None,
            src_max_position: NULL_POSITION,
            replay_position: replay_pos,
            local_subscription_ready: false,
            local_recording_started: false,
            local_stopped: false,
            replay_requested: false,
            active_corr_id: 0,
            deadline_ms: now_ms + timeout_ms,
            timeout_ms,
            last_keep_alive_ms: now_ms,
            keep_alive_interval_ms,
            credentials_supplier,
            epoch_clock,
            encode_buf: Vec::with_capacity(512),
            poll_events: Vec::new(),
            poll_event_pool: Vec::new(),
            pending_send: false,
        })
    }

    pub fn on_local_subscription_ready(
        &mut self,
        subscription_id: i64,
        resolved_endpoint: Option<&str>,
    ) {
        self.local_subscription_id = subscription_id;
        self.local_subscription_ready = true;
        if let Some(ep) = resolved_endpoint {
            if self.replication_channel.contains(":0") {
                if let Ok(mut uri) = ChannelUri::parse(&self.replication_channel) {
                    if uri.replace_endpoint_wildcard_port(ep).is_ok() {
                        self.replication_channel = uri.to_string();
                    }
                }
            }
        }
    }

    pub fn on_local_recording_created(&mut self, recording_id: i64, subscription_id: i64) {
        self.local_recording_id = recording_id;
        self.local_subscription_id = subscription_id;
        self.local_recording_started = true;
    }

    pub fn on_local_recording_progress(&mut self, position: i64) {
        self.replay_position = position;
    }

    pub fn on_local_recording_stopped(&mut self, final_pos: i64) {
        self.replay_position = final_pos;
        self.local_stopped = true;
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        if self.src_replay_session_id != NULL_VALUE as i64 {
            if let Some(p) = &mut self.src_pub {
                let req = StopReplayRequest {
                    control_session_id: self.src_control_session_id,
                    correlation_id: self.active_corr_id + 1,
                    replay_session_id: self.src_replay_session_id,
                };
                req.encode(&mut self.encode_buf);
                let _ = p.offer(&self.encode_buf);
            }
        }
        self.close_source_handles();
        self.state = ReplicationState::Done;
    }

    fn close_source_handles(&mut self) {
        if let Some(mut p) = self.src_pub.take() {
            if self.src_control_session_id != NULL_VALUE as i64 {
                CloseSessionRequest {
                    control_session_id: self.src_control_session_id,
                }
                .encode(&mut self.encode_buf);
                let _ = p.offer(&self.encode_buf);
            }
            let _ = p.close();
        }
        if let Some(s) = self.src_sub.take() {
            let _ = s.close();
        }
        self.src_pub_reg.take();
        self.src_sub_reg.take();
    }

    fn fail(&mut self, code: ArchiveErrorCode, msg: impl Into<String>) {
        let message = msg.into();
        self.actions.push(ReplicationAction::Failed {
            correlation_id: self.correlation_id,
            code,
            message,
        });
        self.close_source_handles();
        self.state = ReplicationState::Done;
    }

    fn poll_source_events(&mut self) {
        self.recycle_poll_events();
        let events = &mut self.poll_events;
        let pool = &mut self.poll_event_pool;
        let assembler = &mut self.src_assembler;
        if let Some(sub) = &self.src_sub {
            assembler.poll(sub, 16, |data| {
                let mut buf = pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(data.len().max(256)));
                buf.clear();
                buf.extend_from_slice(data);
                events.push(buf);
            });
        }
    }

    fn recycle_poll_events(&mut self) {
        for mut buf in self.poll_events.drain(..) {
            buf.clear();
            self.poll_event_pool.push(buf);
        }
    }

    fn return_poll_events(&mut self, mut events: Vec<Vec<u8>>) {
        for mut buf in events.drain(..) {
            buf.clear();
            self.poll_event_pool.push(buf);
        }
        self.poll_events = events;
    }

    fn offer_to_source(&mut self) -> Result<bool> {
        let Some(p) = &mut self.src_pub else {
            return Ok(false);
        };
        match p.offer(&self.encode_buf) {
            Ok(_) => {
                self.last_keep_alive_ms = self.epoch_clock.time();
                Ok(true)
            }
            Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => Ok(false),
            Err(e) => Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::ReplicationConnectionFailure,
                correlation_id: self.correlation_id,
                relevant_id: self.replication_id,
                message: format!("failed sending request to source archive: {e}"),
            }),
        }
    }

    pub fn do_work(&mut self, aeron: &Aeron) -> usize {
        if self.state == ReplicationState::Done {
            return 0;
        }
        let now_ms = self.epoch_clock.time();
        if now_ms >= self.deadline_ms && self.state != ReplicationState::Replicating && self.state != ReplicationState::AwaitStopOrLive {
            self.fail(
                ArchiveErrorCode::ReplicationConnectionFailure,
                "replication timed out waiting for source archive",
            );
            return 1;
        }

        let mut work = 0usize;
        if self.pending_send {
            match self.offer_to_source() {
                Ok(true) => {
                    self.pending_send = false;
                    self.deadline_ms = now_ms + self.timeout_ms;
                    work += 1;
                }
                Ok(false) => return work,
                Err(e) => {
                    self.fail(ArchiveErrorCode::ReplicationConnectionFailure, e.to_string());
                    return 1;
                }
            }
        }
        match self.state {
            ReplicationState::ConnectToSource => {
                if self.src_pub.is_none() {
                    if let Some(reg) = &self.src_pub_reg {
                        match reg.poll() {
                            Ok(Some(p)) => {
                                self.src_pub = Some(p);
                                self.src_pub_reg = None;
                                work += 1;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                self.fail(ArchiveErrorCode::ReplicationConnectionFailure, e.to_string());
                                return 1;
                            }
                        }
                    }
                }
                if self.src_sub.is_none() {
                    if let Some(reg) = &self.src_sub_reg {
                        match reg.poll() {
                            Ok(Some(s)) => {
                                self.src_sub = Some(s);
                                self.src_sub_reg = None;
                                work += 1;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                self.fail(ArchiveErrorCode::ReplicationConnectionFailure, e.to_string());
                                return 1;
                            }
                        }
                    }
                }
                if let (Some(p), Some(s)) = (&self.src_pub, &self.src_sub) {
                    if self.src_response_channel.contains(":0") {
                        let resolved = aeron_common::counters::resolve_wildcard_channel(
                            &aeron.counters_reader(),
                            s.channel_status_id(),
                            &self.src_response_channel,
                        );
                        if resolved.contains(":0") {
                            return work;
                        }
                        self.src_response_channel = resolved;
                    }
                    if p.is_connected() && p.available_window() > 0 {
                        let corr = aeron.next_correlation_id();
                        self.active_corr_id = corr;
                        let creds = if self.encoded_credentials.is_empty() {
                            self.credentials_supplier.encoded_credentials()
                        } else {
                            self.encoded_credentials.clone()
                        };
                        AuthConnectRequest {
                            correlation_id: corr,
                            response_stream_id: self.src_control_stream_id + 1,
                            version: PROTOCOL_SEMANTIC_VERSION,
                            response_channel: self.src_response_channel.clone(),
                            encoded_credentials: creds,
                            client_info: "aeron-archive-replication-rust".into(),
                        }
                        .encode(&mut self.encode_buf);
                        match self.offer_to_source() {
                            Ok(true) => {
                                self.deadline_ms = now_ms + self.timeout_ms;
                                self.state = ReplicationState::AwaitChallengeOrConnect;
                                work += 1;
                            }
                            Ok(false) => {}
                            Err(e) => {
                                self.fail(ArchiveErrorCode::ReplicationConnectionFailure, e.to_string());
                                return 1;
                            }
                        }
                    }
                }
            }
            ReplicationState::AwaitChallengeOrConnect => {
                self.poll_source_events();
                let events = std::mem::take(&mut self.poll_events);
                for ev in &events {
                    if ev.len() < SBE_MESSAGE_HEADER_LENGTH {
                        continue;
                    }
                    if let Ok(hdr) = SbeMessageHeader::decode(ev) {
                        if hdr.template_id == TEMPLATE_CHALLENGE {
                            if let Ok(ch) = Challenge::decode(ev) {
                                if ch.correlation_id == self.active_corr_id {
                                    let corr = aeron.next_correlation_id();
                                    self.active_corr_id = corr;
                                    ChallengeResponse {
                                        control_session_id: ch.control_session_id,
                                        correlation_id: corr,
                                        encoded_credentials: self
                                            .credentials_supplier
                                            .on_challenge(&ch.encoded_challenge),
                                    }
                                    .encode(&mut self.encode_buf);
                                    match self.offer_to_source() {
                                        Ok(true) => {
                                            self.deadline_ms = now_ms + self.timeout_ms;
                                        }
                                        Ok(false) => {
                                            self.pending_send = true;
                                            break;
                                        }
                                        Err(e) => {
                                            self.fail(
                                                ArchiveErrorCode::ReplicationConnectionFailure,
                                                e.to_string(),
                                            );
                                            return 1;
                                        }
                                    }
                                }
                            }
                        } else if hdr.template_id == TEMPLATE_CONTROL_RESPONSE {
                            if let Ok(cr) = ControlResponse::decode(ev) {
                                if cr.correlation_id == self.active_corr_id {
                                    if cr.code != ControlResponseCode::Ok {
                                        self.fail(
                                            ArchiveErrorCode::from_i32(cr.relevant_id as i32),
                                            cr.error_message,
                                        );
                                        return 1;
                                    }
                                    self.src_control_session_id = cr.control_session_id;
                                    self.last_keep_alive_ms = now_ms;
                                    let corr = aeron.next_correlation_id();
                                    self.active_corr_id = corr;
                                    RecordingIdRequest {
                                        control_session_id: self.src_control_session_id,
                                        correlation_id: corr,
                                        recording_id: self.src_recording_id,
                                    }
                                    .encode(crate::codecs::TEMPLATE_LIST_RECORDING_REQUEST, &mut self.encode_buf);
                                    match self.offer_to_source() {
                                        Ok(true) => {}
                                        Ok(false) => {
                                            self.pending_send = true;
                                        }
                                        Err(e) => {
                                            self.fail(
                                                ArchiveErrorCode::ReplicationConnectionFailure,
                                                e.to_string(),
                                            );
                                            return 1;
                                        }
                                    }
                                    self.deadline_ms = now_ms + self.timeout_ms;
                                    self.state = ReplicationState::QueryRecording;
                                    work += 1;
                                    break;
                                }
                            }
                        }
                    }
                }
                self.return_poll_events(events);
            }
            ReplicationState::QueryRecording => {
                self.poll_source_events();
                let events = std::mem::take(&mut self.poll_events);
                for ev in &events {
                    if let Ok(hdr) = SbeMessageHeader::decode(ev) {
                        if hdr.template_id == TEMPLATE_RECORDING_DESCRIPTOR {
                            if let Ok(desc) = RecordingDescriptor::decode(ev) {
                                if desc.control_session_id == self.src_control_session_id
                                    && desc.correlation_id == self.active_corr_id
                                {
                                    self.src_desc = Some(desc);
                                    let corr = aeron.next_correlation_id();
                                    self.active_corr_id = corr;
                                    RecordingIdRequest {
                                        control_session_id: self.src_control_session_id,
                                        correlation_id: corr,
                                        recording_id: self.src_recording_id,
                                    }
                                    .encode(
                                        crate::codecs::TEMPLATE_MAX_RECORDED_POSITION_REQUEST,
                                        &mut self.encode_buf,
                                    );
                                    match self.offer_to_source() {
                                        Ok(true) => {}
                                        Ok(false) => {
                                            self.pending_send = true;
                                        }
                                        Err(e) => {
                                            self.fail(
                                                ArchiveErrorCode::ReplicationConnectionFailure,
                                                e.to_string(),
                                            );
                                            return 1;
                                        }
                                    }
                                    self.deadline_ms = now_ms + self.timeout_ms;
                                    self.state = ReplicationState::QueryMaxPosition;
                                    work += 1;
                                    break;
                                }
                            }
                        } else if hdr.template_id == TEMPLATE_CONTROL_RESPONSE {
                            if let Ok(cr) = ControlResponse::decode(ev) {
                                if cr.control_session_id == self.src_control_session_id
                                    && cr.correlation_id == self.active_corr_id
                                    && cr.code != ControlResponseCode::Ok
                                {
                                    self.fail(ArchiveErrorCode::UnknownRecording, cr.error_message);
                                    return 1;
                                }
                            }
                        }
                    }
                }
                self.return_poll_events(events);
            }
            ReplicationState::QueryMaxPosition => {
                self.poll_source_events();
                let events = std::mem::take(&mut self.poll_events);
                for ev in &events {
                    if let Ok(hdr) = SbeMessageHeader::decode(ev) {
                        if hdr.template_id == TEMPLATE_CONTROL_RESPONSE {
                            if let Ok(cr) = ControlResponse::decode(ev) {
                                if cr.correlation_id == self.active_corr_id
                                    && cr.control_session_id == self.src_control_session_id
                                {
                                    if cr.code != ControlResponseCode::Ok {
                                        self.fail(
                                            ArchiveErrorCode::from_i32(cr.relevant_id as i32),
                                            cr.error_message,
                                        );
                                        return 1;
                                    }
                                    self.src_max_position = cr.relevant_id;
                                    let desc = self.src_desc.clone().unwrap();
                                    if self.dst_recording_id == NULL_RECORDING_ID {
                                        self.replay_position = desc.start_position;
                                    }
                                    let effective_replay_channel = if !self.replication_channel.is_empty() {
                                        self.replication_channel.clone()
                                    } else {
                                        desc.stripped_channel.clone()
                                    };
                                    let mut replay_uri = match ChannelUri::parse(&effective_replay_channel) {
                                        Ok(u) => u,
                                        Err(e) => {
                                            self.fail(ArchiveErrorCode::Generic, e.to_string());
                                            return 1;
                                        }
                                    };
                                    if self.replication_session_id != NULL_VALUE {
                                        if let Err(e) = replay_uri.put(
                                            SESSION_ID_PARAM_NAME,
                                            self.replication_session_id.to_string(),
                                        ) {
                                            self.fail(ArchiveErrorCode::Generic, e.to_string());
                                            return 1;
                                        }
                                    }
                                    let local_sub_channel = if !self.live_destination.is_empty() {
                                        let mut u = replay_uri.clone();
                                        if let Err(e) = u.put(MDC_CONTROL_MODE_PARAM_NAME, "manual") {
                                            self.fail(ArchiveErrorCode::Generic, e.to_string());
                                            return 1;
                                        }
                                        u.remove(ENDPOINT_PARAM_NAME);
                                        u.to_string()
                                    } else {
                                        replay_uri.to_string()
                                    };

                                    self.actions.push(ReplicationAction::CreateOrExtendRecording {
                                        src_desc: Box::new(desc.clone()),
                                        dst_recording_id: self.dst_recording_id,
                                        channel: local_sub_channel,
                                        stream_id: desc.stream_id,
                                        replay_destination: replay_uri.to_string(),
                                        live_destination: self.live_destination.clone(),
                                        channel_tag_id: self.channel_tag_id,
                                        subscription_tag_id: self.subscription_tag_id,
                                        auto_stop: self.live_destination.is_empty(),
                                    });
                                    self.state = ReplicationState::RequestReplay;
                                    work += 1;
                                    break;
                                }
                            }
                        }
                    }
                }
                self.return_poll_events(events);
            }
            ReplicationState::RequestReplay => {
                if !self.local_subscription_ready {
                    return 0;
                }
                if !self.replay_requested {
                    let desc = self.src_desc.as_ref().unwrap();
                    let effective_replay_channel = if !self.replication_channel.is_empty() {
                        self.replication_channel.clone()
                    } else {
                        desc.stripped_channel.clone()
                    };
                    let mut replay_uri = match ChannelUri::parse(&effective_replay_channel) {
                        Ok(u) => u,
                        Err(e) => {
                            self.fail(ArchiveErrorCode::Generic, e.to_string());
                            return 1;
                        }
                    };
                    if self.replication_session_id != NULL_VALUE {
                        if let Err(e) = replay_uri.put(
                            SESSION_ID_PARAM_NAME,
                            self.replication_session_id.to_string(),
                        ) {
                            self.fail(ArchiveErrorCode::Generic, e.to_string());
                            return 1;
                        }
                    }

                    let is_live_follow =
                        self.stop_position == NULL_POSITION && !self.live_destination.is_empty();
                    let length = if self.stop_position != NULL_POSITION {
                        self.stop_position - self.replay_position
                    } else if self.live_destination.is_empty() {
                        if self.src_max_position == NULL_POSITION {
                            self.fail(
                                ArchiveErrorCode::ReplicationConnectionFailure,
                                "source max position unavailable for static replication",
                            );
                            return 1;
                        }
                        self.src_max_position - self.replay_position
                    } else {
                        REPLAY_ALL_AND_FOLLOW
                    };

                    if !is_live_follow {
                        if length < 0 {
                            self.fail(
                                ArchiveErrorCode::Generic,
                                format!(
                                    "invalid replication bounds: replay_position={} target={}",
                                    self.replay_position,
                                    self.replay_position + length
                                ),
                            );
                            return 1;
                        }
                        if length == 0 {
                            self.actions.push(ReplicationAction::Signal {
                                recording_id: self.local_recording_id,
                                subscription_id: self.local_subscription_id,
                                position: self.replay_position,
                                signal: RecordingSignal::Sync,
                            });
                            self.actions.push(ReplicationAction::Signal {
                                recording_id: self.local_recording_id,
                                subscription_id: self.local_subscription_id,
                                position: self.replay_position,
                                signal: RecordingSignal::ReplicateEnd,
                            });
                            self.actions.push(ReplicationAction::Completed);
                            self.close_source_handles();
                            self.state = ReplicationState::Done;
                            return 1;
                        }
                    }

                    let corr = aeron.next_correlation_id();
                    self.active_corr_id = corr;
                    ReplayRequest {
                        control_session_id: self.src_control_session_id,
                        correlation_id: corr,
                        recording_id: self.src_recording_id,
                        position: self.replay_position,
                        length,
                        replay_stream_id: desc.stream_id,
                        file_io_max_length: self.file_io_max_length,
                        replay_token: NULL_VALUE as i64,
                        replay_channel: replay_uri.to_string(),
                    }
                    .encode(&mut self.encode_buf);
                    match self.offer_to_source() {
                        Ok(true) => {
                            self.replay_requested = true;
                            self.deadline_ms = now_ms + self.timeout_ms;
                            work += 1;
                        }
                        Ok(false) => {}
                        Err(e) => {
                            self.fail(
                                ArchiveErrorCode::ReplicationConnectionFailure,
                                e.to_string(),
                            );
                            return 1;
                        }
                    }
                } else {
                    self.poll_source_events();
                    let events = std::mem::take(&mut self.poll_events);
                    for ev in &events {
                        if let Ok(hdr) = SbeMessageHeader::decode(ev) {
                            if hdr.template_id == TEMPLATE_CONTROL_RESPONSE {
                                if let Ok(cr) = ControlResponse::decode(ev) {
                                    if cr.control_session_id == self.src_control_session_id
                                        && cr.correlation_id == self.active_corr_id
                                    {
                                        if cr.code != ControlResponseCode::Ok {
                                            self.fail(
                                                ArchiveErrorCode::from_i32(cr.relevant_id as i32),
                                                cr.error_message,
                                            );
                                            return 1;
                                        }
                                        self.src_replay_session_id = cr.relevant_id;
                                        self.state = ReplicationState::Replicating;
                                        work += 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    self.return_poll_events(events);
                }
            }
            ReplicationState::Replicating => {
                if self.local_stopped {
                    self.actions.push(ReplicationAction::Signal {
                        recording_id: self.local_recording_id,
                        subscription_id: self.local_subscription_id,
                        position: self.replay_position,
                        signal: RecordingSignal::Sync,
                    });
                    self.actions.push(ReplicationAction::Signal {
                        recording_id: self.local_recording_id,
                        subscription_id: self.local_subscription_id,
                        position: self.replay_position,
                        signal: RecordingSignal::ReplicateEnd,
                    });
                    self.actions.push(ReplicationAction::Completed);
                    self.close_source_handles();
                    self.state = ReplicationState::Done;
                    work += 1;
                } else if !self.live_destination.is_empty()
                    && self.src_max_position != NULL_POSITION
                    && self.replay_position >= self.src_max_position
                {
                    self.actions.push(ReplicationAction::Signal {
                        recording_id: self.local_recording_id,
                        subscription_id: self.local_subscription_id,
                        position: self.replay_position,
                        signal: RecordingSignal::Merge,
                    });
                    self.state = ReplicationState::AwaitStopOrLive;
                    work += 1;
                }
            }
            ReplicationState::AwaitStopOrLive => {
                if self.local_stopped {
                    self.actions.push(ReplicationAction::Signal {
                        recording_id: self.local_recording_id,
                        subscription_id: self.local_subscription_id,
                        position: self.replay_position,
                        signal: RecordingSignal::ReplicateEnd,
                    });
                    self.actions.push(ReplicationAction::Completed);
                    self.close_source_handles();
                    self.state = ReplicationState::Done;
                    work += 1;
                }
            }
            ReplicationState::Done => {}
        }

        if self.state != ReplicationState::Done
            && self.src_control_session_id != NULL_VALUE as i64
            && !self.pending_send
            && now_ms.saturating_sub(self.last_keep_alive_ms) >= self.keep_alive_interval_ms
        {
            if let Some(p) = &mut self.src_pub {
                KeepAliveRequest {
                    control_session_id: self.src_control_session_id,
                    correlation_id: 0,
                }
                .encode(&mut self.encode_buf);
                if p.offer(&self.encode_buf).is_ok() {
                    self.last_keep_alive_ms = now_ms;
                    work += 1;
                }
            }
        }

        let _ = CONTROL_MODE_RESPONSE;
        work
    }
}
