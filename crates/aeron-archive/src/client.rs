use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_client::{
    Aeron, ConcurrentPublication, Context as ClientContext, ControlledAction, ExclusivePublication,
    Image, Subscription,
};
use aeron_common::bitutil::{
    semantic_version_major, semantic_version_to_string, NULL_VALUE, NULL_VALUE_I64,
};
use aeron_common::channel_uri::{
    ChannelUri, ENDPOINT_PARAM_NAME, EOS_PARAM_NAME, LINGER_PARAM_NAME,
    MDC_CONTROL_MODE_MANUAL, MDC_CONTROL_MODE_PARAM_NAME, SESSION_ID_PARAM_NAME,
};
use aeron_common::concurrent::CountersReader;
use aeron_common::error::OfferError;

use crate::archive::SessionAssembler;
use crate::codecs::{
    AuthConnectRequest, BoundedReplayRequest, Challenge, ChallengeResponse, CloseSessionRequest,
    ControlResponse, ControlResponseCode, ExtendRecordingRequest, FindLastMatchingRecordingRequest,
    KeepAliveRequest, ListRecordingSubscriptionsRequest, ListRecordingsForUriRequest,
    ListRecordingsRequest, MigrateSegmentsRequest, Ping, RecordingDescriptor, RecordingIdRequest,
    RecordingPositionValueRequest, RecordingProgress, RecordingSignalEvent, RecordingStarted,
    RecordingStopped, RecordingSubscriptionDescriptor, ReplayRequest, ReplicateRequest,
    SbeMessageHeader, SourceLocation, StartRecordingRequest, StopRecordingByIdentityRequest,
    StopRecordingRequest, StopRecordingSubscriptionRequest, StopReplayRequest,
    UpdateChannelRequest, ARCHIVE_SCHEMA_ID, CONTROL_RESPONSE_STREAM_ID_DEFAULT,
    CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT, NULL_LENGTH, NULL_POSITION,
    NULL_RECORDING_ID, PROTOCOL_SEMANTIC_VERSION, REPLAY_ALL_AND_FOLLOW,
    TEMPLATE_ATTACH_SEGMENTS_REQUEST, TEMPLATE_CHALLENGE, TEMPLATE_CONTROL_RESPONSE,
    TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST, TEMPLATE_DETACH_SEGMENTS_REQUEST,
    TEMPLATE_LIST_RECORDING_REQUEST, TEMPLATE_MAX_RECORDED_POSITION_REQUEST,
    TEMPLATE_PURGE_RECORDING_REQUEST, TEMPLATE_PURGE_SEGMENTS_REQUEST,
    TEMPLATE_RECORDING_DESCRIPTOR, TEMPLATE_RECORDING_POSITION_REQUEST,
    TEMPLATE_RECORDING_PROGRESS, TEMPLATE_RECORDING_SIGNAL_EVENT, TEMPLATE_RECORDING_STARTED,
    TEMPLATE_RECORDING_STOPPED, TEMPLATE_RECORDING_SUBSCRIPTION_DESCRIPTOR,
    TEMPLATE_REPLAY_TOKEN_REQUEST, TEMPLATE_START_POSITION_REQUEST,
    TEMPLATE_STOP_ALL_REPLAYS_REQUEST, TEMPLATE_STOP_POSITION_REQUEST,
    TEMPLATE_STOP_REPLICATION_REQUEST, TEMPLATE_TRUNCATE_RECORDING_REQUEST,
    PROTOCOL_MAJOR_VERSION, PROTOCOL_VERSION_WITH_ARCHIVE_ID,
};
use crate::counters::{RecordingPos, NULL_COUNTER_ID};
use crate::error::{ArchiveError, ArchiveErrorCode, Result};
use crate::security::{CredentialsSupplier, NullCredentialsSupplier};

const FRAGMENT_LIMIT: usize = 32;

/// Optional parameters for `AeronArchive::start_replay` and `replay`.
#[derive(Debug, Clone)]
pub struct ReplayParams {
    pub bounding_limit_counter_id: i32,
    pub file_io_max_length: i32,
    pub position: i64,
    pub length: i64,
    pub replay_token: i64,
    pub subscription_registration_id: i64,
}

impl Default for ReplayParams {
    fn default() -> Self {
        Self {
            bounding_limit_counter_id: NULL_COUNTER_ID,
            file_io_max_length: NULL_VALUE,
            position: NULL_POSITION,
            length: NULL_LENGTH,
            replay_token: NULL_VALUE_I64,
            subscription_registration_id: NULL_VALUE_I64,
        }
    }
}

impl ReplayParams {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn position(mut self, pos: i64) -> Self {
        self.position = pos;
        self
    }

    pub fn length(mut self, len: i64) -> Self {
        self.length = len;
        self
    }

    pub fn bounding_limit_counter_id(mut self, id: i32) -> Self {
        self.bounding_limit_counter_id = id;
        self
    }

    pub fn file_io_max_length(mut self, len: i32) -> Self {
        self.file_io_max_length = len;
        self
    }

    pub fn replay_token(mut self, token: i64) -> Self {
        self.replay_token = token;
        self
    }
}

/// Optional parameters for `AeronArchive::replicate`.
#[derive(Debug, Clone)]
pub struct ReplicationParams {
    pub stop_position: i64,
    pub dst_recording_id: i64,
    pub channel_tag_id: i64,
    pub subscription_tag_id: i64,
    pub file_io_max_length: i32,
    pub replication_session_id: i32,
    pub live_destination: String,
    pub replication_channel: String,
    pub src_response_channel: String,
    pub encoded_credentials: Vec<u8>,
}

impl Default for ReplicationParams {
    fn default() -> Self {
        Self {
            stop_position: NULL_POSITION,
            dst_recording_id: NULL_RECORDING_ID,
            channel_tag_id: NULL_VALUE_I64,
            subscription_tag_id: NULL_VALUE_I64,
            file_io_max_length: NULL_VALUE,
            replication_session_id: NULL_VALUE,
            live_destination: String::new(),
            replication_channel: String::new(),
            src_response_channel: String::new(),
            encoded_credentials: Vec::new(),
        }
    }
}

impl ReplicationParams {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop_position(mut self, pos: i64) -> Self {
        self.stop_position = pos;
        self
    }

    pub fn dst_recording_id(mut self, id: i64) -> Self {
        self.dst_recording_id = id;
        self
    }

    pub fn live_destination(mut self, dest: impl Into<String>) -> Self {
        self.live_destination = dest.into();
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

    pub fn channel_tag_id(mut self, tag: i64) -> Self {
        self.channel_tag_id = tag;
        self
    }

    pub fn subscription_tag_id(mut self, tag: i64) -> Self {
        self.subscription_tag_id = tag;
        self
    }

    pub fn file_io_max_length(mut self, len: i32) -> Self {
        self.file_io_max_length = len;
        self
    }

    pub fn replication_session_id(mut self, sid: i32) -> Self {
        self.replication_session_id = sid;
        self
    }

    pub fn encoded_credentials(mut self, creds: Vec<u8>) -> Self {
        self.encoded_credentials = creds;
        self
    }
}

/// Low-level SBE request encoder publishing control messages to an Archive.
pub struct ArchiveProxy {
    publication: ExclusivePublication,
    aeron: Option<Arc<Aeron>>,
    buf: Vec<u8>,
    connect_timeout_ns: u64,
}

impl ArchiveProxy {
    pub fn new(publication: ExclusivePublication, connect_timeout_ns: u64) -> Self {
        Self {
            publication,
            aeron: None,
            buf: Vec::with_capacity(512),
            connect_timeout_ns,
        }
    }

    pub fn with_aeron(mut self, aeron: Arc<Aeron>) -> Self {
        self.aeron = Some(aeron);
        self
    }

    pub fn publication(&self) -> &ExclusivePublication {
        &self.publication
    }

    fn offer_with_retry(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_nanos(self.connect_timeout_ns);
        loop {
            if let Some(aeron) = &self.aeron {
                aeron.conductor_do_work();
            }
            match self.publication.offer(&self.buf) {
                Ok(_) => return Ok(()),
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ArchiveError::Timeout(
                            "timed out offering archive control request".into(),
                        ));
                    }
                    std::thread::yield_now();
                }
                Err(OfferError::Closed) => return Err(ArchiveError::Closed),
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(ArchiveError::Codec(
                        "archive control publication max position exceeded".into(),
                    ))
                }
            }
        }
    }

    pub fn connect(
        &mut self,
        correlation_id: i64,
        response_channel: &str,
        response_stream_id: i32,
        encoded_credentials: &[u8],
    ) -> Result<()> {
        self.buf.clear();
        AuthConnectRequest {
            correlation_id,
            response_stream_id,
            version: PROTOCOL_SEMANTIC_VERSION,
            response_channel: response_channel.to_string(),
            encoded_credentials: encoded_credentials.to_vec(),
            client_info: "aeron-archive-client-rust".to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn challenge_response(
        &mut self,
        encoded_credentials: &[u8],
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ChallengeResponse {
            control_session_id,
            correlation_id,
            encoded_credentials: encoded_credentials.to_vec(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn close_session(&mut self, control_session_id: i64) -> Result<()> {
        self.buf.clear();
        CloseSessionRequest { control_session_id }.encode(&mut self.buf);
        let _ = self.publication.offer(&self.buf);
        Ok(())
    }

    pub fn keep_alive(&mut self, correlation_id: i64, control_session_id: i64) -> Result<()> {
        self.buf.clear();
        KeepAliveRequest {
            control_session_id,
            correlation_id,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn ping(&mut self, control_session_id: i64) -> Result<()> {
        self.buf.clear();
        Ping { control_session_id }.encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn start_recording(
        &mut self,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
        auto_stop: bool,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        StartRecordingRequest {
            control_session_id,
            correlation_id,
            stream_id,
            source_location,
            auto_stop,
            channel: channel.to_string(),
        }
        .encode_v2(&mut self.buf);
        self.offer_with_retry()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn extend_recording(
        &mut self,
        recording_id: i64,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
        auto_stop: bool,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ExtendRecordingRequest {
            control_session_id,
            correlation_id,
            recording_id,
            stream_id,
            source_location,
            auto_stop,
            channel: channel.to_string(),
        }
        .encode_v2(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn stop_recording(
        &mut self,
        channel: &str,
        stream_id: i32,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        StopRecordingRequest {
            control_session_id,
            correlation_id,
            stream_id,
            channel: channel.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn stop_recording_subscription(
        &mut self,
        subscription_id: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        StopRecordingSubscriptionRequest {
            control_session_id,
            correlation_id,
            subscription_id,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn stop_recording_by_identity(
        &mut self,
        recording_id: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        StopRecordingByIdentityRequest {
            control_session_id,
            correlation_id,
            recording_id,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn replay(
        &mut self,
        recording_id: i64,
        position: i64,
        length: i64,
        replay_channel: &str,
        replay_stream_id: i32,
        file_io_max_length: i32,
        replay_token: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ReplayRequest {
            control_session_id,
            correlation_id,
            recording_id,
            position,
            length,
            replay_stream_id,
            file_io_max_length,
            replay_token,
            replay_channel: replay_channel.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn bounded_replay(
        &mut self,
        recording_id: i64,
        position: i64,
        length: i64,
        limit_counter_id: i32,
        replay_stream_id: i32,
        replay_channel: &str,
        file_io_max_length: i32,
        replay_token: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        BoundedReplayRequest {
            control_session_id,
            correlation_id,
            recording_id,
            position,
            length,
            limit_counter_id,
            replay_stream_id,
            file_io_max_length,
            replay_token,
            replay_channel: replay_channel.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn stop_replay(
        &mut self,
        replay_session_id: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        StopReplayRequest {
            control_session_id,
            correlation_id,
            replay_session_id,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn list_recordings(
        &mut self,
        from_recording_id: i64,
        record_count: i32,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ListRecordingsRequest {
            control_session_id,
            correlation_id,
            from_recording_id,
            record_count,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn list_recordings_for_uri(
        &mut self,
        from_recording_id: i64,
        record_count: i32,
        channel_fragment: &str,
        stream_id: i32,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ListRecordingsForUriRequest {
            control_session_id,
            correlation_id,
            from_recording_id,
            record_count,
            stream_id,
            channel: channel_fragment.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn find_last_matching_recording(
        &mut self,
        min_recording_id: i64,
        channel_fragment: &str,
        stream_id: i32,
        session_id: i32,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        FindLastMatchingRecordingRequest {
            control_session_id,
            correlation_id,
            min_recording_id,
            session_id,
            stream_id,
            channel: channel_fragment.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_recording_subscriptions(
        &mut self,
        pseudo_index: i32,
        subscription_count: i32,
        channel_fragment: &str,
        stream_id: i32,
        apply_stream_id: bool,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ListRecordingSubscriptionsRequest {
            control_session_id,
            correlation_id,
            pseudo_index,
            subscription_count,
            apply_stream_id,
            stream_id,
            channel: channel_fragment.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn send_recording_id_request(
        &mut self,
        template_id: u16,
        recording_id: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        RecordingIdRequest {
            control_session_id,
            correlation_id,
            recording_id,
        }
        .encode(template_id, &mut self.buf);
        self.offer_with_retry()
    }

    pub fn send_recording_position_request(
        &mut self,
        template_id: u16,
        recording_id: i64,
        position: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        RecordingPositionValueRequest {
            control_session_id,
            correlation_id,
            recording_id,
            position,
        }
        .encode(template_id, &mut self.buf);
        self.offer_with_retry()
    }

    pub fn migrate_segments(
        &mut self,
        src_recording_id: i64,
        dst_recording_id: i64,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        MigrateSegmentsRequest {
            control_session_id,
            correlation_id,
            src_recording_id,
            dst_recording_id,
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn update_channel(
        &mut self,
        recording_id: i64,
        new_channel: &str,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        UpdateChannelRequest {
            control_session_id,
            correlation_id,
            recording_id,
            channel: new_channel.to_string(),
        }
        .encode(&mut self.buf);
        self.offer_with_retry()
    }

    pub fn replicate(
        &mut self,
        src_recording_id: i64,
        src_control_stream_id: i32,
        src_control_channel: &str,
        params: &ReplicationParams,
        correlation_id: i64,
        control_session_id: i64,
    ) -> Result<()> {
        self.buf.clear();
        ReplicateRequest {
            control_session_id,
            correlation_id,
            src_recording_id,
            stop_position: params.stop_position,
            channel_tag_id: params.channel_tag_id,
            subscription_tag_id: params.subscription_tag_id,
            src_control_stream_id,
            file_io_max_length: params.file_io_max_length,
            replication_session_id: params.replication_session_id,
            dst_recording_id: params.dst_recording_id,
            src_control_channel: src_control_channel.to_string(),
            live_destination: params.live_destination.clone(),
            replication_channel: params.replication_channel.clone(),
            encoded_credentials: params.encoded_credentials.clone(),
            src_response_channel: params.src_response_channel.clone(),
        }
        .encode_v2(&mut self.buf);
        self.offer_with_retry()
    }
}

/// Decoded inbound control-response messages buffered by `ControlResponsePoller`.
#[derive(Debug, Clone)]
pub enum ControlEvent {
    Response(ControlResponse),
    Challenge(Challenge),
    RecordingSignal(RecordingSignalEvent),
}

pub struct ControlResponsePoller {
    subscription: Subscription,
    assembler: SessionAssembler,
    events: VecDeque<ControlEvent>,
}

impl ControlResponsePoller {
    pub fn new(subscription: Subscription) -> Self {
        Self {
            subscription,
            assembler: SessionAssembler::new(),
            events: VecDeque::new(),
        }
    }

    pub fn subscription(&self) -> &Subscription {
        &self.subscription
    }

    pub fn poll(&mut self) -> usize {
        let events = &mut self.events;
        self.assembler
            .poll(&self.subscription, FRAGMENT_LIMIT, |full| {
                if let Ok(sh) = SbeMessageHeader::decode(full) {
                    if sh.schema_id != ARCHIVE_SCHEMA_ID {
                        return;
                    }
                    match sh.template_id {
                        TEMPLATE_CONTROL_RESPONSE => {
                            if let Ok(r) = ControlResponse::decode(full) {
                                events.push_back(ControlEvent::Response(r));
                            }
                        }
                        TEMPLATE_CHALLENGE => {
                            if let Ok(c) = Challenge::decode(full) {
                                events.push_back(ControlEvent::Challenge(c));
                            }
                        }
                        TEMPLATE_RECORDING_SIGNAL_EVENT => {
                            if let Ok(sig) = RecordingSignalEvent::decode(full) {
                                events.push_back(ControlEvent::RecordingSignal(sig));
                            }
                        }
                        _ => {}
                    }
                }
            })
    }

    pub fn pop_event(&mut self) -> Option<ControlEvent> {
        self.events.pop_front()
    }
}

/// Polls recording descriptors and subscription descriptors returned from catalog listing commands.
pub struct RecordingDescriptorPoller {
    control_session_id: i64,
    correlation_id: i64,
    pub descriptors: Vec<RecordingDescriptor>,
    pub subscription_descriptors: Vec<RecordingSubscriptionDescriptor>,
    pub signals: Vec<RecordingSignalEvent>,
    pub error: Option<ControlResponse>,
    pub is_dispatch_complete: bool,
}

impl RecordingDescriptorPoller {
    pub fn new(control_session_id: i64, correlation_id: i64) -> Self {
        Self {
            control_session_id,
            correlation_id,
            descriptors: Vec::new(),
            subscription_descriptors: Vec::new(),
            signals: Vec::new(),
            error: None,
            is_dispatch_complete: false,
        }
    }

    pub fn on_fragment(&mut self, full: &[u8]) {
        let Ok(sh) = SbeMessageHeader::decode(full) else {
            return;
        };
        if sh.schema_id != ARCHIVE_SCHEMA_ID {
            return;
        }
        match sh.template_id {
            TEMPLATE_RECORDING_DESCRIPTOR => {
                if let Ok(d) = RecordingDescriptor::decode(full) {
                    if d.control_session_id == self.control_session_id
                        && d.correlation_id == self.correlation_id
                    {
                        self.descriptors.push(d);
                    }
                }
            }
            TEMPLATE_RECORDING_SUBSCRIPTION_DESCRIPTOR => {
                if let Ok(d) = RecordingSubscriptionDescriptor::decode(full) {
                    if d.control_session_id == self.control_session_id
                        && d.correlation_id == self.correlation_id
                    {
                        self.subscription_descriptors.push(d);
                    }
                }
            }
            TEMPLATE_CONTROL_RESPONSE => {
                if let Ok(r) = ControlResponse::decode(full) {
                    if r.control_session_id == self.control_session_id
                        && r.correlation_id == self.correlation_id
                    {
                        if matches!(
                            r.code,
                            ControlResponseCode::RecordingUnknown
                                | ControlResponseCode::SubscriptionUnknown
                        ) {
                            self.is_dispatch_complete = true;
                        } else {
                            self.error = Some(r);
                            self.is_dispatch_complete = true;
                        }
                    }
                }
            }
            TEMPLATE_RECORDING_SIGNAL_EVENT => {
                if let Ok(s) = RecordingSignalEvent::decode(full) {
                    if s.control_session_id == self.control_session_id {
                        self.signals.push(s);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Polls archive recording lifecycle events from `recording_events_channel`.
#[derive(Debug, Clone)]
pub enum RecordingEvent {
    Started(RecordingStarted),
    Progress(RecordingProgress),
    Stopped(RecordingStopped),
}

pub struct RecordingEventsPoller {
    subscription: Subscription,
    assembler: SessionAssembler,
    events: VecDeque<RecordingEvent>,
}

impl RecordingEventsPoller {
    pub fn new(subscription: Subscription) -> Self {
        Self {
            subscription,
            assembler: SessionAssembler::new(),
            events: VecDeque::new(),
        }
    }

    pub fn poll(&mut self) -> usize {
        let events = &mut self.events;
        self.assembler
            .poll(&self.subscription, FRAGMENT_LIMIT, |full| {
                if let Ok(sh) = SbeMessageHeader::decode(full) {
                    if sh.schema_id != ARCHIVE_SCHEMA_ID {
                        return;
                    }
                    match sh.template_id {
                        TEMPLATE_RECORDING_STARTED => {
                            if let Ok(ev) = RecordingStarted::decode(full) {
                                events.push_back(RecordingEvent::Started(ev));
                            }
                        }
                        TEMPLATE_RECORDING_PROGRESS => {
                            if let Ok(ev) = RecordingProgress::decode(full) {
                                events.push_back(RecordingEvent::Progress(ev));
                            }
                        }
                        TEMPLATE_RECORDING_STOPPED => {
                            if let Ok(ev) = RecordingStopped::decode(full) {
                                events.push_back(RecordingEvent::Stopped(ev));
                            }
                        }
                        _ => {}
                    }
                }
            })
    }

    pub fn pop_event(&mut self) -> Option<RecordingEvent> {
        self.events.pop_front()
    }
}

/// Configuration for connecting an `AeronArchive` client.
#[derive(Clone)]
pub struct AeronArchiveContext {
    pub aeron_directory_name: String,
    pub aeron: Option<Arc<Aeron>>,
    pub control_request_channel: String,
    pub control_request_stream_id: i32,
    pub control_response_channel: String,
    pub control_response_stream_id: i32,
    pub recording_events_channel: String,
    pub recording_events_stream_id: i32,
    pub message_timeout_ns: u64,
    pub credentials_supplier: Arc<dyn CredentialsSupplier>,
}

impl Default for AeronArchiveContext {
    fn default() -> Self {
        Self::new()
    }
}

impl AeronArchiveContext {
    pub fn new() -> Self {
        Self {
            aeron_directory_name: aeron_common::channel_uri::default_aeron_dir()
                .to_string_lossy()
                .into_owned(),
            aeron: None,
            control_request_channel: aeron_common::channel_uri::IPC_CHANNEL.to_string(),
            control_request_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            control_response_channel: aeron_common::channel_uri::IPC_CHANNEL.to_string(),
            control_response_stream_id: CONTROL_RESPONSE_STREAM_ID_DEFAULT,
            recording_events_channel: String::new(),
            recording_events_stream_id: crate::codecs::RECORDING_EVENTS_STREAM_ID_DEFAULT,
            message_timeout_ns: 10_000_000_000,
            credentials_supplier: Arc::new(NullCredentialsSupplier),
        }
    }

    pub fn aeron_directory_name(mut self, dir: impl Into<String>) -> Self {
        self.aeron_directory_name = dir.into();
        self
    }

    pub fn aeron(mut self, aeron: Arc<Aeron>) -> Self {
        self.aeron = Some(aeron);
        self
    }

    pub fn control_request_channel(mut self, ch: impl Into<String>) -> Self {
        self.control_request_channel = ch.into();
        self
    }

    pub fn control_request_stream_id(mut self, id: i32) -> Self {
        self.control_request_stream_id = id;
        self
    }

    pub fn control_response_channel(mut self, ch: impl Into<String>) -> Self {
        self.control_response_channel = ch.into();
        self
    }

    pub fn control_response_stream_id(mut self, id: i32) -> Self {
        self.control_response_stream_id = id;
        self
    }

    pub fn recording_events_channel(mut self, ch: impl Into<String>) -> Self {
        self.recording_events_channel = ch.into();
        self
    }

    pub fn recording_events_stream_id(mut self, id: i32) -> Self {
        self.recording_events_stream_id = id;
        self
    }

    pub fn message_timeout_ns(mut self, ns: u64) -> Self {
        self.message_timeout_ns = ns;
        self
    }

    pub fn credentials_supplier(mut self, supplier: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = supplier;
        self
    }
}

/// High-level client handle connected to an `Archive` instance.
pub struct AeronArchive {
    ctx: AeronArchiveContext,
    aeron: Arc<Aeron>,
    owns_aeron: bool,
    proxy: ArchiveProxy,
    poller: ControlResponsePoller,
    control_session_id: i64,
    archive_id: i64,
    signals: VecDeque<RecordingSignalEvent>,
    closed: bool,
}

impl AeronArchive {
    pub fn connect(ctx: AeronArchiveContext) -> Result<Self> {
        let (aeron, owns_aeron) = match &ctx.aeron {
            Some(a) => (Arc::clone(a), false),
            None => {
                let cctx = ClientContext::new()
                    .set_aeron_dir(&ctx.aeron_directory_name)
                    .set_client_name("aeron-archive-client")
                    .set_use_conductor_agent_invoker(false);
                (Arc::new(Aeron::connect(cctx)?), true)
            }
        };

        let resp_sub = aeron.add_subscription(
            &ctx.control_response_channel,
            ctx.control_response_stream_id,
        )?;
        let req_pub = aeron.add_exclusive_publication(
            &ctx.control_request_channel,
            ctx.control_request_stream_id,
        )?;

        let mut proxy =
            ArchiveProxy::new(req_pub, ctx.message_timeout_ns).with_aeron(Arc::clone(&aeron));
        let mut poller = ControlResponsePoller::new(resp_sub);

        let deadline = Instant::now() + Duration::from_nanos(ctx.message_timeout_ns);
        let mut resolved_response_channel = ctx.control_response_channel.clone();
        if let Ok(mut resp_uri) = ChannelUri::parse(&ctx.control_response_channel) {
            if !resp_uri.has_control_mode_response()
                && resp_uri
                    .get(ENDPOINT_PARAM_NAME)
                    .is_some_and(|ep| ep.ends_with(":0"))
            {
                loop {
                    aeron.conductor_do_work();
                    if let Some(ep) = poller.subscription().resolved_endpoint() {
                        resp_uri.replace_endpoint_wildcard_port(&ep)?;
                        resolved_response_channel = resp_uri.to_string();
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err(ArchiveError::Timeout(
                            "timed out resolving controlResponseChannel wildcard port".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
        }

        let mut corr_id = aeron.next_correlation_id();
        let creds = ctx.credentials_supplier.encoded_credentials();

        proxy.connect(
            corr_id,
            &resolved_response_channel,
            ctx.control_response_stream_id,
            &creds,
        )?;

        loop {
            aeron.conductor_do_work();
            poller.poll();
            while let Some(ev) = poller.pop_event() {
                match ev {
                    ControlEvent::Response(resp) if resp.correlation_id == corr_id => {
                        match resp.code {
                            ControlResponseCode::Ok => {
                                if resp.version != 0
                                    && semantic_version_major(resp.version)
                                        != PROTOCOL_MAJOR_VERSION
                                {
                                    return Err(ArchiveError::Protocol {
                                        code: ArchiveErrorCode::Generic,
                                        correlation_id: resp.correlation_id,
                                        relevant_id: resp.relevant_id,
                                        message: format!(
                                            "incompatible archive protocol version={}",
                                            semantic_version_to_string(resp.version)
                                        ),
                                    });
                                }
                                let resp_version = resp.version;
                                let cs_id = resp.control_session_id;
                                let mut client = Self {
                                    ctx,
                                    aeron: Arc::clone(&aeron),
                                    owns_aeron,
                                    proxy,
                                    poller,
                                    control_session_id: cs_id,
                                    archive_id: NULL_VALUE_I64,
                                    signals: VecDeque::new(),
                                    closed: false,
                                };
                                if resp_version == 0
                                    || resp_version >= PROTOCOL_VERSION_WITH_ARCHIVE_ID
                                {
                                    let archive_id_corr = aeron.next_correlation_id();
                                    client.archive_id = client.fetch_archive_id(archive_id_corr)?;
                                }
                                return Ok(client);
                            }
                            ControlResponseCode::Error => {
                                let code = ArchiveErrorCode::from_i32(resp.relevant_id as i32);
                                return Err(ArchiveError::Protocol {
                                    code,
                                    correlation_id: resp.correlation_id,
                                    relevant_id: resp.relevant_id,
                                    message: resp.error_message,
                                });
                            }
                            _ => {}
                        }
                    }
                    ControlEvent::Challenge(ch) if ch.correlation_id == corr_id => {
                        let resp_creds = ctx.credentials_supplier.on_challenge(&ch.encoded_challenge);
                        corr_id = aeron.next_correlation_id();
                        proxy.challenge_response(&resp_creds, corr_id, ch.control_session_id)?;
                    }
                    ControlEvent::RecordingSignal(_)
                    | ControlEvent::Response(_)
                    | ControlEvent::Challenge(_) => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(ArchiveError::Timeout(
                    "timed out waiting for archive connect response".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    pub fn connect_local(aeron_dir: &str) -> Result<Self> {
        let ctx = AeronArchiveContext::new()
            .aeron_directory_name(aeron_dir)
            .control_request_channel(aeron_common::channel_uri::IPC_CHANNEL)
            .control_request_stream_id(LOCAL_CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel(aeron_common::channel_uri::IPC_CHANNEL)
            .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT);
        Self::connect(ctx)
    }

    pub fn connect_udp(
        aeron_dir: &str,
        control_request_channel: &str,
        control_response_channel: &str,
    ) -> Result<Self> {
        let ctx = AeronArchiveContext::new()
            .aeron_directory_name(aeron_dir)
            .control_request_channel(control_request_channel)
            .control_request_stream_id(CONTROL_STREAM_ID_DEFAULT)
            .control_response_channel(control_response_channel)
            .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT);
        Self::connect(ctx)
    }

    #[inline]
    pub fn aeron(&self) -> &Arc<Aeron> {
        &self.aeron
    }

    #[inline]
    pub fn control_session_id(&self) -> i64 {
        self.control_session_id
    }

    #[inline]
    pub fn archive_id(&self) -> i64 {
        self.archive_id
    }

    #[inline]
    pub fn context(&self) -> &AeronArchiveContext {
        &self.ctx
    }

    pub fn poll_for_recording_signals(&mut self) -> Vec<RecordingSignalEvent> {
        self.aeron.conductor_do_work();
        self.poller.poll();
        let mut out = Vec::new();
        while let Some(sig) = self.signals.pop_front() {
            if sig.control_session_id == self.control_session_id {
                out.push(sig);
            }
        }
        while let Some(ev) = self.poller.pop_event() {
            if let ControlEvent::RecordingSignal(sig) = ev {
                if sig.control_session_id == self.control_session_id {
                    out.push(sig);
                }
            }
        }
        out
    }

    pub fn check_for_error_response(&mut self) -> Result<Option<ControlResponse>> {
        self.aeron.conductor_do_work();
        self.poller.poll();
        while let Some(ev) = self.poller.pop_event() {
            match ev {
                ControlEvent::Response(r)
                    if r.control_session_id == self.control_session_id
                        && r.code == ControlResponseCode::Error =>
                {
                    return Ok(Some(r));
                }
                ControlEvent::RecordingSignal(sig)
                    if sig.control_session_id == self.control_session_id =>
                {
                    self.signals.push_back(sig);
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn await_response(&mut self, correlation_id: i64) -> Result<i64> {
        let deadline = Instant::now() + Duration::from_nanos(self.ctx.message_timeout_ns);
        loop {
            self.aeron.conductor_do_work();
            self.poller.poll();
            while let Some(ev) = self.poller.pop_event() {
                match ev {
                    ControlEvent::Response(r)
                        if r.control_session_id == self.control_session_id
                            && r.correlation_id == correlation_id =>
                    {
                        if r.code == ControlResponseCode::Ok {
                            return Ok(r.relevant_id);
                        }
                        return Err(ArchiveError::Protocol {
                            code: ArchiveErrorCode::from_i32(r.relevant_id as i32),
                            correlation_id: r.correlation_id,
                            relevant_id: r.relevant_id,
                            message: r.error_message,
                        });
                    }
                    ControlEvent::RecordingSignal(sig)
                        if sig.control_session_id == self.control_session_id =>
                    {
                        self.signals.push_back(sig);
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(ArchiveError::Timeout(format!(
                    "timed out waiting for correlationId={correlation_id}"
                )));
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    pub fn get_archive_id(&mut self) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.fetch_archive_id(corr)
    }

    fn fetch_archive_id(&mut self, corr_id: i64) -> Result<i64> {
        let mut buf = Vec::with_capacity(32);
        crate::codecs::ArchiveIdRequest {
            control_session_id: self.control_session_id,
            correlation_id: corr_id,
        }
        .encode(&mut buf);
        let deadline = Instant::now() + Duration::from_nanos(self.ctx.message_timeout_ns);
        loop {
            self.aeron.conductor_do_work();
            match self.proxy.publication.offer(&buf) {
                Ok(_) => break,
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => {
                    if Instant::now() >= deadline {
                        return Err(ArchiveError::Timeout("archiveId offer timeout".into()));
                    }
                    std::thread::yield_now();
                }
                Err(OfferError::Closed) => return Err(ArchiveError::Closed),
                Err(_) => return Err(ArchiveError::Codec("archiveId offer error".into())),
            }
        }
        self.await_response(corr_id)
    }

    pub fn keep_alive(&mut self) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.keep_alive(corr, self.control_session_id)
    }

    pub fn ping(&mut self) -> Result<()> {
        self.proxy.ping(self.control_session_id)
    }

    pub fn start_recording(
        &mut self,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
    ) -> Result<i64> {
        self.start_recording2(channel, stream_id, source_location, false)
    }

    pub fn start_recording2(
        &mut self,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
        auto_stop: bool,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.start_recording(
            channel,
            stream_id,
            source_location,
            auto_stop,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn extend_recording(
        &mut self,
        recording_id: i64,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
    ) -> Result<i64> {
        self.extend_recording2(recording_id, channel, stream_id, source_location, false)
    }

    pub fn extend_recording2(
        &mut self,
        recording_id: i64,
        channel: &str,
        stream_id: i32,
        source_location: SourceLocation,
        auto_stop: bool,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.extend_recording(
            recording_id,
            channel,
            stream_id,
            source_location,
            auto_stop,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn stop_recording(&mut self, channel: &str, stream_id: i32) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy
            .stop_recording(channel, stream_id, corr, self.control_session_id)?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn stop_recording_subscription(&mut self, subscription_id: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy
            .stop_recording_subscription(subscription_id, corr, self.control_session_id)?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn stop_recording_by_identity(&mut self, recording_id: i64) -> Result<bool> {
        let corr = self.aeron.next_correlation_id();
        self.proxy
            .stop_recording_by_identity(recording_id, corr, self.control_session_id)?;
        Ok(self.await_response(corr)? != 0)
    }

    pub fn add_recorded_publication(
        &mut self,
        channel: &str,
        stream_id: i32,
    ) -> Result<Arc<ConcurrentPublication>> {
        let pub_ = self.aeron.add_publication(channel, stream_id)?;
        let rec_ch = if !channel.contains("session-id=") {
            ChannelUri::add_session_id(channel, pub_.session_id())?
        } else {
            channel.to_string()
        };
        let _ = self.start_recording2(&rec_ch, stream_id, SourceLocation::Local, true)?;
        Ok(pub_)
    }

    pub fn add_recorded_exclusive_publication(
        &mut self,
        channel: &str,
        stream_id: i32,
    ) -> Result<ExclusivePublication> {
        let pub_ = self.aeron.add_exclusive_publication(channel, stream_id)?;
        let rec_ch = if !channel.contains("session-id=") {
            ChannelUri::add_session_id(channel, pub_.session_id())?
        } else {
            channel.to_string()
        };
        let _ = self.start_recording2(&rec_ch, stream_id, SourceLocation::Local, true)?;
        Ok(pub_)
    }

    pub fn start_replay(
        &mut self,
        recording_id: i64,
        position: i64,
        length: i64,
        replay_channel: &str,
        replay_stream_id: i32,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.replay(
            recording_id,
            position,
            length,
            replay_channel,
            replay_stream_id,
            NULL_VALUE,
            NULL_VALUE_I64,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn start_replay_with_params(
        &mut self,
        recording_id: i64,
        replay_channel: &str,
        replay_stream_id: i32,
        params: &ReplayParams,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        if params.bounding_limit_counter_id != NULL_COUNTER_ID {
            self.proxy.bounded_replay(
                recording_id,
                params.position,
                params.length,
                params.bounding_limit_counter_id,
                replay_stream_id,
                replay_channel,
                params.file_io_max_length,
                params.replay_token,
                corr,
                self.control_session_id,
            )?;
        } else {
            self.proxy.replay(
                recording_id,
                params.position,
                params.length,
                replay_channel,
                replay_stream_id,
                params.file_io_max_length,
                params.replay_token,
                corr,
                self.control_session_id,
            )?;
        }
        self.await_response(corr)
    }

    pub fn replay(
        &mut self,
        recording_id: i64,
        position: i64,
        length: i64,
        replay_channel: &str,
        replay_stream_id: i32,
    ) -> Result<(i64, Subscription)> {
        let replay_session_id = self.start_replay(
            recording_id,
            position,
            length,
            replay_channel,
            replay_stream_id,
        )?;
        let sub_ch = ChannelUri::add_session_id(replay_channel, replay_session_id as i32)?;
        let sub = self.aeron.add_subscription(&sub_ch, replay_stream_id)?;
        Ok((replay_session_id, sub))
    }

    pub fn stop_replay(&mut self, replay_session_id: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy
            .stop_replay(replay_session_id, corr, self.control_session_id)?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn stop_all_replays(&mut self, recording_id: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_STOP_ALL_REPLAYS_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    fn poll_descriptors(
        &mut self,
        correlation_id: i64,
        expected_count: usize,
    ) -> Result<RecordingDescriptorPoller> {
        let mut d_poller = RecordingDescriptorPoller::new(self.control_session_id, correlation_id);
        let deadline = Instant::now() + Duration::from_nanos(self.ctx.message_timeout_ns);

        while !d_poller.is_dispatch_complete {
            self.aeron.conductor_do_work();
            let mut limit_reached = false;
            let n = self.poller.assembler.controlled_poll(
                &self.poller.subscription,
                FRAGMENT_LIMIT,
                |full| {
                    d_poller.on_fragment(full);
                    if d_poller.is_dispatch_complete
                        || d_poller.descriptors.len() + d_poller.subscription_descriptors.len()
                            >= expected_count
                    {
                        limit_reached = true;
                        ControlledAction::Break
                    } else {
                        ControlledAction::Continue
                    }
                },
            );

            for s in d_poller.signals.drain(..) {
                self.signals.push_back(s);
            }
            if let Some(err) = &d_poller.error {
                if err.code == ControlResponseCode::Error {
                    let code = ArchiveErrorCode::from_i32(err.relevant_id as i32);
                    if code == ArchiveErrorCode::UnknownRecording
                        || code == ArchiveErrorCode::UnknownSubscription
                    {
                        break;
                    }
                    return Err(ArchiveError::Protocol {
                        code,
                        correlation_id: err.correlation_id,
                        relevant_id: err.relevant_id,
                        message: err.error_message.clone(),
                    });
                }
            }
            if limit_reached
                || d_poller.descriptors.len() + d_poller.subscription_descriptors.len()
                    >= expected_count
            {
                break;
            }
            if Instant::now() >= deadline {
                if d_poller.descriptors.is_empty() && d_poller.subscription_descriptors.is_empty()
                {
                    return Err(ArchiveError::Timeout(
                        "timed out polling recording descriptors".into(),
                    ));
                }
                break;
            }
            if n == 0 {
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        Ok(d_poller)
    }

    pub fn list_recording(&mut self, recording_id: i64) -> Result<Option<RecordingDescriptor>> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_LIST_RECORDING_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        Ok(self.poll_descriptors(corr, 1)?.descriptors.into_iter().next())
    }

    pub fn list_recordings(
        &mut self,
        from_recording_id: i64,
        record_count: i32,
    ) -> Result<Vec<RecordingDescriptor>> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.list_recordings(
            from_recording_id,
            record_count,
            corr,
            self.control_session_id,
        )?;
        Ok(self
            .poll_descriptors(corr, record_count.max(1) as usize)?
            .descriptors)
    }

    pub fn list_recordings_for_uri(
        &mut self,
        from_recording_id: i64,
        record_count: i32,
        channel_fragment: &str,
        stream_id: i32,
    ) -> Result<Vec<RecordingDescriptor>> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.list_recordings_for_uri(
            from_recording_id,
            record_count,
            channel_fragment,
            stream_id,
            corr,
            self.control_session_id,
        )?;
        Ok(self
            .poll_descriptors(corr, record_count.max(1) as usize)?
            .descriptors)
    }

    pub fn find_last_matching_recording(
        &mut self,
        min_recording_id: i64,
        channel_fragment: &str,
        stream_id: i32,
        session_id: i32,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.find_last_matching_recording(
            min_recording_id,
            channel_fragment,
            stream_id,
            session_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn list_recording_subscriptions(
        &mut self,
        pseudo_index: i32,
        subscription_count: i32,
        channel_fragment: &str,
        stream_id: i32,
        apply_stream_id: bool,
    ) -> Result<Vec<RecordingSubscriptionDescriptor>> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.list_recording_subscriptions(
            pseudo_index,
            subscription_count,
            channel_fragment,
            stream_id,
            apply_stream_id,
            corr,
            self.control_session_id,
        )?;
        Ok(self
            .poll_descriptors(corr, subscription_count.max(1) as usize)?
            .subscription_descriptors)
    }

    pub fn get_start_position(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_START_POSITION_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn get_recording_position(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_RECORDING_POSITION_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn get_stop_position(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_STOP_POSITION_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn get_max_recorded_position(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_MAX_RECORDED_POSITION_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn truncate_recording(&mut self, recording_id: i64, position: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_position_request(
            TEMPLATE_TRUNCATE_RECORDING_REQUEST,
            recording_id,
            position,
            corr,
            self.control_session_id,
        )?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn purge_recording(&mut self, recording_id: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_PURGE_RECORDING_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn detach_segments(&mut self, recording_id: i64, new_start_position: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_position_request(
            TEMPLATE_DETACH_SEGMENTS_REQUEST,
            recording_id,
            new_start_position,
            corr,
            self.control_session_id,
        )?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn delete_detached_segments(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn purge_segments(&mut self, recording_id: i64, new_start_position: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_position_request(
            TEMPLATE_PURGE_SEGMENTS_REQUEST,
            recording_id,
            new_start_position,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn attach_segments(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_ATTACH_SEGMENTS_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn migrate_segments(
        &mut self,
        src_recording_id: i64,
        dst_recording_id: i64,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.migrate_segments(
            src_recording_id,
            dst_recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn update_channel(&mut self, recording_id: i64, new_channel: &str) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy
            .update_channel(recording_id, new_channel, corr, self.control_session_id)?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn get_replay_token(&mut self, recording_id: i64) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_REPLAY_TOKEN_REQUEST,
            recording_id,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn replicate(
        &mut self,
        src_recording_id: i64,
        src_control_stream_id: i32,
        src_control_channel: &str,
        params: &ReplicationParams,
    ) -> Result<i64> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.replicate(
            src_recording_id,
            src_control_stream_id,
            src_control_channel,
            params,
            corr,
            self.control_session_id,
        )?;
        self.await_response(corr)
    }

    pub fn stop_replication(&mut self, replication_id: i64) -> Result<()> {
        let corr = self.aeron.next_correlation_id();
        self.proxy.send_recording_id_request(
            TEMPLATE_STOP_REPLICATION_REQUEST,
            replication_id,
            corr,
            self.control_session_id,
        )?;
        let _ = self.await_response(corr)?;
        Ok(())
    }

    pub fn counters_reader(&self) -> CountersReader {
        self.aeron.counters_reader()
    }

    pub fn recording_pos_counter_id(&self, recording_id: i64) -> i32 {
        RecordingPos::find_counter_id_by_recording(
            &self.aeron.counters_reader(),
            recording_id,
            self.archive_id,
        )
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.proxy.close_session(self.control_session_id);
        let _ = self.proxy.publication.close();
        let _ = self.poller.subscription.close();
        if self.owns_aeron {
            self.aeron.close();
        }
    }
}

impl Drop for AeronArchive {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMergeState {
    ResolveReplayPort,
    GetMaxRecordedPosition,
    AwaitReplayImage,
    CatchupReplay,
    AwaitLiveCatchup,
    Merged,
    Failed,
    Closed,
}

const LIVE_ADD_MAX_WINDOW: i64 = 32 * 1024;
const MERGE_PROGRESS_TIMEOUT_MS: i64 = 5_000;

/// Seamlessly merges an Archive replay with a live multi-destination stream into a single `Image`.
pub struct ReplayMerge<'a> {
    subscription: &'a Subscription,
    archive: &'a mut AeronArchive,
    replay_channel: String,
    replay_destination: String,
    live_destination: String,
    replay_stream_id: i32,
    recording_id: i64,
    next_target_position: i64,
    replay_session_id: i64,
    active_transport_count: i32,
    image: Option<Arc<Image>>,
    state: ReplayMergeState,
    is_live_added: bool,
    is_replay_active: bool,
    last_progress_time: Instant,
    position_of_last_progress: i64,
}

impl<'a> ReplayMerge<'a> {
    pub fn new(
        subscription: &'a Subscription,
        archive: &'a mut AeronArchive,
        replay_channel: &str,
        replay_stream_id: i32,
        live_destination: &str,
        recording_id: i64,
        initial_position: i64,
    ) -> Result<Self> {
        let sub_uri = ChannelUri::parse(subscription.channel())?;
        if sub_uri.get(MDC_CONTROL_MODE_PARAM_NAME) != Some(MDC_CONTROL_MODE_MANUAL) {
            return Err(ArchiveError::Configuration(format!(
                "ReplayMerge subscription must use control-mode=manual: {}",
                subscription.channel()
            )));
        }

        let desc = archive
            .list_recording(recording_id)?
            .ok_or_else(|| ArchiveError::Protocol {
                code: ArchiveErrorCode::UnknownRecording,
                correlation_id: -1,
                relevant_id: recording_id,
                message: format!("unknown recordingId={recording_id}"),
            })?;

        let mut clean_replay = ChannelUri::parse(replay_channel)?;
        clean_replay.put(LINGER_PARAM_NAME, "0")?;
        clean_replay.put(EOS_PARAM_NAME, "false")?;
        clean_replay.put(SESSION_ID_PARAM_NAME, desc.session_id.to_string())?;

        let mut replay_dest = ChannelUri::parse(replay_channel)?;
        replay_dest.remove(LINGER_PARAM_NAME);
        replay_dest.remove(EOS_PARAM_NAME);
        replay_dest.remove(SESSION_ID_PARAM_NAME);

        Ok(Self {
            subscription,
            archive,
            replay_channel: clean_replay.to_string(),
            replay_destination: replay_dest.to_string(),
            live_destination: live_destination.to_string(),
            replay_stream_id,
            recording_id,
            next_target_position: initial_position.max(desc.start_position),
            replay_session_id: NULL_VALUE_I64,
            active_transport_count: 0,
            image: None,
            state: ReplayMergeState::ResolveReplayPort,
            is_live_added: false,
            is_replay_active: false,
            last_progress_time: Instant::now(),
            position_of_last_progress: initial_position,
        })
    }

    #[inline]
    pub fn state(&self) -> ReplayMergeState {
        self.state
    }

    #[inline]
    pub fn is_merged(&self) -> bool {
        self.state == ReplayMergeState::Merged
    }

    #[inline]
    pub fn is_live_added(&self) -> bool {
        self.is_live_added
    }

    #[inline]
    pub fn has_failed(&self) -> bool {
        self.state == ReplayMergeState::Failed
    }

    #[inline]
    pub fn image(&self) -> Option<&Arc<Image>> {
        self.image.as_ref()
    }

    fn check_progress_timeout(&mut self, msg: &str) -> Result<()> {
        if self.last_progress_time.elapsed().as_millis() as i64 > MERGE_PROGRESS_TIMEOUT_MS {
            self.state = ReplayMergeState::Failed;
            return Err(ArchiveError::Timeout(msg.into()));
        }
        Ok(())
    }

    pub fn do_work(&mut self) -> Result<usize> {
        let mut work = 0usize;
        match self.state {
            ReplayMergeState::ResolveReplayPort => {
                self.subscription.add_destination(&self.replay_destination)?;
                self.state = ReplayMergeState::GetMaxRecordedPosition;
                work += 1;
            }
            ReplayMergeState::GetMaxRecordedPosition => {
                let max_pos = self.archive.get_max_recorded_position(self.recording_id)?;
                if max_pos >= self.next_target_position {
                    let replay_sess_id = self.archive.start_replay(
                        self.recording_id,
                        self.next_target_position,
                        REPLAY_ALL_AND_FOLLOW,
                        &self.replay_channel,
                        self.replay_stream_id,
                    )?;
                    self.replay_session_id = replay_sess_id;
                    self.is_replay_active = true;
                    self.last_progress_time = Instant::now();
                    self.position_of_last_progress = self.next_target_position;
                    self.state = ReplayMergeState::AwaitReplayImage;
                    work += 1;
                } else {
                    self.check_progress_timeout(
                        "ReplayMerge timed out waiting for max recorded position",
                    )?;
                }
            }
            ReplayMergeState::AwaitReplayImage => {
                let target_sid = self.replay_session_id as i32;
                if let Some(img) = self.subscription.image_by_session_id(target_sid) {
                    self.active_transport_count = img.active_transport_count();
                    self.image = Some(img);
                    self.last_progress_time = Instant::now();
                    self.state = ReplayMergeState::CatchupReplay;
                    work += 1;
                } else {
                    self.check_progress_timeout("ReplayMerge timed out awaiting replay image")?;
                }
            }
            ReplayMergeState::CatchupReplay => {
                let current_pos = self
                    .image
                    .as_ref()
                    .map(|img| img.position())
                    .unwrap_or(self.next_target_position);
                if current_pos > self.position_of_last_progress {
                    self.position_of_last_progress = current_pos;
                    self.last_progress_time = Instant::now();
                }

                let max_pos = self.archive.get_max_recorded_position(self.recording_id)?;
                let term_quarter = self
                    .image
                    .as_ref()
                    .map(|img| (img.term_buffer_length() as i64 / 4).max(LIVE_ADD_MAX_WINDOW))
                    .unwrap_or(LIVE_ADD_MAX_WINDOW);

                if max_pos - current_pos <= term_quarter {
                    self.subscription.add_destination(&self.live_destination)?;
                    self.is_live_added = true;
                    self.last_progress_time = Instant::now();
                    self.state = ReplayMergeState::AwaitLiveCatchup;
                    work += 1;
                } else {
                    self.check_progress_timeout("ReplayMerge timed out during catchup replay")?;
                }
            }
            ReplayMergeState::AwaitLiveCatchup => {
                let (current_pos, transports) = self
                    .image
                    .as_ref()
                    .map(|img| (img.position(), img.active_transport_count()))
                    .unwrap_or((self.next_target_position, 0));
                self.active_transport_count = transports;

                if current_pos > self.position_of_last_progress {
                    self.position_of_last_progress = current_pos;
                    self.last_progress_time = Instant::now();
                }

                let max_pos = self.archive.get_max_recorded_position(self.recording_id)?;
                if transports >= 2 && current_pos >= max_pos {
                    if self.is_replay_active {
                        let _ = self.archive.stop_replay(self.replay_session_id);
                        self.is_replay_active = false;
                    }
                    let _ = self
                        .subscription
                        .remove_destination(&self.replay_destination);
                    self.state = ReplayMergeState::Merged;
                    work += 1;
                } else {
                    self.check_progress_timeout("ReplayMerge timed out awaiting live catchup")?;
                }
            }
            ReplayMergeState::Merged
            | ReplayMergeState::Failed
            | ReplayMergeState::Closed => {}
        }
        Ok(work)
    }

    pub fn poll<F>(&mut self, mut handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &aeron_client::Header),
    {
        if let Some(img) = &self.image {
            let n = img.poll(&mut handler, fragment_limit);
            let pos = img.position();
            if pos > self.next_target_position {
                self.next_target_position = pos;
                self.last_progress_time = Instant::now();
            }
            n
        } else {
            0
        }
    }

    pub fn close(&mut self) {
        if self.state == ReplayMergeState::Closed {
            return;
        }
        if self.is_replay_active {
            let _ = self.archive.stop_replay(self.replay_session_id);
            self.is_replay_active = false;
        }
        let _ = self
            .subscription
            .remove_destination(&self.replay_destination);
        self.state = ReplayMergeState::Closed;
    }
}

impl Drop for ReplayMerge<'_> {
    fn drop(&mut self) {
        self.close();
    }
}
