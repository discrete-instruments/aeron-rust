use agrona::collections::Prim2ObjectHashMap;
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_client::{
    Aeron, AsyncRegistration, BufferBuilder, Context as ClientContext, ControlledAction,
    ExclusivePublication, Image, Subscription,
};
use aeron_common::bitutil::{
    is_aligned, semantic_version_major, semantic_version_to_string, NULL_VALUE_I64,
};
use aeron_common::channel_uri::{
    ChannelUri, ALIAS_PARAM_NAME, ENDPOINT_PARAM_NAME, EOS_PARAM_NAME, INITIAL_TERM_ID_PARAM_NAME,
    IPC_CHANNEL, LINGER_PARAM_NAME, MTU_LENGTH_PARAM_NAME, RESPONSE_CORRELATION_ID_PARAM_NAME,
    SESSION_ID_PARAM_NAME, SPARSE_PARAM_NAME, SPIES_SIMULATE_CONNECTION_PARAM_NAME,
    TERM_ID_PARAM_NAME, TERM_LENGTH_PARAM_NAME, TERM_OFFSET_PARAM_NAME, UDP_CHANNEL,
};
use aeron_common::properties::PropertyStore;
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::{
    default_error_handler, Agent, AgentInvoker, AgentRunner, BackoffIdleStrategy, CompositeAgent,
    ErrorHandler, IdleStrategyFactory,
};
use aeron_common::mapped_file::open_nofollow_regular;
use aeron_common::error::OfferError;
use aeron_common::logbuffer::descriptor::{
    compute_term_id_from_position, position_bits_to_shift,
};
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::protocol::FRAME_ALIGNMENT;
use aeron_driver::{Context as DriverContext, MediaDriver};

use crate::catalog::{list_segment_files, segment_file_base_position, segment_file_name, Catalog};
use crate::checksum::{checksum_by_name, Checksum};
use crate::codecs::{
    ArchiveIdRequest, AuthConnectRequest, BoundedReplayRequest, Challenge, ChallengeResponse,
    CloseSessionRequest, ControlResponse, ControlResponseCode, ExtendRecordingRequest,
    FindLastMatchingRecordingRequest, KeepAliveRequest, ListRecordingSubscriptionsRequest,
    ListRecordingsForUriRequest, ListRecordingsRequest, MigrateSegmentsRequest, Ping,
    RecordingDescriptor, RecordingIdRequest, RecordingPositionValueRequest, RecordingProgress,
    RecordingSignal, RecordingSignalEvent, RecordingStarted, RecordingState, RecordingStopped,
    RecordingSubscriptionDescriptor, ReplayRequest, ReplicateRequest, SbeMessageHeader,
    SourceLocation, StartRecordingRequest, StopRecordingByIdentityRequest, StopRecordingRequest,
    StopRecordingSubscriptionRequest, StopReplayRequest, UpdateChannelRequest, ARCHIVE_SCHEMA_ID,
    CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT, NULL_POSITION, NULL_RECORDING_ID,
    NULL_TIMESTAMP, PROTOCOL_SEMANTIC_VERSION, RECORDING_EVENTS_STREAM_ID_DEFAULT,
    REPLAY_ALL_AND_FOLLOW, REPLAY_ALL_AND_STOP,
    TEMPLATE_ARCHIVE_ID_REQUEST, TEMPLATE_ATTACH_SEGMENTS_REQUEST, TEMPLATE_AUTH_CONNECT_REQUEST,
    TEMPLATE_BOUNDED_REPLAY_REQUEST, TEMPLATE_CHALLENGE_RESPONSE, TEMPLATE_CLOSE_SESSION_REQUEST,
    TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST, TEMPLATE_DETACH_SEGMENTS_REQUEST,
    TEMPLATE_EXTEND_RECORDING_REQUEST, TEMPLATE_EXTEND_RECORDING_REQUEST_2,
    TEMPLATE_FIND_LAST_MATCHING_RECORDING_REQUEST, TEMPLATE_KEEP_ALIVE_REQUEST,
    TEMPLATE_LIST_RECORDINGS_FOR_URI_REQUEST, TEMPLATE_LIST_RECORDINGS_REQUEST,
    TEMPLATE_LIST_RECORDING_REQUEST, TEMPLATE_LIST_RECORDING_SUBSCRIPTIONS_REQUEST,
    TEMPLATE_MAX_RECORDED_POSITION_REQUEST, TEMPLATE_MIGRATE_SEGMENTS_REQUEST, TEMPLATE_PING,
    TEMPLATE_PURGE_RECORDING_REQUEST, TEMPLATE_PURGE_SEGMENTS_REQUEST,
    TEMPLATE_RECORDING_POSITION_REQUEST, TEMPLATE_REPLAY_REQUEST, TEMPLATE_REPLAY_TOKEN_REQUEST,
    TEMPLATE_REPLICATE_REQUEST, TEMPLATE_REPLICATE_REQUEST_2,
    TEMPLATE_START_POSITION_REQUEST, TEMPLATE_START_RECORDING_REQUEST,
    TEMPLATE_START_RECORDING_REQUEST_2, TEMPLATE_STOP_ALL_REPLAYS_REQUEST,
    TEMPLATE_STOP_POSITION_REQUEST, TEMPLATE_STOP_RECORDING_BY_IDENTITY_REQUEST,
    TEMPLATE_STOP_RECORDING_REQUEST, TEMPLATE_STOP_RECORDING_SUBSCRIPTION_REQUEST,
    TEMPLATE_STOP_REPLAY_REQUEST, TEMPLATE_STOP_REPLICATION_REQUEST,
    TEMPLATE_TAGGED_REPLICATE_REQUEST, TEMPLATE_TRUNCATE_RECORDING_REQUEST,
    TEMPLATE_UPDATE_CHANNEL_REQUEST,
};
use crate::counters::{ArchiveCounters, RecordingPos, NULL_COUNTER_ID};
use crate::error::{ArchiveError, ArchiveErrorCode, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use crate::mark_file::{ArchiveMarkFile, DEFAULT_LIVENESS_TIMEOUT_MS};
use crate::recording::{RecordingSession, RecordingWriter};
use crate::replay::{ReplaySession, ReplayState};
use crate::replication::{ReplicationAction, ReplicationSession, ReplicationState};
use crate::security::{
    AllowAllAuthorisationService, AuthOutcome, AuthorisationService, Authenticator,
    CredentialsSupplier, DefaultAuthenticator, NullCredentialsSupplier,
};

pub const AERON_ARCHIVE_DIR_ENV_VAR: &str = "AERON_ARCHIVE_DIR";
pub const AERON_ARCHIVE_CONTROL_CHANNEL_ENV_VAR: &str = "AERON_ARCHIVE_CONTROL_CHANNEL";
pub const AERON_ARCHIVE_CONTROL_STREAM_ID_ENV_VAR: &str = "AERON_ARCHIVE_CONTROL_STREAM_ID";
pub const AERON_ARCHIVE_LOCAL_CONTROL_CHANNEL_ENV_VAR: &str = "AERON_ARCHIVE_LOCAL_CONTROL_CHANNEL";
pub const AERON_ARCHIVE_LOCAL_CONTROL_STREAM_ID_ENV_VAR: &str =
    "AERON_ARCHIVE_LOCAL_CONTROL_STREAM_ID";
pub const AERON_ARCHIVE_REPLICATION_CHANNEL_ENV_VAR: &str = "AERON_ARCHIVE_REPLICATION_CHANNEL";
pub const AERON_ARCHIVE_RECORDING_EVENTS_CHANNEL_ENV_VAR: &str =
    "AERON_ARCHIVE_RECORDING_EVENTS_CHANNEL";
pub const AERON_ARCHIVE_THREADING_MODE_ENV_VAR: &str = "AERON_ARCHIVE_THREADING_MODE";

const CONTROL_FRAGMENT_LIMIT: usize = 32;
const DEFAULT_SEGMENT_FILE_LENGTH: usize = 128 * 1024 * 1024;
const DEFAULT_CATALOG_CAPACITY: usize = 1024 * 1024;
const DEFAULT_FILE_IO_MAX_LENGTH: usize = 1024 * 1024;
const DEFAULT_ERROR_BUFFER_LENGTH: usize = 1024 * 1024;
const DEFAULT_CYCLE_THRESHOLD_NS: i64 = 100_000_000;
const DEFAULT_REPLAY_TOKEN_TIMEOUT_MS: i64 = 60_000;
const RECORDING_EVENTS_PROGRESS_INTERVAL_MS: i64 = 100;

const MAX_CONTROL_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_DEFAULT_ASSEMBLED_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTROL_SESSIONS: usize = 1024;
const MAX_PENDING_CONTROL_SESSIONS: usize = 64;
const MAX_REPLAY_TOKENS: usize = 4096;

/// Per-image SBE fragment assembler keyed by `image.correlation_id()` with bounded buffering.
pub(crate) struct SessionAssembler {
    builders: Prim2ObjectHashMap<i64, BufferBuilder>,
    max_message_bytes: usize,
    next_index: usize,
}

impl SessionAssembler {
    pub(crate) fn new() -> Self {
        Self::with_max_message_bytes(MAX_DEFAULT_ASSEMBLED_MESSAGE_BYTES)
    }

    pub(crate) fn with_max_message_bytes(max_message_bytes: usize) -> Self {
        Self {
            builders: Prim2ObjectHashMap::new(),
            max_message_bytes,
            next_index: 0,
        }
    }

    pub(crate) fn poll<F>(&mut self, sub: &Subscription, fragment_limit: usize, mut on_msg: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        self.poll_with_session(sub, fragment_limit, |_cid, data| on_msg(data))
    }

    pub(crate) fn poll_with_session<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut on_msg: F,
    ) -> usize
    where
        F: FnMut(i64, &[u8]),
    {
        if fragment_limit == 0 {
            return 0;
        }
        let images = sub.images();
        let mut remaining = fragment_limit;
        let mut total = 0usize;
        if !images.is_empty() {
            let len = images.len();
            let start = self.next_index % len;
            self.next_index = self.next_index.wrapping_add(1);
            for i in 0..len {
                if remaining == 0 {
                    break;
                }
                let img = &images[(start + i) % len];
                let corr_id = img.correlation_id();
                let polled = img.poll(
                    |data, header| {
                        let _ = self.on_controlled_fragment(corr_id, data, header, &mut |bytes| {
                            on_msg(corr_id, bytes);
                            ControlledAction::Continue
                        });
                    },
                    remaining,
                );
                total += polled;
                remaining = remaining.saturating_sub(polled);
            }
        }
        self.builders
            .retain(|cid, _| images.iter().any(|img| img.correlation_id() == cid));
        total
    }

    fn on_controlled_fragment<F>(
        &mut self,
        corr_id: i64,
        data: &[u8],
        header: &aeron_common::logbuffer::Header,
        on_msg: &mut F,
    ) -> (ControlledAction, bool)
    where
        F: FnMut(&[u8]) -> ControlledAction,
    {
        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            if data.len() > self.max_message_bytes {
                return (ControlledAction::Continue, false);
            }
            let action = on_msg(data);
            let stop = matches!(action, ControlledAction::Break | ControlledAction::Abort);
            return (action, stop);
        }
        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            if data.len() > self.max_message_bytes {
                if let Some(b) = self.builders.get_mut(corr_id) {
                    b.reset();
                }
                return (ControlledAction::Continue, false);
            }
            if !self.builders.contains_key(corr_id) {
                self.builders.put(
                    corr_id,
                    BufferBuilder::with_max_message_length(0, self.max_message_bytes),
                );
            }
            let builder = self.builders.get_mut(corr_id).expect("inserted");
            builder.reset().capture_header(header);
            let _ = builder.append_checked(data);
            builder.set_next_term_offset(header.next_term_offset());
            return (ControlledAction::Continue, false);
        }
        if let Some(builder) = self.builders.get_mut(corr_id) {
            if builder.next_term_offset() >= 0
                && header.term_offset() == builder.next_term_offset()
            {
                let prev_len = builder.limit();
                if !builder.append_checked(data) {
                    builder.reset();
                    return (ControlledAction::Continue, false);
                }
                if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                    let action = on_msg(builder.data());
                    if action == ControlledAction::Abort {
                        builder.set_limit(prev_len);
                    } else {
                        builder.reset();
                    }
                    let stop = matches!(action, ControlledAction::Break | ControlledAction::Abort);
                    return (action, stop);
                } else {
                    builder.set_next_term_offset(header.next_term_offset());
                }
            } else {
                builder.reset();
            }
        }
        (ControlledAction::Continue, false)
    }

    pub(crate) fn controlled_poll<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut on_msg: F,
    ) -> usize
    where
        F: FnMut(&[u8]) -> ControlledAction,
    {
        if fragment_limit == 0 {
            return 0;
        }
        let images = sub.images();
        let mut remaining = fragment_limit;
        let mut total = 0usize;
        let mut stop = false;
        if !images.is_empty() {
            let len = images.len();
            let start = self.next_index % len;
            self.next_index = self.next_index.wrapping_add(1);
            for i in 0..len {
                if remaining == 0 || stop {
                    break;
                }
                let img = &images[(start + i) % len];
                let corr_id = img.correlation_id();
                let polled = img.controlled_poll(
                    |data, header| {
                        let (action, should_stop) =
                            self.on_controlled_fragment(corr_id, data, header, &mut on_msg);
                        if should_stop {
                            stop = true;
                        }
                        action
                    },
                    remaining,
                );
                total += polled;
                remaining = remaining.saturating_sub(polled);
            }
        }
        self.builders
            .retain(|cid, _| images.iter().any(|img| img.correlation_id() == cid));
        total
    }
}

/// Threading model governing Archive conductor, recorder, and replayer duty cycles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveThreadingMode {
    Dedicated,
    Shared,
    Invoker,
}

impl ArchiveThreadingMode {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "DEDICATED" => Some(Self::Dedicated),
            "SHARED" => Some(Self::Shared),
            "INVOKER" => Some(Self::Invoker),
            _ => None,
        }
    }
}

/// Strips ephemeral publication/session parameters and `aeron-spy:` prefix
/// so `stripped_channel` uniquely identifies a stream channel across sessions.
pub fn strip_channel_params(uri: &str) -> Result<String> {
    if uri.is_empty() {
        return Ok(String::new());
    }
    let trimmed = uri.strip_prefix("aeron-spy:").unwrap_or(uri);
    let mut parsed = ChannelUri::parse(trimmed)?;
    for key in [
        SESSION_ID_PARAM_NAME,
        INITIAL_TERM_ID_PARAM_NAME,
        TERM_ID_PARAM_NAME,
        TERM_OFFSET_PARAM_NAME,
        TERM_LENGTH_PARAM_NAME,
        MTU_LENGTH_PARAM_NAME,
        SPARSE_PARAM_NAME,
        LINGER_PARAM_NAME,
        EOS_PARAM_NAME,
        ALIAS_PARAM_NAME,
        SPIES_SIMULATE_CONNECTION_PARAM_NAME,
    ] {
        parsed.remove(key);
    }
    Ok(parsed.to_string())
}

/// Configuration context for launching an Aeron `Archive`.
#[derive(Clone)]
pub struct ArchiveContext {
    aeron_directory_name: PathBuf,
    archive_dir: PathBuf,
    mark_file_dir: Option<PathBuf>,
    archive_id: i64,
    control_channel: Option<String>,
    control_stream_id: i32,
    control_channel_enabled: bool,
    local_control_channel: String,
    local_control_stream_id: i32,
    recording_events_channel: Option<String>,
    recording_events_stream_id: i32,
    recording_events_enabled: bool,
    replication_channel: String,
    threading_mode: ArchiveThreadingMode,
    segment_file_length: usize,
    file_sync_level: i32,
    catalog_capacity: usize,
    file_io_max_length: usize,
    max_concurrent_recordings: usize,
    max_concurrent_replays: usize,
    connect_timeout_ms: i64,
    control_session_timeout_ms: i64,
    replay_linger_timeout_ms: i64,
    replay_token_timeout_ms: i64,
    record_checksum: Option<Arc<dyn Checksum>>,
    replay_checksum: Option<Arc<dyn Checksum>>,
    authenticator: Arc<dyn Authenticator>,
    authorisation_service: Arc<dyn AuthorisationService>,
    credentials_supplier: Arc<dyn CredentialsSupplier>,
    delete_archive_on_start: bool,
    error_buffer_length: usize,
    liveness_timeout_ms: i64,
    cycle_threshold_ns: i64,
    idle_strategy_factory: IdleStrategyFactory,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    error_handler: ErrorHandler,
}

impl Default for ArchiveContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveContext {
    pub fn new() -> Self {
        let mut ctx = Self {
            aeron_directory_name: aeron_common::channel_uri::default_aeron_dir(),
            archive_dir: PathBuf::from("aeron-archive"),
            mark_file_dir: None,
            archive_id: NULL_VALUE_I64,
            control_channel: None,
            control_stream_id: CONTROL_STREAM_ID_DEFAULT,
            control_channel_enabled: false,
            local_control_channel: IPC_CHANNEL.to_string(),
            local_control_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            recording_events_channel: None,
            recording_events_stream_id: RECORDING_EVENTS_STREAM_ID_DEFAULT,
            recording_events_enabled: false,
            replication_channel: format!("{UDP_CHANNEL}?{ENDPOINT_PARAM_NAME}=localhost:0"),
            threading_mode: ArchiveThreadingMode::Dedicated,
            segment_file_length: DEFAULT_SEGMENT_FILE_LENGTH,
            file_sync_level: 0,
            catalog_capacity: DEFAULT_CATALOG_CAPACITY,
            file_io_max_length: DEFAULT_FILE_IO_MAX_LENGTH,
            max_concurrent_recordings: 128,
            max_concurrent_replays: 128,
            connect_timeout_ms: 5_000,
            control_session_timeout_ms: 10_000,
            replay_linger_timeout_ms: 5_000,
            replay_token_timeout_ms: DEFAULT_REPLAY_TOKEN_TIMEOUT_MS,
            record_checksum: None,
            replay_checksum: None,
            authenticator: Arc::new(DefaultAuthenticator),
            authorisation_service: Arc::new(AllowAllAuthorisationService),
            credentials_supplier: Arc::new(NullCredentialsSupplier),
            delete_archive_on_start: false,
            error_buffer_length: DEFAULT_ERROR_BUFFER_LENGTH,
            liveness_timeout_ms: DEFAULT_LIVENESS_TIMEOUT_MS,
            cycle_threshold_ns: DEFAULT_CYCLE_THRESHOLD_NS,
            idle_strategy_factory: Arc::new(|| Box::new(BackoffIdleStrategy::default_strategy())),
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
            error_handler: default_error_handler(),
        };
        ctx.apply_env();
        ctx
    }

    pub fn apply_env(&mut self) {
        if let Ok(v) = std::env::var(AERON_ARCHIVE_DIR_ENV_VAR) {
            if !v.is_empty() {
                self.archive_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_CONTROL_CHANNEL_ENV_VAR) {
            if !v.is_empty() {
                self.control_channel = Some(v);
                self.control_channel_enabled = true;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_CONTROL_STREAM_ID_ENV_VAR) {
            if let Ok(id) = v.parse::<i32>() {
                self.control_stream_id = id;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_LOCAL_CONTROL_CHANNEL_ENV_VAR) {
            if !v.is_empty() {
                self.local_control_channel = v;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_LOCAL_CONTROL_STREAM_ID_ENV_VAR) {
            if let Ok(id) = v.parse::<i32>() {
                self.local_control_stream_id = id;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_REPLICATION_CHANNEL_ENV_VAR) {
            if !v.is_empty() {
                self.replication_channel = v;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_RECORDING_EVENTS_CHANNEL_ENV_VAR) {
            if !v.is_empty() {
                self.recording_events_channel = Some(v);
                self.recording_events_enabled = true;
            }
        }
        if let Ok(v) = std::env::var(AERON_ARCHIVE_THREADING_MODE_ENV_VAR) {
            if let Some(m) = ArchiveThreadingMode::from_str_opt(&v) {
                self.threading_mode = m;
            }
        }
    }

    pub fn small_buffers(mut self) -> Self {
        self.catalog_capacity = 64 * 1024;
        self.error_buffer_length = 64 * 1024;
        self
    }

    pub fn aeron_directory_name(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_directory_name = dir.into();
        self
    }

    pub fn archive_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.archive_dir = dir.into();
        self
    }

    pub fn mark_file_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.mark_file_dir = Some(dir.into());
        self
    }

    pub fn archive_id(mut self, id: i64) -> Self {
        self.archive_id = id;
        self
    }

    pub fn control_channel(mut self, channel: impl Into<String>) -> Self {
        let s = channel.into();
        self.control_channel_enabled = !s.is_empty();
        self.control_channel = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn control_channel_enabled(mut self, enabled: bool) -> Self {
        self.control_channel_enabled = enabled;
        self
    }

    pub fn control_stream_id(mut self, id: i32) -> Self {
        self.control_stream_id = id;
        self
    }

    pub fn local_control_channel(mut self, channel: impl Into<String>) -> Self {
        self.local_control_channel = channel.into();
        self
    }

    pub fn local_control_stream_id(mut self, id: i32) -> Self {
        self.local_control_stream_id = id;
        self
    }

    pub fn recording_events_channel(mut self, channel: impl Into<String>) -> Self {
        let s = channel.into();
        self.recording_events_enabled = !s.is_empty();
        self.recording_events_channel = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn recording_events_stream_id(mut self, id: i32) -> Self {
        self.recording_events_stream_id = id;
        self
    }

    pub fn recording_events_enabled(mut self, enabled: bool) -> Self {
        self.recording_events_enabled = enabled;
        self
    }

    pub fn replication_channel(mut self, channel: impl Into<String>) -> Self {
        self.replication_channel = channel.into();
        self
    }

    pub fn threading_mode(mut self, mode: ArchiveThreadingMode) -> Self {
        self.threading_mode = mode;
        self
    }

    pub fn segment_file_length(mut self, len: usize) -> Self {
        self.segment_file_length = len;
        self
    }

    pub fn file_sync_level(mut self, level: i32) -> Self {
        self.file_sync_level = level;
        self
    }

    pub fn catalog_capacity(mut self, cap: usize) -> Self {
        self.catalog_capacity = cap;
        self
    }

    pub fn file_io_max_length(mut self, len: usize) -> Self {
        self.file_io_max_length = len;
        self
    }

    pub fn max_concurrent_recordings(mut self, max: usize) -> Self {
        self.max_concurrent_recordings = max;
        self
    }

    pub fn max_concurrent_replays(mut self, max: usize) -> Self {
        self.max_concurrent_replays = max;
        self
    }

    pub fn connect_timeout_ms(mut self, ms: i64) -> Self {
        self.connect_timeout_ms = ms;
        self
    }

    pub fn control_session_timeout_ms(mut self, ms: i64) -> Self {
        self.control_session_timeout_ms = ms;
        self
    }

    pub fn replay_linger_timeout_ms(mut self, ms: i64) -> Self {
        self.replay_linger_timeout_ms = ms;
        self
    }

    pub fn replay_token_timeout_ms(mut self, ms: i64) -> Self {
        self.replay_token_timeout_ms = ms;
        self
    }

    pub fn get_replay_token_timeout_ms(&self) -> i64 {
        self.replay_token_timeout_ms
    }

    pub fn apply_properties(&mut self, store: &PropertyStore) -> Result<()> {
        if let Some(v) = store.get("aeron.dir") {
            if !v.is_empty() {
                self.aeron_directory_name = PathBuf::from(v);
            }
        }
        if let Some(v) = store.get("aeron.archive.dir") {
            if !v.is_empty() {
                self.archive_dir = PathBuf::from(v);
            }
        }
        if let Some(v) = store.get("aeron.archive.mark.file.dir") {
            if !v.is_empty() {
                self.mark_file_dir = Some(PathBuf::from(v));
            }
        }
        self.archive_id = store.get_i64("aeron.archive.id", self.archive_id)?;
        if let Some(v) = store.get("aeron.archive.control.channel") {
            if v.is_empty() {
                self.control_channel = None;
                self.control_channel_enabled = false;
            } else {
                self.control_channel = Some(v);
                self.control_channel_enabled = true;
            }
        }
        self.control_stream_id =
            store.get_i32("aeron.archive.control.stream.id", self.control_stream_id)?;
        self.control_channel_enabled = store.get_bool(
            "aeron.archive.control.channel.enabled",
            self.control_channel_enabled,
        )?;
        if let Some(v) = store.get("aeron.archive.local.control.channel") {
            if !v.is_empty() {
                self.local_control_channel = v;
            }
        }
        self.local_control_stream_id = store.get_i32(
            "aeron.archive.local.control.stream.id",
            self.local_control_stream_id,
        )?;
        if let Some(v) = store.get("aeron.archive.recording.events.channel") {
            if v.is_empty() {
                self.recording_events_channel = None;
                self.recording_events_enabled = false;
            } else {
                self.recording_events_channel = Some(v);
                self.recording_events_enabled = true;
            }
        }
        self.recording_events_stream_id = store.get_i32(
            "aeron.archive.recording.events.stream.id",
            self.recording_events_stream_id,
        )?;
        self.recording_events_enabled = store.get_bool(
            "aeron.archive.recording.events.enabled",
            self.recording_events_enabled,
        )?;
        if let Some(v) = store.get("aeron.archive.replication.channel") {
            if !v.is_empty() {
                self.replication_channel = v;
            }
        }
        if let Some(v) = store.get("aeron.archive.threading.mode") {
            self.threading_mode = ArchiveThreadingMode::from_str_opt(&v).ok_or_else(|| {
                ArchiveError::Configuration(format!("invalid archive threading mode: {v}"))
            })?;
        }
        self.segment_file_length = store.get_size(
            "aeron.archive.segment.file.length",
            self.segment_file_length as i64,
        )? as usize;
        self.file_sync_level =
            store.get_i32("aeron.archive.file.sync.level", self.file_sync_level)?;
        self.catalog_capacity = store.get_size(
            "aeron.archive.catalog.capacity",
            self.catalog_capacity as i64,
        )? as usize;
        self.file_io_max_length = store.get_size(
            "aeron.archive.file.io.max.length",
            self.file_io_max_length as i64,
        )? as usize;
        self.max_concurrent_recordings = store.get_i64(
            "aeron.archive.max.concurrent.recordings",
            self.max_concurrent_recordings as i64,
        )? as usize;
        self.max_concurrent_replays = store.get_i64(
            "aeron.archive.max.concurrent.replays",
            self.max_concurrent_replays as i64,
        )? as usize;
        self.connect_timeout_ms = (store.get_duration_ns(
            "aeron.archive.connect.timeout",
            self.connect_timeout_ms * 1_000_000,
        )? / 1_000_000)
            .max(1);
        self.control_session_timeout_ms = (store.get_duration_ns(
            "aeron.archive.control.session.timeout",
            self.control_session_timeout_ms * 1_000_000,
        )? / 1_000_000)
            .max(1);
        self.replay_token_timeout_ms = (store.get_duration_ns(
            "aeron.archive.replay.token.timeout",
            self.replay_token_timeout_ms * 1_000_000,
        )? / 1_000_000)
            .max(1);
        self.delete_archive_on_start = store.get_bool(
            "aeron.archive.dir.delete.on.start",
            self.delete_archive_on_start,
        )?;
        if let Some(name) = store.get("aeron.archive.record.checksum") {
            if !name.is_empty() {
                self.record_checksum = Some(checksum_by_name(&name)?);
            }
        }
        if let Some(name) = store.get("aeron.archive.replay.checksum") {
            if !name.is_empty() {
                self.replay_checksum = Some(checksum_by_name(&name)?);
            }
        }
        Ok(())
    }

    pub fn from_property_store(store: &PropertyStore) -> Result<Self> {
        let mut ctx = Self::new();
        ctx.apply_properties(store)?;
        Ok(ctx)
    }

    pub fn record_checksum(mut self, checksum: Option<Arc<dyn Checksum>>) -> Self {
        self.record_checksum = checksum;
        self
    }

    pub fn replay_checksum(mut self, checksum: Option<Arc<dyn Checksum>>) -> Self {
        self.replay_checksum = checksum;
        self
    }

    pub fn record_checksum_name(mut self, name: &str) -> Result<Self> {
        self.record_checksum = Some(checksum_by_name(name)?);
        Ok(self)
    }

    pub fn replay_checksum_name(mut self, name: &str) -> Result<Self> {
        self.replay_checksum = Some(checksum_by_name(name)?);
        Ok(self)
    }

    pub fn authenticator(mut self, auth: Arc<dyn Authenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    pub fn authorisation_service(mut self, authz: Arc<dyn AuthorisationService>) -> Self {
        self.authorisation_service = authz;
        self
    }

    pub fn credentials_supplier(mut self, supplier: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = supplier;
        self
    }

    pub fn delete_archive_on_start(mut self, delete: bool) -> Self {
        self.delete_archive_on_start = delete;
        self
    }

    pub fn error_buffer_length(mut self, len: usize) -> Self {
        self.error_buffer_length = len;
        self
    }

    pub fn liveness_timeout_ms(mut self, ms: i64) -> Self {
        self.liveness_timeout_ms = ms;
        self
    }

    pub fn idle_strategy_factory(mut self, factory: IdleStrategyFactory) -> Self {
        self.idle_strategy_factory = factory;
        self
    }

    pub fn error_handler(mut self, handler: ErrorHandler) -> Self {
        self.error_handler = handler;
        self
    }

    pub fn get_aeron_directory_name(&self) -> &Path {
        &self.aeron_directory_name
    }

    pub fn get_archive_dir(&self) -> &Path {
        &self.archive_dir
    }

    pub fn get_mark_file_dir(&self) -> &Path {
        self.mark_file_dir.as_deref().unwrap_or(&self.archive_dir)
    }

    pub fn get_archive_id(&self) -> i64 {
        self.archive_id
    }

    pub fn get_control_channel(&self) -> Option<&str> {
        self.control_channel.as_deref()
    }

    pub fn is_control_channel_enabled(&self) -> bool {
        self.control_channel_enabled
    }

    pub fn get_control_stream_id(&self) -> i32 {
        self.control_stream_id
    }

    pub fn get_local_control_channel(&self) -> &str {
        &self.local_control_channel
    }

    pub fn get_local_control_stream_id(&self) -> i32 {
        self.local_control_stream_id
    }

    pub fn get_recording_events_channel(&self) -> Option<&str> {
        self.recording_events_channel.as_deref()
    }

    pub fn get_recording_events_stream_id(&self) -> i32 {
        self.recording_events_stream_id
    }

    pub fn get_replication_channel(&self) -> &str {
        &self.replication_channel
    }

    pub fn get_threading_mode(&self) -> ArchiveThreadingMode {
        self.threading_mode
    }

    pub fn get_segment_file_length(&self) -> usize {
        self.segment_file_length
    }

    fn conclude(&mut self) -> Result<()> {
        if self.delete_archive_on_start && self.archive_dir.exists() {
            let now_ms = self.epoch_clock.time();
            crate::mark_file::check_not_active(
                self.get_mark_file_dir(),
                self.liveness_timeout_ms,
                now_ms,
            )?;
            std::fs::remove_dir_all(&self.archive_dir)?;
        }
        std::fs::create_dir_all(&self.archive_dir)?;
        std::fs::create_dir_all(self.get_mark_file_dir())?;

        if self.segment_file_length == 0 || !self.segment_file_length.is_power_of_two() {
            return Err(ArchiveError::Configuration(format!(
                "segment_file_length={} must be a positive power of two",
                self.segment_file_length
            )));
        }

        if self.archive_id == NULL_VALUE_I64 {
            let pid = std::process::id() as i64;
            let nanos = self.nano_clock.nano_time();
            self.archive_id = ((nanos ^ (pid << 16)) & 0x7FFF_FFFF_FFFF_FFFF).max(1);
        }

        Ok(())
    }
}

// =========================================================================
// Internal Conductor / Recorder / Replayer structures
// =========================================================================

fn random_positive_i64() -> i64 {
    let mut bytes = [0u8; 8];
    loop {
        OsRng.fill_bytes(&mut bytes);
        let val = (u64::from_le_bytes(bytes) & 0x7FFF_FFFF_FFFF_FFFF) as i64;
        if val > 0 {
            return val;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlSessionState {
    Challenged,
    Connected,
    Rejected,
    Closed,
}

struct ControlSession {
    control_session_id: i64,
    connect_correlation_id: i64,
    source_sub_tag: u8,
    source_image_correlation_id: i64,
    response_pub_reg: Option<AsyncRegistration<ExclusivePublication>>,
    response_pub: Option<ExclusivePublication>,
    state: ControlSessionState,
    encoded_principal: Vec<u8>,
    last_activity_ms: i64,
    _session_counter: Option<aeron_client::Counter>,
    reply_queue: VecDeque<Vec<u8>>,
    challenge_bytes: Vec<u8>,
    auth_rejected_msg: Option<String>,
    pending_connect_ok: bool,
}

#[derive(Debug, Clone, Copy)]
struct ReplayTokenEntry {
    recording_id: i64,
    expiry_ms: i64,
}

impl ControlSession {
    fn queue_msg(&mut self, msg: Vec<u8>) {
        self.reply_queue.push_back(msg);
    }

    fn flush_replies(&mut self, epoch_clock: &dyn EpochClock, connect_timeout_ms: i64) -> usize {
        if let Some(reg) = self.response_pub_reg.take() {
            match reg.poll() {
                Ok(Some(pub_)) => {
                    self.response_pub = Some(pub_);
                }
                Ok(None) => {
                    self.response_pub_reg = Some(reg);
                    if epoch_clock.time().saturating_sub(self.last_activity_ms)
                        > connect_timeout_ms
                    {
                        self.state = ControlSessionState::Closed;
                        self.auth_rejected_msg = None;
                        self.reply_queue.clear();
                    }
                    return 0;
                }
                Err(_) => {
                    self.state = ControlSessionState::Closed;
                    self.auth_rejected_msg = None;
                    self.reply_queue.clear();
                    return 0;
                }
            }
        }

        let Some(pub_) = self.response_pub.as_mut() else {
            return 0;
        };

        if self.pending_connect_ok && pub_.is_connected() {
            self.pending_connect_ok = false;
            let msg = encode_control_response(
                self.control_session_id,
                self.connect_correlation_id,
                self.control_session_id,
                ControlResponseCode::Ok,
                "",
            );
            self.reply_queue.push_front(msg);
        }

        if !self.challenge_bytes.is_empty() && pub_.is_connected() {
            let mut buf = Vec::with_capacity(64 + self.challenge_bytes.len());
            Challenge {
                control_session_id: self.control_session_id,
                correlation_id: self.connect_correlation_id,
                version: PROTOCOL_SEMANTIC_VERSION,
                encoded_challenge: std::mem::take(&mut self.challenge_bytes),
            }
            .encode(&mut buf);
            self.reply_queue.push_front(buf);
        }

        if pub_.is_connected() {
            if let Some(rej_msg) = self.auth_rejected_msg.take() {
                let msg = encode_control_response(
                    self.control_session_id,
                    self.connect_correlation_id,
                    ArchiveErrorCode::AuthenticationRejected as i64,
                    ControlResponseCode::Error,
                    &rej_msg,
                );
                self.reply_queue.push_front(msg);
            }
        } else if self.auth_rejected_msg.is_some()
            && epoch_clock.time().saturating_sub(self.last_activity_ms) > connect_timeout_ms
        {
            self.auth_rejected_msg = None;
            self.state = ControlSessionState::Closed;
        }

        let mut sent = 0usize;
        while let Some(front) = self.reply_queue.front() {
            if !pub_.is_connected() {
                break;
            }
            match pub_.offer(front) {
                Ok(_) => {
                    self.reply_queue.pop_front();
                    self.last_activity_ms = epoch_clock.time();
                    sent += 1;
                }
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => break,
                Err(OfferError::Closed) | Err(OfferError::MaxPositionExceeded) => {
                    self.state = ControlSessionState::Closed;
                    self.reply_queue.clear();
                    break;
                }
            }
        }

        if self.state == ControlSessionState::Rejected
            && self.auth_rejected_msg.is_none()
            && self.reply_queue.is_empty()
        {
            self.state = ControlSessionState::Closed;
        }
        sent
    }
}

fn encode_control_response(
    control_session_id: i64,
    correlation_id: i64,
    relevant_id: i64,
    code: ControlResponseCode,
    error_message: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + error_message.len());
    ControlResponse {
        control_session_id,
        correlation_id,
        relevant_id,
        code,
        version: PROTOCOL_SEMANTIC_VERSION,
        error_message: error_message.to_string(),
    }
    .encode(&mut buf);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordingSubscriptionMode {
    Start,
    Extend { recording_id: i64 },
}

struct RecordingSubscriptionEntry {
    subscription_id: i64,
    stripped_channel: String,
    original_channel: String,
    stream_id: i32,
    auto_stop: bool,
    mode: RecordingSubscriptionMode,
    _channel_tag_id: i64,
    _subscription_tag_id: i64,
    replay_destination: Option<String>,
    live_destination: Option<String>,
    live_destination_added: bool,
    sub_reg: Option<AsyncRegistration<Subscription>>,
    subscription: Option<Subscription>,
    known_image_corr_ids: Vec<i64>,
    closed: bool,
}

#[derive(Debug, Clone)]
struct RecorderFinishedEvent {
    recording_id: i64,
    subscription_id: i64,
    stop_position: i64,
    _error: Option<String>,
}

#[derive(Debug, Clone)]
struct RecorderProgressEvent {
    recording_id: i64,
    _subscription_id: i64,
    start_position: i64,
    position: i64,
}

#[derive(Default)]
struct RecorderShared {
    incoming: VecDeque<RecordingSession>,
    stop_requests: VecDeque<i64>,
    finished: VecDeque<RecorderFinishedEvent>,
    progress: VecDeque<RecorderProgressEvent>,
}

#[derive(Default)]
struct RecorderGate {
    shared: Mutex<RecorderShared>,
    has_cmds: AtomicBool,
    has_events: AtomicBool,
}

fn record_agent_cycle_time(
    cycle_counters: &Option<(
        aeron_common::concurrent::AtomicCounter,
        aeron_common::concurrent::AtomicCounter,
    )>,
    nano_clock: &Arc<dyn NanoClock>,
    threshold_ns: i64,
    start_ns: Option<i64>,
) {
    if let (Some((max_c, exc_c)), Some(s)) = (cycle_counters, start_ns) {
        let elapsed = nano_clock.nano_time().saturating_sub(s);
        max_c.propose_max_ordered(elapsed);
        if threshold_ns > 0 && elapsed > threshold_ns {
            exc_c.increment_ordered();
        }
    }
}

struct RecorderAgent {
    shared: Arc<RecorderGate>,
    sessions: Vec<RecordingSession>,
    recording_session_count: aeron_common::concurrent::AtomicCounter,
    error_handler: ErrorHandler,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    cycle_counters: Option<(
        aeron_common::concurrent::AtomicCounter,
        aeron_common::concurrent::AtomicCounter,
    )>,
    cycle_threshold_ns: i64,
}

impl RecorderAgent {
    fn new(
        shared: Arc<RecorderGate>,
        recording_session_count: aeron_common::concurrent::AtomicCounter,
        error_handler: ErrorHandler,
        epoch_clock: Arc<dyn EpochClock>,
        nano_clock: Arc<dyn NanoClock>,
        cycle_counters: Option<(
            aeron_common::concurrent::AtomicCounter,
            aeron_common::concurrent::AtomicCounter,
        )>,
        cycle_threshold_ns: i64,
    ) -> Self {
        Self {
            shared,
            sessions: Vec::new(),
            recording_session_count,
            error_handler,
            epoch_clock,
            nano_clock,
            cycle_counters,
            cycle_threshold_ns,
        }
    }
}

impl Agent for RecorderAgent {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let start_ns = self.cycle_counters.as_ref().map(|_| self.nano_clock.nano_time());
        let mut work = 0usize;
        if self.shared.has_cmds.load(Ordering::Acquire) {
            let mut sh = self.shared.shared.lock().expect("recorder shared poisoned");
            while let Some(sess) = sh.incoming.pop_front() {
                self.sessions.push(sess);
                work += 1;
            }
            while let Some(rec_id) = sh.stop_requests.pop_front() {
                for sess in &mut self.sessions {
                    if sess.recording_id == rec_id {
                        sess.stop_requested = true;
                        work += 1;
                    }
                }
            }
            self.shared.has_cmds.store(false, Ordering::Release);
        }

        if self.sessions.is_empty() {
            if self.recording_session_count.get() != 0 {
                self.recording_session_count.set_ordered(0);
            }
            record_agent_cycle_time(
                &self.cycle_counters,
                &self.nano_clock,
                self.cycle_threshold_ns,
                start_ns,
            );
            return Ok(work);
        }

        self.recording_session_count
            .set_ordered(self.sessions.len() as i64);

        let now_ms = self.epoch_clock.time();
        let mut idx = 0usize;
        while idx < self.sessions.len() {
            let sess = &mut self.sessions[idx];
            match sess.do_work() {
                Ok((w, done)) => {
                    work += w;
                    if sess.recorded_position > sess.last_reported_position
                        && now_ms.saturating_sub(sess.last_progress_report_ms)
                            >= RECORDING_EVENTS_PROGRESS_INTERVAL_MS
                    {
                        sess.last_reported_position = sess.recorded_position;
                        sess.last_progress_report_ms = now_ms;
                        let mut sh = self.shared.shared.lock().expect("recorder shared poisoned");
                        sh.progress.push_back(RecorderProgressEvent {
                            recording_id: sess.recording_id,
                            _subscription_id: sess.subscription_id,
                            start_position: sess.start_position,
                            position: sess.recorded_position,
                        });
                        self.shared.has_events.store(true, Ordering::Release);
                    }

                    if done {
                        let mut finished = self.sessions.swap_remove(idx);
                        let stop_pos = finished.recorded_position;
                        let rec_id = finished.recording_id;
                        let sub_id = finished.subscription_id;
                        let close_err = finished.close().err();
                        drop(finished);
                        if let Some(e) = &close_err {
                            (self.error_handler)(&aeron_common::error::AeronError::IllegalState(
                                format!("{e}"),
                            ));
                        }
                        let mut sh = self.shared.shared.lock().expect("recorder shared poisoned");
                        sh.finished.push_back(RecorderFinishedEvent {
                            recording_id: rec_id,
                            subscription_id: sub_id,
                            stop_position: stop_pos,
                            _error: close_err.map(|e| format!("{e}")),
                        });
                        self.shared.has_events.store(true, Ordering::Release);
                        work += 1;
                        continue;
                    }
                }
                Err(e) => {
                    let msg = format!("{e}");
                    (self.error_handler)(&aeron_common::error::AeronError::IllegalState(
                        msg.clone(),
                    ));
                    let mut finished = self.sessions.swap_remove(idx);
                    let stop_pos = finished.recorded_position;
                    let rec_id = finished.recording_id;
                    let sub_id = finished.subscription_id;
                    if let Err(close_e) = finished.close() {
                        (self.error_handler)(&aeron_common::error::AeronError::IllegalState(
                            format!("{close_e}"),
                        ));
                    }
                    drop(finished);
                    let mut sh = self.shared.shared.lock().expect("recorder shared poisoned");
                    sh.finished.push_back(RecorderFinishedEvent {
                        recording_id: rec_id,
                        subscription_id: sub_id,
                        stop_position: stop_pos,
                        _error: Some(msg),
                    });
                    self.shared.has_events.store(true, Ordering::Release);
                    work += 1;
                    continue;
                }
            }
            idx += 1;
        }

        self.recording_session_count
            .set_ordered(self.sessions.len() as i64);
        record_agent_cycle_time(
            &self.cycle_counters,
            &self.nano_clock,
            self.cycle_threshold_ns,
            start_ns,
        );
        Ok(work)
    }

    fn on_close(&mut self) {
        for mut sess in self.sessions.drain(..) {
            if let Err(e) = sess.close() {
                (self.error_handler)(&aeron_common::error::AeronError::IllegalState(format!(
                    "{e}"
                )));
            }
        }
    }

    fn role_name(&self) -> &str {
        "archive-recorder"
    }
}

#[derive(Default)]
struct ReplayerShared {
    incoming: VecDeque<ReplaySession>,
    stop_replay_ids: VecDeque<i64>,
    stop_by_recording_ids: VecDeque<i64>,
    recording_stopped: VecDeque<(i64, i64)>,
    errors: VecDeque<(i64, i64, ArchiveErrorCode, String)>,
    active_by_recording: std::collections::HashMap<i64, usize>,
}

#[derive(Default)]
struct ReplayerGate {
    shared: Mutex<ReplayerShared>,
    has_cmds: AtomicBool,
    has_errors: AtomicBool,
    active_count: AtomicUsize,
}

struct ReplayerAgent {
    shared: Arc<ReplayerGate>,
    sessions: Vec<ReplaySession>,
    replay_session_count: aeron_common::concurrent::AtomicCounter,
    nano_clock: Arc<dyn NanoClock>,
    cycle_counters: Option<(
        aeron_common::concurrent::AtomicCounter,
        aeron_common::concurrent::AtomicCounter,
    )>,
    cycle_threshold_ns: i64,
}

impl ReplayerAgent {
    fn new(
        shared: Arc<ReplayerGate>,
        replay_session_count: aeron_common::concurrent::AtomicCounter,
        nano_clock: Arc<dyn NanoClock>,
        cycle_counters: Option<(
            aeron_common::concurrent::AtomicCounter,
            aeron_common::concurrent::AtomicCounter,
        )>,
        cycle_threshold_ns: i64,
    ) -> Self {
        Self {
            shared,
            sessions: Vec::new(),
            replay_session_count,
            nano_clock,
            cycle_counters,
            cycle_threshold_ns,
        }
    }
}

impl Agent for ReplayerAgent {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let start_ns = self.cycle_counters.as_ref().map(|_| self.nano_clock.nano_time());
        let mut work = 0usize;
        let check_cmds = self.shared.has_cmds.load(Ordering::Acquire);
        if check_cmds {
            let mut sh = self.shared.shared.lock().expect("replayer shared poisoned");
            while let Some(sess) = sh.incoming.pop_front() {
                self.sessions.push(sess);
                work += 1;
            }
            while let Some(id) = sh.stop_replay_ids.pop_front() {
                for sess in &mut self.sessions {
                    if sess.replay_session_id == id {
                        sess.abort();
                        work += 1;
                    }
                }
            }
            while let Some(rec_id) = sh.stop_by_recording_ids.pop_front() {
                for sess in &mut self.sessions {
                    if sess.recording_id == rec_id {
                        sess.abort();
                        work += 1;
                    }
                }
            }
            while let Some((rec_id, final_stop)) = sh.recording_stopped.pop_front() {
                for sess in &mut self.sessions {
                    if sess.recording_id == rec_id {
                        sess.notify_recording_stopped(final_stop);
                        work += 1;
                    }
                }
            }
            self.shared.has_cmds.store(false, Ordering::Release);
        }

        if self.sessions.is_empty() {
            if self.replay_session_count.get() != 0 {
                self.replay_session_count.set_ordered(0);
            }
            record_agent_cycle_time(
                &self.cycle_counters,
                &self.nano_clock,
                self.cycle_threshold_ns,
                start_ns,
            );
            return Ok(work);
        }

        let mut idx = 0usize;
        while idx < self.sessions.len() {
            let sess = &mut self.sessions[idx];
            work += sess.do_work();

            if let Some((code, msg)) = sess.pending_error.take() {
                let mut sh = self.shared.shared.lock().expect("replayer shared poisoned");
                sh.errors
                    .push_back((sess.control_session_id, sess.correlation_id, code, msg));
                self.shared.has_errors.store(true, Ordering::Release);
            }

            if sess.state == ReplayState::Done {
                let mut done = self.sessions.swap_remove(idx);
                let rec_id = done.recording_id;
                self.shared.active_count.fetch_sub(1, Ordering::AcqRel);
                {
                    let mut sh = self.shared.shared.lock().expect("replayer shared poisoned");
                    if let Some(cnt) = sh.active_by_recording.get_mut(&rec_id) {
                        if *cnt <= 1 {
                            sh.active_by_recording.remove(&rec_id);
                        } else {
                            *cnt -= 1;
                        }
                    }
                }
                let _ = done.publication.close();
                work += 1;
                continue;
            }
            idx += 1;
        }

        self.replay_session_count
            .set_ordered(self.sessions.len() as i64);
        record_agent_cycle_time(
            &self.cycle_counters,
            &self.nano_clock,
            self.cycle_threshold_ns,
            start_ns,
        );

        Ok(work)
    }

    fn on_close(&mut self) {
        {
            let mut sh = self.shared.shared.lock().expect("replayer shared poisoned");
            sh.active_by_recording.clear();
            self.shared.active_count.store(0, Ordering::Release);
        }
        for mut sess in self.sessions.drain(..) {
            sess.abort();
            let _ = sess.publication.close();
        }
    }

    fn role_name(&self) -> &str {
        "archive-replayer"
    }
}

struct ActiveRecordingInfo {
    subscription_id: i64,
    rec_pos_counter_id: i32,
    stop_requested: bool,
}

struct ControlSubState {
    sub: Subscription,
    assembler: SessionAssembler,
}

pub struct ArchiveConductor {
    ctx: ArchiveContext,
    aeron: Arc<Aeron>,
    catalog: Catalog,
    mark_file: ArchiveMarkFile,
    counters: ArchiveCounters,

    recorder_shared: Arc<RecorderGate>,
    replayer_shared: Arc<ReplayerGate>,

    local_control_sub: ControlSubState,
    udp_control_sub: Option<ControlSubState>,
    recording_events_pub: Option<ExclusivePublication>,

    control_sessions: Prim2ObjectHashMap<i64, ControlSession>,
    next_replay_seq: i64,
    next_replication_id: i64,
    replay_tokens: Prim2ObjectHashMap<i64, ReplayTokenEntry>,

    recording_subscriptions: Vec<RecordingSubscriptionEntry>,
    active_recordings: Prim2ObjectHashMap<i64, ActiveRecordingInfo>,
    replications: Vec<ReplicationSession>,
    inbound_requests: VecDeque<(u8, i64, Vec<u8>)>,
    last_mark_update_ms: i64,
}

impl ArchiveConductor {
    fn new(
        ctx: ArchiveContext,
        aeron: Arc<Aeron>,
        catalog: Catalog,
        mark_file: ArchiveMarkFile,
        counters: ArchiveCounters,
        recorder_shared: Arc<RecorderGate>,
        replayer_shared: Arc<ReplayerGate>,
    ) -> Result<Self> {
        let local_sub = aeron.add_subscription(
            ctx.get_local_control_channel(),
            ctx.get_local_control_stream_id(),
        )?;
        let udp_sub = if ctx.control_channel_enabled {
            if let Some(ch) = ctx.get_control_channel() {
                Some(aeron.add_subscription(ch, ctx.get_control_stream_id())?)
            } else {
                None
            }
        } else {
            None
        };
        let events_pub = if ctx.recording_events_enabled {
            if let Some(ch) = ctx.get_recording_events_channel() {
                Some(aeron.add_exclusive_publication(ch, ctx.get_recording_events_stream_id())?)
            } else {
                None
            }
        } else {
            None
        };

        let now_ms = ctx.epoch_clock.time();
        mark_file.signal_ready(now_ms);

        Ok(Self {
            ctx,
            aeron,
            catalog,
            mark_file,
            counters,
            recorder_shared,
            replayer_shared,
            local_control_sub: ControlSubState {
                sub: local_sub,
                assembler: SessionAssembler::with_max_message_bytes(MAX_CONTROL_MESSAGE_BYTES),
            },
            udp_control_sub: udp_sub.map(|sub| ControlSubState {
                sub,
                assembler: SessionAssembler::with_max_message_bytes(MAX_CONTROL_MESSAGE_BYTES),
            }),
            recording_events_pub: events_pub,
            control_sessions: Prim2ObjectHashMap::new(),
            next_replay_seq: 1,
            next_replication_id: 1,
            replay_tokens: Prim2ObjectHashMap::new(),
            recording_subscriptions: Vec::new(),
            active_recordings: Prim2ObjectHashMap::new(),
            replications: Vec::new(),
            inbound_requests: VecDeque::with_capacity(32),
            last_mark_update_ms: now_ms,
        })
    }

    fn poll_control_subscriptions(&mut self) -> usize {
        let mut work = 0usize;
        let queue = &mut self.inbound_requests;

        work += self.local_control_sub.assembler.poll_with_session(
            &self.local_control_sub.sub,
            CONTROL_FRAGMENT_LIMIT,
            |img_cid, full| {
                queue.push_back((0, img_cid, full.to_vec()));
            },
        );

        if let Some(udp) = &mut self.udp_control_sub {
            work += udp
                .assembler
                .poll_with_session(&udp.sub, CONTROL_FRAGMENT_LIMIT, |img_cid, full| {
                    queue.push_back((1, img_cid, full.to_vec()));
                });
        }

        while let Some((sub_tag, image_correlation_id, msg)) = self.inbound_requests.pop_front() {
            self.dispatch_control_message(sub_tag, image_correlation_id, &msg);
            work += 1;
        }
        work
    }

    fn dispatch_control_message(&mut self, sub_tag: u8, image_correlation_id: i64, msg: &[u8]) {
        let Ok(hdr) = SbeMessageHeader::decode(msg) else {
            return;
        };
        if hdr.schema_id != ARCHIVE_SCHEMA_ID {
            return;
        }

        match hdr.template_id {
            TEMPLATE_AUTH_CONNECT_REQUEST => {
                if let Ok(req) = AuthConnectRequest::decode(msg) {
                    self.on_auth_connect(req, sub_tag, image_correlation_id);
                }
            }
            TEMPLATE_CHALLENGE_RESPONSE => {
                if let Ok(req) = ChallengeResponse::decode(msg) {
                    self.on_challenge_response(req, sub_tag, image_correlation_id);
                }
            }
            TEMPLATE_CLOSE_SESSION_REQUEST => {
                if let Ok(req) = CloseSessionRequest::decode(msg) {
                    if self.control_sessions.get(req.control_session_id).is_some_and(|cs| {
                        cs.source_sub_tag == sub_tag
                            && cs.source_image_correlation_id == image_correlation_id
                    }) {
                        self.control_sessions.remove(req.control_session_id);
                    }
                }
            }
            TEMPLATE_KEEP_ALIVE_REQUEST => {
                if let Ok(req) = KeepAliveRequest::decode(msg) {
                    if let Some(cs) = self.control_sessions.get_mut(req.control_session_id) {
                        if cs.source_sub_tag == sub_tag
                            && cs.source_image_correlation_id == image_correlation_id
                        {
                            cs.last_activity_ms = self.ctx.epoch_clock.time();
                        }
                    }
                }
            }
            TEMPLATE_PING => {
                if let Ok(req) = Ping::decode(msg) {
                    if let Some(cs) = self.control_sessions.get_mut(req.control_session_id) {
                        if cs.source_sub_tag == sub_tag
                            && cs.source_image_correlation_id == image_correlation_id
                        {
                            cs.last_activity_ms = self.ctx.epoch_clock.time();
                        }
                    }
                }
            }
            TEMPLATE_ARCHIVE_ID_REQUEST => {
                if let Ok(req) = ArchiveIdRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| {
                            this.send_ok(cs_id, corr_id, this.ctx.archive_id);
                        },
                    );
                }
            }
            TEMPLATE_START_RECORDING_REQUEST | TEMPLATE_START_RECORDING_REQUEST_2 => {
                let parsed = if hdr.template_id == TEMPLATE_START_RECORDING_REQUEST {
                    StartRecordingRequest::decode_v1(msg)
                } else {
                    StartRecordingRequest::decode_v2(msg)
                };
                if let Ok(req) = parsed {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_start_recording(req),
                    );
                }
            }
            TEMPLATE_EXTEND_RECORDING_REQUEST | TEMPLATE_EXTEND_RECORDING_REQUEST_2 => {
                let parsed = if hdr.template_id == TEMPLATE_EXTEND_RECORDING_REQUEST {
                    ExtendRecordingRequest::decode_v1(msg)
                } else {
                    ExtendRecordingRequest::decode_v2(msg)
                };
                if let Ok(req) = parsed {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_extend_recording(req),
                    );
                }
            }
            TEMPLATE_STOP_RECORDING_REQUEST => {
                if let Ok(req) = StopRecordingRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_stop_recording(req),
                    );
                }
            }
            TEMPLATE_STOP_RECORDING_SUBSCRIPTION_REQUEST => {
                if let Ok(req) = StopRecordingSubscriptionRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_stop_recording_subscription(req),
                    );
                }
            }
            TEMPLATE_STOP_RECORDING_BY_IDENTITY_REQUEST => {
                if let Ok(req) = StopRecordingByIdentityRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_stop_recording_by_identity(req),
                    );
                }
            }
            TEMPLATE_REPLAY_REQUEST => {
                if let Ok(req) = ReplayRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_replay(req),
                    );
                }
            }
            TEMPLATE_BOUNDED_REPLAY_REQUEST => {
                if let Ok(req) = BoundedReplayRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_bounded_replay(req),
                    );
                }
            }
            TEMPLATE_STOP_REPLAY_REQUEST => {
                if let Ok(req) = StopReplayRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_stop_replay(req),
                    );
                }
            }
            TEMPLATE_STOP_ALL_REPLAYS_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_STOP_ALL_REPLAYS_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| {
                            {
                                let mut sh = this
                                    .replayer_shared
                                    .shared
                                    .lock()
                                    .expect("replayer shared poisoned");
                                sh.stop_by_recording_ids.push_back(req.recording_id);
                                this.replayer_shared.has_cmds.store(true, Ordering::Release);
                            }
                            this.send_ok(cs_id, corr_id, 0);
                        },
                    );
                }
            }
            TEMPLATE_LIST_RECORDING_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_LIST_RECORDING_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| this.on_list_recording(cs_id, corr_id, req.recording_id),
                    );
                }
            }
            TEMPLATE_LIST_RECORDINGS_REQUEST => {
                if let Ok(req) = ListRecordingsRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_list_recordings(req),
                    );
                }
            }
            TEMPLATE_LIST_RECORDINGS_FOR_URI_REQUEST => {
                if let Ok(req) = ListRecordingsForUriRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_list_recordings_for_uri(req),
                    );
                }
            }
            TEMPLATE_FIND_LAST_MATCHING_RECORDING_REQUEST => {
                if let Ok(req) = FindLastMatchingRecordingRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_find_last_matching_recording(req),
                    );
                }
            }
            TEMPLATE_LIST_RECORDING_SUBSCRIPTIONS_REQUEST => {
                if let Ok(req) = ListRecordingSubscriptionsRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_list_recording_subscriptions(req),
                    );
                }
            }
            TEMPLATE_START_POSITION_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_START_POSITION_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| match this.catalog.recording_descriptor(req.recording_id) {
                            Ok(Some(desc)) => this.send_ok(cs_id, corr_id, desc.start_position),
                            _ => this.send_err(
                                cs_id,
                                corr_id,
                                ArchiveErrorCode::UnknownRecording,
                                format!("unknown recordingId={}", req.recording_id),
                            ),
                        },
                    );
                }
            }
            TEMPLATE_RECORDING_POSITION_REQUEST => {
                if let Ok(req) =
                    RecordingIdRequest::decode(TEMPLATE_RECORDING_POSITION_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| {
                            if !this.catalog.has_recording(req.recording_id) {
                                this.send_err(
                                    cs_id,
                                    corr_id,
                                    ArchiveErrorCode::UnknownRecording,
                                    format!("unknown recordingId={}", req.recording_id),
                                );
                                return;
                            }
                            let pos = if let Some(info) = this.active_recordings.get(req.recording_id)
                            {
                                this.aeron
                                    .counters_reader()
                                    .get_counter_value(info.rec_pos_counter_id)
                                    .unwrap_or(NULL_POSITION)
                            } else {
                                NULL_POSITION
                            };
                            this.send_ok(cs_id, corr_id, pos);
                        },
                    );
                }
            }
            TEMPLATE_STOP_POSITION_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_STOP_POSITION_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| match this.catalog.recording_descriptor(req.recording_id) {
                            Ok(Some(desc)) => this.send_ok(cs_id, corr_id, desc.stop_position),
                            _ => this.send_err(
                                cs_id,
                                corr_id,
                                ArchiveErrorCode::UnknownRecording,
                                format!("unknown recordingId={}", req.recording_id),
                            ),
                        },
                    );
                }
            }
            TEMPLATE_MAX_RECORDED_POSITION_REQUEST => {
                if let Ok(req) =
                    RecordingIdRequest::decode(TEMPLATE_MAX_RECORDED_POSITION_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| match this.catalog.recording_descriptor(req.recording_id) {
                            Ok(Some(desc)) => {
                                let pos = if desc.stop_position != NULL_POSITION {
                                    desc.stop_position
                                } else if let Some(info) =
                                    this.active_recordings.get(req.recording_id)
                                {
                                    this.aeron
                                        .counters_reader()
                                        .get_counter_value(info.rec_pos_counter_id)
                                        .unwrap_or(desc.start_position)
                                } else {
                                    desc.start_position
                                };
                                this.send_ok(cs_id, corr_id, pos);
                            }
                            _ => this.send_err(
                                cs_id,
                                corr_id,
                                ArchiveErrorCode::UnknownRecording,
                                format!("unknown recordingId={}", req.recording_id),
                            ),
                        },
                    );
                }
            }
            TEMPLATE_TRUNCATE_RECORDING_REQUEST => {
                if let Ok(req) = RecordingPositionValueRequest::decode(
                    TEMPLATE_TRUNCATE_RECORDING_REQUEST,
                    msg,
                ) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_truncate_recording(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                                req.position,
                            )
                        },
                    );
                }
            }
            TEMPLATE_PURGE_RECORDING_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_PURGE_RECORDING_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_purge_recording(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                            )
                        },
                    );
                }
            }
            TEMPLATE_DETACH_SEGMENTS_REQUEST => {
                if let Ok(req) =
                    RecordingPositionValueRequest::decode(TEMPLATE_DETACH_SEGMENTS_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_detach_segments(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                                req.position,
                            )
                        },
                    );
                }
            }
            TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST => {
                if let Ok(req) =
                    RecordingIdRequest::decode(TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_delete_detached_segments(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                            )
                        },
                    );
                }
            }
            TEMPLATE_PURGE_SEGMENTS_REQUEST => {
                if let Ok(req) =
                    RecordingPositionValueRequest::decode(TEMPLATE_PURGE_SEGMENTS_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_purge_segments(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                                req.position,
                            )
                        },
                    );
                }
            }
            TEMPLATE_ATTACH_SEGMENTS_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_ATTACH_SEGMENTS_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_attach_segments(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                            )
                        },
                    );
                }
            }
            TEMPLATE_MIGRATE_SEGMENTS_REQUEST => {
                if let Ok(req) = MigrateSegmentsRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_migrate_segments(req),
                    );
                }
            }
            TEMPLATE_UPDATE_CHANNEL_REQUEST => {
                if let Ok(req) = UpdateChannelRequest::decode(msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_update_channel(req),
                    );
                }
            }
            TEMPLATE_REPLAY_TOKEN_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_REPLAY_TOKEN_REQUEST, msg) {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, cs_id, corr_id| {
                            if !this.catalog.has_recording(req.recording_id) {
                                this.send_err(
                                    cs_id,
                                    corr_id,
                                    ArchiveErrorCode::UnknownRecording,
                                    format!("unknown recordingId={}", req.recording_id),
                                );
                                return;
                            }
                            let now_ms = this.ctx.epoch_clock.time();
                            if this.replay_tokens.len() >= MAX_REPLAY_TOKENS {
                                this.replay_tokens.retain(|_, entry| entry.expiry_ms >= now_ms);
                            }
                            if this.replay_tokens.len() >= MAX_REPLAY_TOKENS {
                                this.send_err(
                                    cs_id,
                                    corr_id,
                                    ArchiveErrorCode::Generic,
                                    "max active replay tokens reached".to_string(),
                                );
                                return;
                            }
                            let token = this.allocate_replay_token();
                            let expiry_ms =
                                now_ms.saturating_add(this.ctx.replay_token_timeout_ms);
                            this.replay_tokens.put(
                                token,
                                ReplayTokenEntry {
                                    recording_id: req.recording_id,
                                    expiry_ms,
                                },
                            );
                            this.send_ok(cs_id, corr_id, token);
                        },
                    );
                }
            }
            TEMPLATE_REPLICATE_REQUEST
            | TEMPLATE_REPLICATE_REQUEST_2
            | TEMPLATE_TAGGED_REPLICATE_REQUEST => {
                let parsed = match hdr.template_id {
                    TEMPLATE_REPLICATE_REQUEST => ReplicateRequest::decode_v1(msg),
                    TEMPLATE_REPLICATE_REQUEST_2 => ReplicateRequest::decode_v2(msg),
                    _ => ReplicateRequest::decode_tagged(msg),
                };
                if let Ok(req) = parsed {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| this.on_replicate(req),
                    );
                }
            }
            TEMPLATE_STOP_REPLICATION_REQUEST => {
                if let Ok(req) = RecordingIdRequest::decode(TEMPLATE_STOP_REPLICATION_REQUEST, msg)
                {
                    self.handle_authorized(
                        sub_tag,
                        image_correlation_id,
                        req.control_session_id,
                        req.correlation_id,
                        hdr.template_id,
                        |this, _, _| {
                            this.on_stop_replication(
                                req.control_session_id,
                                req.correlation_id,
                                req.recording_id,
                            )
                        },
                    );
                }
            }
            _ => {}
        }
    }

    fn allocate_replay_token(&mut self) -> i64 {
        loop {
            let token = random_positive_i64();
            if !self.replay_tokens.contains_key(token) {
                return token;
            }
        }
    }

    fn allocate_control_session_id(&self) -> i64 {
        loop {
            let id = random_positive_i64();
            if !self.control_sessions.contains_key(id) {
                return id;
            }
        }
    }

    fn handle_authorized<F>(
        &mut self,
        sub_tag: u8,
        image_correlation_id: i64,
        control_session_id: i64,
        correlation_id: i64,
        template_id: u16,
        f: F,
    ) where
        F: FnOnce(&mut Self, i64, i64),
    {
        let Some(cs) = self.control_sessions.get_mut(control_session_id) else {
            return;
        };
        if cs.source_sub_tag != sub_tag || cs.source_image_correlation_id != image_correlation_id {
            return;
        }
        if cs.state != ControlSessionState::Connected {
            return;
        }
        cs.last_activity_ms = self.ctx.epoch_clock.time();
        let authorised = self.ctx.authorisation_service.is_authorised(
            ARCHIVE_SCHEMA_ID as i32,
            template_id,
            &cs.encoded_principal,
        );
        if !authorised {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnauthorisedAction,
                format!("unauthorised action templateId={template_id}"),
            );
            return;
        }
        f(self, control_session_id, correlation_id);
    }

    fn send_ok(&mut self, control_session_id: i64, correlation_id: i64, relevant_id: i64) {
        if let Some(cs) = self.control_sessions.get_mut(control_session_id) {
            let msg = encode_control_response(
                control_session_id,
                correlation_id,
                relevant_id,
                ControlResponseCode::Ok,
                "",
            );
            cs.queue_msg(msg);
        }
    }

    fn send_err(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        code: ArchiveErrorCode,
        message: impl Into<String>,
    ) {
        let msg_str = message.into();
        if let Some(cs) = self.control_sessions.get_mut(control_session_id) {
            let msg = encode_control_response(
                control_session_id,
                correlation_id,
                code.value() as i64,
                ControlResponseCode::Error,
                &msg_str,
            );
            cs.queue_msg(msg);
        }
    }

    fn send_recording_signal(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        subscription_id: i64,
        position: i64,
        signal: RecordingSignal,
    ) {
        let mut buf = Vec::with_capacity(64);
        RecordingSignalEvent {
            control_session_id,
            correlation_id,
            recording_id,
            subscription_id,
            position,
            signal,
        }
        .encode(&mut buf);
        if let Some(cs) = self.control_sessions.get_mut(control_session_id) {
            cs.queue_msg(buf);
        } else {
            self.broadcast_recording_signal(recording_id, subscription_id, position, signal);
        }
    }

    fn broadcast_recording_signal(
        &mut self,
        recording_id: i64,
        subscription_id: i64,
        position: i64,
        signal: RecordingSignal,
    ) {
        for cs in self.control_sessions.values_mut() {
            if cs.state == ControlSessionState::Connected {
                let mut buf = Vec::with_capacity(64);
                RecordingSignalEvent {
                    control_session_id: cs.control_session_id,
                    correlation_id: 0,
                    recording_id,
                    subscription_id,
                    position,
                    signal,
                }
                .encode(&mut buf);
                cs.queue_msg(buf);
            }
        }
    }

    fn emit_recording_started(&mut self, desc: &RecordingDescriptor) {
        if let Some(pub_) = self.recording_events_pub.as_mut() {
            if pub_.is_connected() {
                let mut buf = Vec::with_capacity(128);
                RecordingStarted {
                    recording_id: desc.recording_id,
                    start_position: desc.start_position,
                    session_id: desc.session_id,
                    stream_id: desc.stream_id,
                    channel: desc.original_channel.clone(),
                    source_identity: desc.source_identity.clone(),
                }
                .encode(&mut buf);
                let _ = pub_.offer(&buf);
            }
        }
    }

    fn emit_recording_progress(
        &mut self,
        recording_id: i64,
        start_position: i64,
        position: i64,
    ) {
        if let Some(pub_) = self.recording_events_pub.as_mut() {
            if pub_.is_connected() {
                let mut buf = Vec::with_capacity(48);
                RecordingProgress {
                    recording_id,
                    start_position,
                    position,
                }
                .encode(&mut buf);
                let _ = pub_.offer(&buf);
            }
        }
    }

    fn emit_recording_stopped(
        &mut self,
        recording_id: i64,
        start_position: i64,
        stop_position: i64,
    ) {
        if let Some(pub_) = self.recording_events_pub.as_mut() {
            if pub_.is_connected() {
                let mut buf = Vec::with_capacity(48);
                RecordingStopped {
                    recording_id,
                    start_position,
                    stop_position,
                }
                .encode(&mut buf);
                let _ = pub_.offer(&buf);
            }
        }
    }

    fn on_auth_connect(
        &mut self,
        req: AuthConnectRequest,
        sub_tag: u8,
        image_correlation_id: i64,
    ) {
        if self.control_sessions.len() >= MAX_CONTROL_SESSIONS {
            return;
        }
        let pending_count = self
            .control_sessions
            .values()
            .filter(|cs| {
                matches!(
                    cs.state,
                    ControlSessionState::Challenged | ControlSessionState::Rejected
                )
            })
            .count();
        if pending_count >= MAX_PENDING_CONTROL_SESSIONS {
            return;
        }

        let now_ms = self.ctx.epoch_clock.time();
        let session_id = self.allocate_control_session_id();

        let mut response_channel = req.response_channel.clone();
        if let Ok(mut parsed) = ChannelUri::parse(&response_channel) {
            if parsed.has_control_mode_response()
                && parsed.get(RESPONSE_CORRELATION_ID_PARAM_NAME).is_none()
            {
                if parsed
                    .put(
                        RESPONSE_CORRELATION_ID_PARAM_NAME,
                        image_correlation_id.to_string(),
                    )
                    .is_err()
                {
                    return;
                }
                response_channel = parsed.to_string();
            }
        }

        let Ok(resp_reg) = self
            .aeron
            .async_add_exclusive_publication(&response_channel, req.response_stream_id)
        else {
            return;
        };

        let mut session = ControlSession {
            control_session_id: session_id,
            connect_correlation_id: req.correlation_id,
            source_sub_tag: sub_tag,
            source_image_correlation_id: image_correlation_id,
            response_pub_reg: Some(resp_reg),
            response_pub: None,
            state: ControlSessionState::Rejected,
            encoded_principal: Vec::new(),
            last_activity_ms: now_ms,
            _session_counter: None,
            reply_queue: VecDeque::with_capacity(8),
            challenge_bytes: Vec::new(),
            auth_rejected_msg: None,
            pending_connect_ok: false,
        };

        if semantic_version_major(req.version) != semantic_version_major(PROTOCOL_SEMANTIC_VERSION)
        {
            session.auth_rejected_msg = Some(format!(
                "incompatible protocol version={}",
                semantic_version_to_string(req.version)
            ));
            self.control_sessions.put(session_id, session);
            return;
        }

        match self.ctx.authenticator.on_connect_request(
            session_id,
            &req.encoded_credentials,
            now_ms,
        ) {
            AuthOutcome::Authenticated(principal) => {
                session.encoded_principal = principal;
                session.state = ControlSessionState::Connected;
                session.pending_connect_ok = true;
                session._session_counter = ArchiveCounters::allocate_control_session_counter(
                    &self.aeron,
                    self.ctx.archive_id,
                    session_id,
                )
                .ok();
            }
            AuthOutcome::Challenge(challenge) => {
                session.state = ControlSessionState::Challenged;
                session.challenge_bytes = challenge;
            }
            AuthOutcome::Rejected => {
                session.state = ControlSessionState::Rejected;
                session.auth_rejected_msg = Some("authentication rejected".to_string());
            }
        }

        self.control_sessions.put(session_id, session);
    }

    fn on_challenge_response(
        &mut self,
        req: ChallengeResponse,
        sub_tag: u8,
        image_correlation_id: i64,
    ) {
        let now_ms = self.ctx.epoch_clock.time();
        let Some(cs) = self.control_sessions.get_mut(req.control_session_id) else {
            return;
        };
        if cs.source_sub_tag != sub_tag || cs.source_image_correlation_id != image_correlation_id {
            return;
        }
        if cs.state != ControlSessionState::Challenged {
            return;
        }
        cs.last_activity_ms = now_ms;
        match self.ctx.authenticator.on_challenge_response(
            cs.control_session_id,
            &req.encoded_credentials,
            now_ms,
        ) {
            AuthOutcome::Authenticated(principal) => {
                cs.encoded_principal = principal;
                cs.state = ControlSessionState::Connected;
                if cs._session_counter.is_none() {
                    cs._session_counter = ArchiveCounters::allocate_control_session_counter(
                        &self.aeron,
                        self.ctx.archive_id,
                        cs.control_session_id,
                    )
                    .ok();
                }
                let msg = encode_control_response(
                    cs.control_session_id,
                    req.correlation_id,
                    cs.control_session_id,
                    ControlResponseCode::Ok,
                    "",
                );
                cs.queue_msg(msg);
            }
            AuthOutcome::Challenge(challenge) => {
                let mut buf = Vec::with_capacity(64 + challenge.len());
                Challenge {
                    control_session_id: cs.control_session_id,
                    correlation_id: req.correlation_id,
                    version: PROTOCOL_SEMANTIC_VERSION,
                    encoded_challenge: challenge,
                }
                .encode(&mut buf);
                cs.queue_msg(buf);
            }
            AuthOutcome::Rejected => {
                cs.state = ControlSessionState::Rejected;
                let msg = encode_control_response(
                    cs.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::AuthenticationRejected as i64,
                    ControlResponseCode::Error,
                    "challenge response rejected",
                );
                cs.queue_msg(msg);
            }
        }
    }

    fn validate_recording_subscription_limit(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
    ) -> bool {
        if self.active_recordings.len() >= self.ctx.max_concurrent_recordings {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::MaxRecordings,
                "max concurrent recordings reached",
            );
            return false;
        }
        true
    }

    fn on_start_recording(&mut self, req: StartRecordingRequest) {
        if !self.validate_recording_subscription_limit(req.control_session_id, req.correlation_id) {
            return;
        }
        let Ok(stripped) = strip_channel_params(&req.channel) else {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                format!("invalid channel URI: {}", req.channel),
            );
            return;
        };

        let sub_channel = if req.source_location == SourceLocation::Local
            && !req.channel.starts_with("aeron-spy:")
            && !req.channel.starts_with("aeron:ipc")
        {
            format!("aeron-spy:{}", req.channel)
        } else {
            req.channel.clone()
        };

        let has_explicit_session = req.channel.contains("session-id=");
        if let Some(dup) = self.recording_subscriptions.iter().find(|s| {
            !s.closed
                && s.stream_id == req.stream_id
                && s.stripped_channel == stripped
                && (!has_explicit_session || s.original_channel == req.channel)
        }) {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::ActiveSubscription,
                format!(
                    "recording already active for subscriptionId={} streamId={} channel={}",
                    dup.subscription_id, req.stream_id, stripped
                ),
            );
            return;
        }

        let reg = match self.aeron.async_add_subscription(&sub_channel, req.stream_id) {
            Ok(r) => r,
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("failed to subscribe: {e}"),
                );
                return;
            }
        };

        let subscription_id = reg.correlation_id();
        self.recording_subscriptions.push(RecordingSubscriptionEntry {
            subscription_id,
            stripped_channel: stripped,
            original_channel: req.channel,
            stream_id: req.stream_id,
            auto_stop: req.auto_stop,
            mode: RecordingSubscriptionMode::Start,
            _channel_tag_id: NULL_VALUE_I64,
            _subscription_tag_id: NULL_VALUE_I64,
            replay_destination: None,
            live_destination: None,
            live_destination_added: false,
            sub_reg: Some(reg),
            subscription: None,
            known_image_corr_ids: Vec::new(),
            closed: false,
        });

        self.send_ok(req.control_session_id, req.correlation_id, subscription_id);
    }

    fn on_extend_recording(&mut self, req: ExtendRecordingRequest) {
        if !self.validate_recording_subscription_limit(req.control_session_id, req.correlation_id) {
            return;
        }
        let desc = match self.catalog.recording_descriptor(req.recording_id) {
            Ok(Some(d)) => d,
            _ => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::UnknownRecording,
                    format!("unknown recordingId={}", req.recording_id),
                );
                return;
            }
        };
        if self.active_recordings.contains_key(req.recording_id)
            || desc.stop_position == NULL_POSITION
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::ActiveRecording,
                format!("cannot extend active recordingId={}", req.recording_id),
            );
            return;
        }

        let Ok(stripped) = strip_channel_params(&req.channel) else {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                format!("invalid channel URI: {}", req.channel),
            );
            return;
        };

        let sub_channel = if req.source_location == SourceLocation::Local
            && !req.channel.starts_with("aeron-spy:")
            && !req.channel.starts_with("aeron:ipc")
        {
            format!("aeron-spy:{}", req.channel)
        } else {
            req.channel.clone()
        };

        let reg = match self.aeron.async_add_subscription(&sub_channel, req.stream_id) {
            Ok(r) => r,
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("failed to subscribe for extend: {e}"),
                );
                return;
            }
        };

        let subscription_id = reg.correlation_id();
        self.recording_subscriptions.push(RecordingSubscriptionEntry {
            subscription_id,
            stripped_channel: stripped,
            original_channel: req.channel,
            stream_id: req.stream_id,
            auto_stop: req.auto_stop,
            mode: RecordingSubscriptionMode::Extend {
                recording_id: req.recording_id,
            },
            _channel_tag_id: NULL_VALUE_I64,
            _subscription_tag_id: NULL_VALUE_I64,
            replay_destination: None,
            live_destination: None,
            live_destination_added: false,
            sub_reg: Some(reg),
            subscription: None,
            known_image_corr_ids: Vec::new(),
            closed: false,
        });

        self.send_ok(req.control_session_id, req.correlation_id, subscription_id);
    }

    fn on_stop_recording(&mut self, req: StopRecordingRequest) {
        let Ok(stripped) = strip_channel_params(&req.channel) else {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::UnknownSubscription,
                "invalid channel",
            );
            return;
        };

        let Some(sub_id) = self
            .recording_subscriptions
            .iter()
            .find(|s| !s.closed && s.stream_id == req.stream_id && s.stripped_channel == stripped)
            .map(|s| s.subscription_id)
        else {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::UnknownSubscription,
                format!(
                    "no recording subscription for streamId={} channel={stripped}",
                    req.stream_id
                ),
            );
            return;
        };

        self.stop_subscription_by_id(sub_id);
        self.send_ok(req.control_session_id, req.correlation_id, sub_id);
    }

    fn on_stop_recording_subscription(&mut self, req: StopRecordingSubscriptionRequest) {
        if !self
            .recording_subscriptions
            .iter()
            .any(|s| !s.closed && s.subscription_id == req.subscription_id)
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::UnknownSubscription,
                format!("unknown subscriptionId={}", req.subscription_id),
            );
            return;
        }
        self.stop_subscription_by_id(req.subscription_id);
        self.send_ok(
            req.control_session_id,
            req.correlation_id,
            req.subscription_id,
        );
    }

    fn on_stop_recording_by_identity(&mut self, req: StopRecordingByIdentityRequest) {
        let is_active = if let Some(info) = self.active_recordings.get_mut(req.recording_id) {
            info.stop_requested = true;
            let mut sh = self.recorder_shared.shared.lock().expect("recorder shared poisoned");
            sh.stop_requests.push_back(req.recording_id);
            self.recorder_shared.has_cmds.store(true, Ordering::Release);
            Some(1i64)
        } else if self.catalog.has_recording(req.recording_id) {
            Some(0i64)
        } else {
            None
        };

        match is_active {
            Some(found) => self.send_ok(req.control_session_id, req.correlation_id, found),
            None => self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={}", req.recording_id),
            ),
        }
    }

    fn stop_subscription_by_id(&mut self, subscription_id: i64) {
        for sub in &mut self.recording_subscriptions {
            if sub.subscription_id == subscription_id {
                sub.closed = true;
                if let Some(s) = sub.subscription.take() {
                    let _ = s.close();
                }
                sub.sub_reg.take();
            }
        }
        let mut to_stop = Vec::new();
        for (rec_id, info) in self.active_recordings.iter_mut() {
            if info.subscription_id == subscription_id && !info.stop_requested {
                info.stop_requested = true;
                to_stop.push(rec_id);
            }
        }
        if !to_stop.is_empty() {
            let mut sh = self.recorder_shared.shared.lock().expect("recorder shared poisoned");
            for rec_id in to_stop {
                sh.stop_requests.push_back(rec_id);
            }
            self.recorder_shared.has_cmds.store(true, Ordering::Release);
        }
    }

    fn on_replay(&mut self, req: ReplayRequest) {
        self.start_replay_internal(
            req.control_session_id,
            req.correlation_id,
            req.recording_id,
            req.position,
            req.length,
            NULL_COUNTER_ID,
            req.file_io_max_length,
            req.replay_stream_id,
            req.replay_channel,
            req.replay_token,
        );
    }

    fn on_bounded_replay(&mut self, req: BoundedReplayRequest) {
        self.start_replay_internal(
            req.control_session_id,
            req.correlation_id,
            req.recording_id,
            req.position,
            req.length,
            req.limit_counter_id,
            req.file_io_max_length,
            req.replay_stream_id,
            req.replay_channel,
            req.replay_token,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn start_replay_internal(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        position: i64,
        length: i64,
        limit_counter_id: i32,
        file_io_max_length: i32,
        replay_stream_id: i32,
        replay_channel: String,
        replay_token: i64,
    ) {
        if replay_token != NULL_VALUE_I64 {
            let now_ms = self.ctx.epoch_clock.time();
            match self.replay_tokens.get(replay_token).copied() {
                Some(entry) if entry.recording_id == recording_id && now_ms <= entry.expiry_ms => {}
                Some(entry) => {
                    if now_ms > entry.expiry_ms {
                        self.replay_tokens.remove(replay_token);
                    }
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::UnauthorisedAction,
                        format!(
                            "invalid or expired replayToken={replay_token} for recordingId={recording_id}"
                        ),
                    );
                    return;
                }
                None => {
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::UnauthorisedAction,
                        format!(
                            "invalid replayToken={replay_token} for recordingId={recording_id}"
                        ),
                    );
                    return;
                }
            }
        }

        let active_count = self.replayer_shared.active_count.load(Ordering::Acquire);
        if active_count >= self.ctx.max_concurrent_replays {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::MaxReplays,
                "max concurrent replays reached",
            );
            return;
        }

        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };

        let active_rec = self.active_recordings.get(recording_id);
        let rec_pos_counter_id = active_rec.map(|a| a.rec_pos_counter_id);
        let current_stop = if let Some(cid) = rec_pos_counter_id {
            self.aeron
                .counters_reader()
                .get_counter_value(cid)
                .unwrap_or(desc.start_position)
        } else {
            desc.stop_position.max(desc.start_position)
        };

        let replay_position = if position == NULL_POSITION {
            desc.start_position
        } else {
            position
        };

        if replay_position < desc.start_position
            || !is_aligned(replay_position as usize, FRAME_ALIGNMENT)
            || (rec_pos_counter_id.is_none() && replay_position > current_stop)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!(
                    "invalid replay position={replay_position} (start={}, stop={current_stop})",
                    desc.start_position
                ),
            );
            return;
        }

        let (is_live, replay_limit) = if length == REPLAY_ALL_AND_FOLLOW {
            if rec_pos_counter_id.is_some() {
                (true, i64::MAX)
            } else {
                (false, current_stop)
            }
        } else if length == REPLAY_ALL_AND_STOP {
            (false, current_stop)
        } else if length < 0 {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!("invalid negative replay length={length}"),
            );
            return;
        } else {
            let end = replay_position.saturating_add(length);
            if rec_pos_counter_id.is_some() {
                (true, end)
            } else {
                (false, end.min(current_stop))
            }
        };

        let term_len = desc.term_buffer_length as usize;
        let bits = position_bits_to_shift(term_len);
        let term_id = compute_term_id_from_position(replay_position, bits, desc.initial_term_id);
        let term_offset = (replay_position as usize) & (term_len - 1);

        let Ok(mut uri) = ChannelUri::parse(&replay_channel) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("invalid replayChannel={replay_channel}"),
            );
            return;
        };

        if let Err(e) = (|| -> aeron_common::error::Result<()> {
            uri.put(INITIAL_TERM_ID_PARAM_NAME, desc.initial_term_id.to_string())?;
            uri.put(TERM_ID_PARAM_NAME, term_id.to_string())?;
            uri.put(TERM_OFFSET_PARAM_NAME, term_offset.to_string())?;
            uri.put(TERM_LENGTH_PARAM_NAME, term_len.to_string())?;
            uri.put(MTU_LENGTH_PARAM_NAME, desc.mtu_length.to_string())?;
            if self.ctx.replay_linger_timeout_ms >= 0 && uri.get(LINGER_PARAM_NAME).is_none() {
                uri.put(
                    LINGER_PARAM_NAME,
                    format!("{}ms", self.ctx.replay_linger_timeout_ms),
                )?;
            }
            Ok(())
        })() {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("invalid replayChannel params: {e}"),
            );
            return;
        }

        let pub_ = match self
            .aeron
            .add_exclusive_publication(&uri.to_string(), replay_stream_id)
        {
            Ok(p) => p,
            Err(e) => {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("failed to create replay publication: {e}"),
                );
                return;
            }
        };

        let seq = self.next_replay_seq;
        self.next_replay_seq += 1;
        let pub_session_id = pub_.session_id();
        let replay_session_id = (seq << 32) | (pub_session_id as u32 as i64);

        let io_max = if file_io_max_length > 0 {
            (file_io_max_length as usize).min(self.ctx.file_io_max_length)
        } else {
            self.ctx.file_io_max_length
        };

        let checksum = self
            .ctx
            .replay_checksum
            .clone()
            .or_else(|| self.ctx.record_checksum.clone());

        let replay_session = ReplaySession::new(
            replay_session_id,
            correlation_id,
            control_session_id,
            &desc,
            replay_position,
            replay_limit,
            current_stop,
            is_live,
            rec_pos_counter_id,
            if limit_counter_id >= 0 {
                Some(limit_counter_id)
            } else {
                None
            },
            io_max,
            pub_,
            self.ctx.get_archive_dir(),
            self.aeron.counters_reader(),
            checksum,
            self.ctx.connect_timeout_ms,
            Arc::clone(&self.ctx.epoch_clock),
            Arc::clone(&self.ctx.nano_clock),
            ArchiveCounters::atomic(&self.counters.replayer_total_read_bytes),
            ArchiveCounters::atomic(&self.counters.replayer_total_read_time),
            ArchiveCounters::atomic(&self.counters.replayer_max_read_time),
        );

        if replay_token != NULL_VALUE_I64 {
            self.replay_tokens.remove(replay_token);
        }
        {
            let mut sh = self.replayer_shared.shared.lock().expect("replayer shared poisoned");
            *sh.active_by_recording.entry(desc.recording_id).or_insert(0) += 1;
            sh.incoming.push_back(replay_session);
            self.replayer_shared.active_count.fetch_add(1, Ordering::AcqRel);
            self.replayer_shared.has_cmds.store(true, Ordering::Release);
        }

        self.send_ok(control_session_id, correlation_id, replay_session_id);
    }

    fn on_stop_replay(&mut self, req: StopReplayRequest) {
        {
            let mut sh = self.replayer_shared.shared.lock().expect("replayer shared poisoned");
            sh.stop_replay_ids.push_back(req.replay_session_id);
            self.replayer_shared.has_cmds.store(true, Ordering::Release);
        }
        self.send_ok(
            req.control_session_id,
            req.correlation_id,
            req.replay_session_id,
        );
    }

    fn on_list_recording(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
    ) {
        match self.catalog.recording_descriptor(recording_id) {
            Ok(Some(mut d)) => {
                if let Some(cs) = self.control_sessions.get_mut(control_session_id) {
                    d.control_session_id = control_session_id;
                    d.correlation_id = correlation_id;
                    let mut buf = Vec::with_capacity(192);
                    d.encode(&mut buf);
                    cs.queue_msg(buf);
                }
            }
            Ok(None) => {
                if let Some(cs) = self.control_sessions.get_mut(control_session_id) {
                    cs.queue_msg(encode_control_response(
                        control_session_id,
                        correlation_id,
                        recording_id,
                        ControlResponseCode::RecordingUnknown,
                        "",
                    ));
                }
            }
            Err(e) => {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("catalog error: {e}"),
                );
            }
        }
    }

    fn on_list_recordings(&mut self, req: ListRecordingsRequest) {
        if req.from_recording_id < 0 || req.record_count <= 0 {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                "invalid list recordings parameters",
            );
            return;
        }
        let descs = match self
            .catalog
            .list_recordings(req.from_recording_id, req.record_count as usize)
        {
            Ok(d) => d,
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("catalog error: {e}"),
                );
                return;
            }
        };

        let count = descs.len();
        if let Some(cs) = self.control_sessions.get_mut(req.control_session_id) {
            for mut d in descs {
                d.control_session_id = req.control_session_id;
                d.correlation_id = req.correlation_id;
                let mut buf = Vec::with_capacity(192);
                d.encode(&mut buf);
                cs.queue_msg(buf);
            }
            if count < req.record_count as usize {
                cs.queue_msg(encode_control_response(
                    req.control_session_id,
                    req.correlation_id,
                    NULL_RECORDING_ID,
                    ControlResponseCode::RecordingUnknown,
                    "",
                ));
            }
        }
    }

    fn on_list_recordings_for_uri(&mut self, req: ListRecordingsForUriRequest) {
        if req.from_recording_id < 0 || req.record_count <= 0 {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                "invalid list recordings for uri parameters",
            );
            return;
        }
        let descs = match self.catalog.list_recordings_for_uri(
            req.from_recording_id,
            req.record_count as usize,
            req.stream_id,
            &req.channel,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("catalog error: {e}"),
                );
                return;
            }
        };

        let count = descs.len();
        if let Some(cs) = self.control_sessions.get_mut(req.control_session_id) {
            for mut d in descs {
                d.control_session_id = req.control_session_id;
                d.correlation_id = req.correlation_id;
                let mut buf = Vec::with_capacity(192);
                d.encode(&mut buf);
                cs.queue_msg(buf);
            }
            if count < req.record_count as usize {
                cs.queue_msg(encode_control_response(
                    req.control_session_id,
                    req.correlation_id,
                    NULL_RECORDING_ID,
                    ControlResponseCode::RecordingUnknown,
                    "",
                ));
            }
        }
    }

    fn on_find_last_matching_recording(&mut self, req: FindLastMatchingRecordingRequest) {
        match self.catalog.find_last_matching_recording(
            req.min_recording_id,
            req.session_id,
            req.stream_id,
            &req.channel,
        ) {
            Ok(id) => self.send_ok(req.control_session_id, req.correlation_id, id),
            Err(e) => self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                format!("catalog error: {e}"),
            ),
        }
    }

    fn on_list_recording_subscriptions(&mut self, req: ListRecordingSubscriptionsRequest) {
        if req.pseudo_index < 0 || req.subscription_count <= 0 {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                "invalid list subscriptions parameters",
            );
            return;
        }
        let mut matched = Vec::new();
        for s in self.recording_subscriptions.iter().filter(|s| !s.closed) {
            if req.apply_stream_id && s.stream_id != req.stream_id {
                continue;
            }
            if !req.channel.is_empty() && !s.stripped_channel.contains(&req.channel) {
                continue;
            }
            matched.push(RecordingSubscriptionDescriptor {
                control_session_id: req.control_session_id,
                correlation_id: req.correlation_id,
                subscription_id: s.subscription_id,
                stream_id: s.stream_id,
                stripped_channel: s.stripped_channel.clone(),
            });
        }
        let start = (req.pseudo_index as usize).min(matched.len());
        let end = (start + req.subscription_count as usize).min(matched.len());
        let slice = &matched[start..end];
        let count = slice.len();
        if let Some(cs) = self.control_sessions.get_mut(req.control_session_id) {
            for desc in slice {
                let mut buf = Vec::with_capacity(128);
                desc.encode(&mut buf);
                cs.queue_msg(buf);
            }
            if count < req.subscription_count as usize {
                cs.queue_msg(encode_control_response(
                    req.control_session_id,
                    req.correlation_id,
                    NULL_RECORDING_ID,
                    ControlResponseCode::SubscriptionUnknown,
                    "",
                ));
            }
        }
    }

    fn has_active_replay(&self, recording_id: i64) -> bool {
        if self.replayer_shared.active_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let sh = self.replayer_shared.shared.lock().expect("replayer shared poisoned");
        sh.active_by_recording.get(&recording_id).copied().unwrap_or(0) > 0
    }

    fn is_local_control_target(&self, channel: &str, stream_id: i32) -> bool {
        let matches_target = |target_ch: &str, target_sid: i32| -> bool {
            if stream_id != target_sid {
                return false;
            }
            if channel == target_ch {
                return true;
            }
            let Ok(req_uri) = ChannelUri::parse(channel) else {
                // Treat malformed source URIs conservatively as potentially local.
                return true;
            };
            let Ok(tgt_uri) = ChannelUri::parse(target_ch) else {
                return false;
            };
            if req_uri.media() != tgt_uri.media() {
                return false;
            }
            if req_uri.media() == "ipc" {
                return true;
            }
            match (
                req_uri.get("endpoint").or_else(|| req_uri.get("control")),
                tgt_uri.get("endpoint").or_else(|| tgt_uri.get("control")),
            ) {
                (Some(a), Some(b)) => endpoints_could_alias(a, b),
                // Missing explicit endpoint/control on matching UDP stream could bind wildcard/local.
                _ => true,
            }
        };
        matches_target(
            self.ctx.get_local_control_channel(),
            self.ctx.get_local_control_stream_id(),
        ) || (self.ctx.is_control_channel_enabled()
            && self
                .ctx
                .get_control_channel()
                .is_some_and(|ch| matches_target(ch, self.ctx.get_control_stream_id())))
    }

    fn validated_descriptor_lengths(desc: &RecordingDescriptor) -> Option<(usize, usize)> {
        let term_len = usize::try_from(desc.term_buffer_length)
            .ok()
            .filter(|&n| n > 0 && n.is_power_of_two())?;
        let seg_len = usize::try_from(desc.segment_file_length)
            .ok()
            .filter(|&n| n >= term_len && n.is_power_of_two())?;
        Some((term_len, seg_len))
    }

    fn has_active_replication(&self, recording_id: i64) -> bool {
        self.replications.iter().any(|r| {
            r.dst_recording_id == recording_id
                || r.local_recording_id == recording_id
                || (r.src_recording_id == recording_id
                    && self.is_local_control_target(&r.src_control_channel, r.src_control_stream_id))
        })
    }

    fn on_truncate_recording(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        position: i64,
    ) {
        if self.active_recordings.contains_key(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::ActiveRecording,
                format!("cannot truncate active recordingId={recording_id}"),
            );
            return;
        }
        if self.has_active_replay(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot truncate recordingId={recording_id} while replay is active"),
            );
            return;
        }
        if self.has_active_replication(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot truncate recordingId={recording_id} while replication is active"),
            );
            return;
        }
        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };
        if position < desc.start_position
            || position > desc.stop_position
            || !is_aligned(position as usize, FRAME_ALIGNMENT)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!(
                    "invalid truncate position={position} for [{}, {}]",
                    desc.start_position, desc.stop_position
                ),
            );
            return;
        }
        if position == desc.stop_position {
            self.send_ok(control_session_id, correlation_id, 0);
            return;
        }

        let Some((term_len, seg_len)) = Self::validated_descriptor_lengths(&desc) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("corrupt descriptor lengths for recordingId={recording_id}"),
            );
            return;
        };
        let target_seg_base =
            segment_file_base_position(desc.start_position, position, term_len, seg_len);
        let term_offset = (position as usize) & (term_len - 1);
        let term_begin = position - term_offset as i64;
        let seg_offset = (term_begin - target_seg_base) as usize + term_offset;

        let dir = self.ctx.get_archive_dir();
        let segs = match list_segment_files(dir, recording_id) {
            Ok(segs) => segs,
            Err(e) => {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("truncate list segments error: {e}"),
                );
                return;
            }
        };
        // Update catalog BEFORE deleting/zeroing segment files.
        if let Err(e) = self.catalog.update_stop_position(recording_id, position) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("truncate catalog error: {e}"),
            );
            return;
        }

        let mut deleted = 0i64;
        for (seg_base, path) in segs {
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                continue;
            }
            if seg_base > target_seg_base
                || (seg_base == target_seg_base
                    && seg_offset == 0
                    && position == desc.start_position)
            {
                if let Err(e) = std::fs::remove_file(&path) {
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::Generic,
                        format!("truncate segment remove error: {e}"),
                    );
                    return;
                }
                deleted += 1;
            } else if seg_base == target_seg_base && seg_offset < seg_len {
                let mut f = match open_nofollow_regular(&path, false, true) {
                    Ok(f) => f,
                    Err(e) => {
                        self.send_err(
                            control_session_id,
                            correlation_id,
                            ArchiveErrorCode::Generic,
                            format!("truncate open error: {e}"),
                        );
                        return;
                    }
                };
                use std::io::Seek;
                if let Err(e) = f.seek(std::io::SeekFrom::Start(seg_offset as u64)) {
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::Generic,
                        format!("truncate seek error: {e}"),
                    );
                    return;
                }
                let zeros = vec![0u8; (seg_len - seg_offset).min(65536)];
                let mut rem = seg_len - seg_offset;
                while rem > 0 {
                    let n = rem.min(zeros.len());
                    if let Err(e) = f.write_all(&zeros[..n]) {
                        self.send_err(
                            control_session_id,
                            correlation_id,
                            ArchiveErrorCode::Generic,
                            format!("truncate write error: {e}"),
                        );
                        return;
                    }
                    rem -= n;
                }
                if self.ctx.file_sync_level > 0 {
                    if let Err(e) = f.sync_data() {
                        self.send_err(
                            control_session_id,
                            correlation_id,
                            ArchiveErrorCode::Generic,
                            format!("truncate sync error: {e}"),
                        );
                        return;
                    }
                }
            }
        }

        if deleted > 0 && self.ctx.file_sync_level > 1 {
            if let Err(e) = crate::catalog::sync_dir(dir) {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("truncate dir sync error: {e}"),
                );
                return;
            }
        }

        self.send_ok(control_session_id, correlation_id, deleted);
    }

    fn on_purge_recording(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
    ) {
        if self.active_recordings.contains_key(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::ActiveRecording,
                format!("cannot purge active recordingId={recording_id}"),
            );
            return;
        }
        if self.has_active_replay(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot purge recordingId={recording_id} while replay is active"),
            );
            return;
        }
        if self.has_active_replication(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot purge recordingId={recording_id} while replication is active"),
            );
            return;
        }
        if !self.catalog.has_recording(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        }

        let dir = self.ctx.get_archive_dir();
        let segs = match list_segment_files(dir, recording_id) {
            Ok(segs) => segs,
            Err(e) => {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("purge list segments error: {e}"),
                );
                return;
            }
        };
        // Mark Deleted in catalog BEFORE removing segment files.
        if let Err(e) = self
            .catalog
            .change_state(recording_id, RecordingState::Deleted)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("purge failed: {e}"),
            );
            return;
        }

        let mut deleted = 0i64;
        for (_, path) in segs {
            match std::fs::remove_file(&path) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::Generic,
                        format!("purge segment remove error: {e}"),
                    );
                    return;
                }
            }
        }
        if deleted > 0 && self.ctx.file_sync_level > 1 {
            if let Err(e) = crate::catalog::sync_dir(dir) {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("purge dir sync error: {e}"),
                );
                return;
            }
        }

        self.send_recording_signal(
            control_session_id,
            correlation_id,
            recording_id,
            NULL_VALUE_I64,
            NULL_POSITION,
            RecordingSignal::Delete,
        );
        self.send_ok(control_session_id, correlation_id, deleted);
    }

    fn on_detach_segments(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        new_start_position: i64,
    ) {
        if self.has_active_replay(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot detach segments of recordingId={recording_id} while replay is active"),
            );
            return;
        }
        if self.has_active_replication(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!(
                    "cannot detach segments of recordingId={recording_id} while replication is active"
                ),
            );
            return;
        }
        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };
        let Some((term_len, seg_len)) = Self::validated_descriptor_lengths(&desc) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("corrupt descriptor lengths for recordingId={recording_id}"),
            );
            return;
        };
        let max_pos = if desc.stop_position != NULL_POSITION {
            desc.stop_position.max(desc.start_position)
        } else {
            let Some(info) = self.active_recordings.get(recording_id) else {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::InvalidPosition,
                    format!(
                        "cannot determine live upper bound for active recordingId={recording_id}"
                    ),
                );
                return;
            };
            match self
                .aeron
                .counters_reader()
                .get_counter_value(info.rec_pos_counter_id)
            {
                Ok(v) if v >= desc.start_position => v,
                _ => {
                    self.send_err(
                        control_session_id,
                        correlation_id,
                        ArchiveErrorCode::InvalidPosition,
                        format!("unreadable RecordingPos for active recordingId={recording_id}"),
                    );
                    return;
                }
            }
        };
        if new_start_position < desc.start_position || new_start_position > max_pos {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!(
                    "newStartPosition={new_start_position} must be a segment base position in [{}, {max_pos}]",
                    desc.start_position
                ),
            );
            return;
        }
        let expected_base = segment_file_base_position(
            desc.start_position,
            new_start_position,
            term_len,
            seg_len,
        );
        if expected_base != new_start_position {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!(
                    "newStartPosition={new_start_position} must be a segment base position in [{}, {max_pos}]",
                    desc.start_position
                ),
            );
            return;
        }
        if let Err(e) = self
            .catalog
            .update_start_position(recording_id, new_start_position)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("detach update error: {e}"),
            );
            return;
        }
        self.send_ok(control_session_id, correlation_id, 0);
    }

    fn on_delete_detached_segments(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
    ) {
        if self.has_active_replay(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!(
                    "cannot delete detached segments of recordingId={recording_id} while replay is active"
                ),
            );
            return;
        }
        if self.has_active_replication(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!(
                    "cannot delete detached segments of recordingId={recording_id} while replication is active"
                ),
            );
            return;
        }
        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };
        let Some((term_len, seg_len)) = Self::validated_descriptor_lengths(&desc) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("corrupt descriptor lengths for recordingId={recording_id}"),
            );
            return;
        };
        let start_seg_base = segment_file_base_position(
            desc.start_position,
            desc.start_position,
            term_len,
            seg_len,
        );
        self.remove_segments_before(
            control_session_id,
            correlation_id,
            recording_id,
            start_seg_base,
            "delete detached segments",
        );
    }

    fn remove_segments_before(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        cutoff_position: i64,
        op_name: &str,
    ) {
        let mut deleted = 0i64;
        let dir = self.ctx.get_archive_dir();
        let segs = match list_segment_files(dir, recording_id) {
            Ok(segs) => segs,
            Err(e) => {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("{op_name} list error: {e}"),
                );
                return;
            }
        };
        for (seg_base, path) in segs {
            if seg_base < cutoff_position {
                match std::fs::remove_file(&path) {
                    Ok(()) => deleted += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        self.send_err(
                            control_session_id,
                            correlation_id,
                            ArchiveErrorCode::Generic,
                            format!("{op_name} remove error: {e}"),
                        );
                        return;
                    }
                }
            }
        }
        if deleted > 0 && self.ctx.file_sync_level > 1 {
            if let Err(e) = crate::catalog::sync_dir(dir) {
                self.send_err(
                    control_session_id,
                    correlation_id,
                    ArchiveErrorCode::Generic,
                    format!("{op_name} dir sync error: {e}"),
                );
                return;
            }
        }
        if deleted > 0 {
            self.send_recording_signal(
                control_session_id,
                correlation_id,
                recording_id,
                NULL_VALUE_I64,
                cutoff_position,
                RecordingSignal::Delete,
            );
        }
        self.send_ok(control_session_id, correlation_id, deleted);
    }

    fn on_purge_segments(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
        new_start_position: i64,
    ) {
        if self.active_recordings.contains_key(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::ActiveRecording,
                format!("cannot purge segments of active recordingId={recording_id}"),
            );
            return;
        }
        if self.has_active_replay(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("cannot purge segments of recordingId={recording_id} while replay is active"),
            );
            return;
        }
        if self.has_active_replication(recording_id) {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!(
                    "cannot purge segments of recordingId={recording_id} while replication is active"
                ),
            );
            return;
        }
        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };
        if new_start_position < desc.start_position
            || (desc.stop_position != NULL_POSITION && new_start_position > desc.stop_position)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!("invalid purgeSegments newStartPosition={new_start_position}"),
            );
            return;
        }
        let Some((term_len, seg_len)) = Self::validated_descriptor_lengths(&desc) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("corrupt descriptor lengths for recordingId={recording_id}"),
            );
            return;
        };
        let expected_base = segment_file_base_position(
            desc.start_position,
            new_start_position,
            term_len,
            seg_len,
        );
        if expected_base != new_start_position {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::InvalidPosition,
                format!("invalid purgeSegments newStartPosition={new_start_position}"),
            );
            return;
        }
        if let Err(e) = self
            .catalog
            .update_start_position(recording_id, new_start_position)
        {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::Generic,
                format!("purgeSegments update error: {e}"),
            );
            return;
        }
        self.remove_segments_before(
            control_session_id,
            correlation_id,
            recording_id,
            new_start_position,
            "purgeSegments",
        );
    }

    fn on_attach_segments(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        recording_id: i64,
    ) {
        let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={recording_id}"),
            );
            return;
        };
        let seg_len = desc.segment_file_length as i64;
        let mut candidate_start = desc.start_position;
        let mut attached = 0i64;
        let dir = self.ctx.get_archive_dir();

        while candidate_start >= seg_len {
            let prev = candidate_start - seg_len;
            let prev_path = dir.join(segment_file_name(recording_id, prev));
            if prev_path.exists() {
                candidate_start = prev;
                attached += 1;
            } else {
                break;
            }
        }

        if attached > 0 {
            let _ = self
                .catalog
                .update_start_position(recording_id, candidate_start);
        }
        self.send_ok(control_session_id, correlation_id, attached);
    }

    fn on_migrate_segments(&mut self, req: MigrateSegmentsRequest) {
        if self.active_recordings.contains_key(req.src_recording_id)
            || self.active_recordings.contains_key(req.dst_recording_id)
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::ActiveRecording,
                "cannot migrate segments for active recordings",
            );
            return;
        }
        if self.has_active_replay(req.src_recording_id)
            || self.has_active_replay(req.dst_recording_id)
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                "cannot migrate segments while replay is active",
            );
            return;
        }
        if self.has_active_replication(req.src_recording_id)
            || self.has_active_replication(req.dst_recording_id)
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                "cannot migrate segments while replication is active",
            );
            return;
        }
        match self
            .catalog
            .migrate_segments_offline(req.src_recording_id, req.dst_recording_id)
        {
            Ok(migrated) => self.send_ok(req.control_session_id, req.correlation_id, migrated),
            Err(ArchiveError::Protocol { code, message, .. }) => {
                self.send_err(req.control_session_id, req.correlation_id, code, message);
            }
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::Generic,
                    e.to_string(),
                );
            }
        }
    }

    fn on_update_channel(&mut self, req: UpdateChannelRequest) {
        if !self.catalog.has_recording(req.recording_id) {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::UnknownRecording,
                format!("unknown recordingId={}", req.recording_id),
            );
            return;
        }
        let Ok(stripped) = strip_channel_params(&req.channel) else {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                format!("invalid newChannel={}", req.channel),
            );
            return;
        };
        if let Err(e) = self
            .catalog
            .update_channel(req.recording_id, &stripped, &req.channel)
        {
            self.send_err(
                req.control_session_id,
                req.correlation_id,
                ArchiveErrorCode::Generic,
                format!("update channel failed: {e}"),
            );
            return;
        }
        self.send_ok(req.control_session_id, req.correlation_id, 0);
    }

    fn on_replicate(&mut self, req: ReplicateRequest) {
        let existing_stop = if req.dst_recording_id != NULL_RECORDING_ID {
            match self.catalog.recording_descriptor(req.dst_recording_id) {
                Ok(Some(d)) => Some(d.stop_position.max(d.start_position)),
                _ => {
                    self.send_err(
                        req.control_session_id,
                        req.correlation_id,
                        ArchiveErrorCode::UnknownRecording,
                        format!("unknown dstRecordingId={}", req.dst_recording_id),
                    );
                    return;
                }
            }
        } else {
            None
        };

        let replication_id = self.next_replication_id;
        self.next_replication_id += 1;

        let repl_ch = if !req.replication_channel.is_empty() {
            req.replication_channel.clone()
        } else {
            self.ctx.replication_channel.clone()
        };

        match ReplicationSession::new(
            replication_id,
            req.correlation_id,
            req.control_session_id,
            req.src_recording_id,
            req.dst_recording_id,
            req.stop_position,
            req.channel_tag_id,
            req.subscription_tag_id,
            req.src_control_stream_id,
            req.file_io_max_length,
            req.replication_session_id,
            req.src_control_channel,
            req.live_destination,
            repl_ch,
            req.encoded_credentials,
            Arc::clone(&self.ctx.credentials_supplier),
            req.src_response_channel,
            existing_stop,
            &format!("{UDP_CHANNEL}?{ENDPOINT_PARAM_NAME}=localhost:0"),
            &self.aeron,
            self.ctx.connect_timeout_ms,
            Arc::clone(&self.ctx.epoch_clock),
        ) {
            Ok(sess) => {
                self.replications.push(sess);
                self.send_ok(req.control_session_id, req.correlation_id, replication_id);
            }
            Err(e) => {
                self.send_err(
                    req.control_session_id,
                    req.correlation_id,
                    ArchiveErrorCode::ReplicationConnectionFailure,
                    format!("failed to initiate replication: {e}"),
                );
            }
        }
    }

    fn on_stop_replication(
        &mut self,
        control_session_id: i64,
        correlation_id: i64,
        replication_id: i64,
    ) {
        let Some(repl) = self
            .replications
            .iter_mut()
            .find(|r| r.replication_id == replication_id)
        else {
            self.send_err(
                control_session_id,
                correlation_id,
                ArchiveErrorCode::UnknownReplication,
                format!("unknown replicationId={replication_id}"),
            );
            return;
        };
        let local_rec_id = repl.local_recording_id;
        let local_sub_id = repl.local_subscription_id;
        repl.stop();
        if local_sub_id != NULL_VALUE_I64 {
            self.stop_subscription_by_id(local_sub_id);
        }
        if local_rec_id != NULL_RECORDING_ID && self.active_recordings.contains_key(local_rec_id)
        {
            let mut sh = self.recorder_shared.shared.lock().expect("recorder shared poisoned");
            sh.stop_requests.push_back(local_rec_id);
            self.recorder_shared.has_cmds.store(true, Ordering::Release);
        }
        self.send_ok(control_session_id, correlation_id, 0);
    }

    fn poll_recording_subscriptions(&mut self) -> usize {
        let mut work = 0usize;
        let mut new_images: Vec<(usize, Arc<Image>)> = Vec::new();

        for (idx, entry) in self.recording_subscriptions.iter_mut().enumerate() {
            if entry.closed {
                continue;
            }
            if let Some(reg) = entry.sub_reg.take() {
                match reg.poll() {
                    Ok(Some(sub)) => {
                        if let Some(r_dest) = entry.replay_destination.as_deref() {
                            if entry.live_destination.is_some() {
                                let _ = sub.add_destination(r_dest);
                            }
                        }
                        if let Some(l_dest) = entry.live_destination.as_deref() {
                            let _ = sub.add_destination(l_dest);
                        }
                        let resolved = aeron_common::counters::find_local_sockaddr(
                            &self.aeron.counters_reader(),
                            sub.channel_status_id(),
                        );
                        for repl in &mut self.replications {
                            if repl.local_subscription_id == entry.subscription_id {
                                repl.on_local_subscription_ready(
                                    entry.subscription_id,
                                    resolved.as_deref(),
                                );
                            }
                        }
                        entry.subscription = Some(sub);
                        work += 1;
                    }
                    Ok(None) => {
                        entry.sub_reg = Some(reg);
                        continue;
                    }
                    Err(_) => {
                        entry.closed = true;
                        continue;
                    }
                }
            }
            let Some(sub) = entry.subscription.as_ref() else {
                continue;
            };
            let images = sub.images();
            for img in images.iter() {
                let cid = img.correlation_id();
                if !entry.known_image_corr_ids.contains(&cid) {
                    entry.known_image_corr_ids.push(cid);
                    new_images.push((idx, Arc::clone(img)));
                }
            }
        }

        for (idx, image) in new_images {
            work += self.on_available_image(idx, image);
        }

        self.recording_subscriptions.retain(|s| !s.closed);
        work
    }

    fn on_available_image(&mut self, sub_idx: usize, image: Arc<Image>) -> usize {
        let entry = &self.recording_subscriptions[sub_idx];
        let sub_id = entry.subscription_id;
        let mode = entry.mode;
        let auto_stop = entry.auto_stop;
        let original_channel = entry.original_channel.clone();
        let stripped_channel = entry.stripped_channel.clone();
        let stream_id = entry.stream_id;

        let join_pos = image.join_position();
        let start_pos = join_pos;

        let (recording_id, writer_start_pos, extend_rollback) = match mode {
            RecordingSubscriptionMode::Start => {
                let id = match self.catalog.add_new_recording(
                    start_pos,
                    NULL_POSITION,
                    self.ctx.epoch_clock.time(),
                    NULL_TIMESTAMP,
                    image.initial_term_id(),
                    self.ctx.segment_file_length as i32,
                    image.term_buffer_length() as i32,
                    image.mtu_length() as i32,
                    image.session_id(),
                    stream_id,
                    &stripped_channel,
                    &original_channel,
                    image.source_identity(),
                ) {
                    Ok(id) => id,
                    Err(_) => return 0,
                };
                (id, start_pos, None)
            }
            RecordingSubscriptionMode::Extend { recording_id } => {
                let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) else {
                    return 0;
                };
                if desc.initial_term_id != image.initial_term_id()
                    || desc.term_buffer_length != image.term_buffer_length() as i32
                    || desc.stop_position == NULL_POSITION
                    || join_pos != desc.stop_position
                {
                    self.broadcast_recording_signal(
                        recording_id,
                        sub_id,
                        join_pos,
                        RecordingSignal::Stop,
                    );
                    if let Some(sub) = self.recording_subscriptions.get_mut(sub_idx) {
                        sub.closed = true;
                        if let Some(s) = sub.subscription.take() {
                            let _ = s.close();
                        }
                    }
                    return 1;
                }
                if self
                    .catalog
                    .extend_recording(recording_id, image.session_id(), image.mtu_length() as i32)
                    .is_err()
                {
                    return 0;
                }
                (
                    recording_id,
                    desc.start_position,
                    Some((desc.stop_position, desc.stop_timestamp)),
                )
            }
        };

        let Ok(rec_pos) = RecordingPos::allocate(
            &self.aeron,
            self.ctx.archive_id,
            recording_id,
            image.session_id(),
            stream_id,
            &stripped_channel,
            image.source_identity(),
        ) else {
            if let Some((prev_stop_pos, prev_stop_ts)) = extend_rollback {
                let _ = self
                    .catalog
                    .recording_stopped(recording_id, prev_stop_pos, prev_stop_ts);
            } else {
                let _ = self
                    .catalog
                    .change_state(recording_id, RecordingState::Deleted);
            }
            return 0;
        };
        let rec_pos_id = rec_pos.id();

        let Ok(writer) = RecordingWriter::new(
            recording_id,
            self.ctx.get_archive_dir(),
            writer_start_pos,
            join_pos,
            image.term_buffer_length(),
            self.ctx.segment_file_length,
            self.ctx.file_sync_level,
            self.ctx.record_checksum.clone(),
            self.ctx.file_io_max_length,
            Arc::clone(&self.ctx.nano_clock),
            ArchiveCounters::atomic(&self.counters.recorder_total_write_bytes),
            ArchiveCounters::atomic(&self.counters.recorder_total_write_time),
            ArchiveCounters::atomic(&self.counters.recorder_max_write_time),
        ) else {
            drop(rec_pos);
            if let Some((prev_stop_pos, prev_stop_ts)) = extend_rollback {
                let _ = self
                    .catalog
                    .recording_stopped(recording_id, prev_stop_pos, prev_stop_ts);
            } else {
                let _ = self
                    .catalog
                    .change_state(recording_id, RecordingState::Deleted);
            }
            return 0;
        };

        let session = RecordingSession::new(
            recording_id,
            sub_id,
            writer_start_pos,
            auto_stop,
            image,
            rec_pos,
            writer,
            self.ctx.file_io_max_length,
        );

        self.active_recordings.put(
            recording_id,
            ActiveRecordingInfo {
                subscription_id: sub_id,
                rec_pos_counter_id: rec_pos_id,
                stop_requested: false,
            },
        );

        {
            let mut sh = self.recorder_shared.shared.lock().expect("recorder shared poisoned");
            sh.incoming.push_back(session);
            self.recorder_shared.has_cmds.store(true, Ordering::Release);
        }

        if let Ok(Some(desc)) = self.catalog.recording_descriptor(recording_id) {
            self.emit_recording_started(&desc);
        }
        let signal = match mode {
            RecordingSubscriptionMode::Start => RecordingSignal::Start,
            RecordingSubscriptionMode::Extend { .. } => RecordingSignal::Extend,
        };
        let mut repl_signal_target: Option<(i64, i64)> = None;
        for repl in &mut self.replications {
            if repl.local_subscription_id == sub_id {
                repl.on_local_recording_created(recording_id, sub_id);
                repl_signal_target = Some((repl.control_session_id, repl.replication_id));
            }
        }
        if let Some((ctrl_id, repl_id)) = repl_signal_target {
            self.send_recording_signal(ctrl_id, repl_id, recording_id, sub_id, join_pos, signal);
        } else {
            self.broadcast_recording_signal(recording_id, sub_id, join_pos, signal);
        }

        1
    }

    fn process_recorder_events(&mut self) -> usize {
        if !self.recorder_shared.has_events.load(Ordering::Acquire) {
            return 0;
        }
        let mut finished = Vec::new();
        let mut progress = Vec::new();
        {
            let mut sh = self.recorder_shared.shared.lock().expect("recorder shared poisoned");
            while let Some(ev) = sh.progress.pop_front() {
                progress.push(ev);
            }
            while let Some(ev) = sh.finished.pop_front() {
                finished.push(ev);
            }
            self.recorder_shared.has_events.store(false, Ordering::Release);
        }

        let mut work = 0usize;
        for p in progress {
            self.emit_recording_progress(p.recording_id, p.start_position, p.position);
            for repl in &mut self.replications {
                if repl.local_recording_id == p.recording_id {
                    repl.on_local_recording_progress(p.position);
                }
            }
            work += 1;
        }

        for f in finished {
            self.active_recordings.remove(f.recording_id);
            let now_ms = self.ctx.epoch_clock.time();
            let _ = self
                .catalog
                .recording_stopped(f.recording_id, f.stop_position, now_ms);
            if let Ok(Some(desc)) = self.catalog.recording_descriptor(f.recording_id) {
                self.emit_recording_stopped(f.recording_id, desc.start_position, f.stop_position);
            }
            {
                let mut sh = self.replayer_shared.shared.lock().expect("replayer shared poisoned");
                sh.recording_stopped
                    .push_back((f.recording_id, f.stop_position));
                self.replayer_shared.has_cmds.store(true, Ordering::Release);
            }
            let mut repl_signal_target: Option<(i64, i64)> = None;
            for repl in &mut self.replications {
                if repl.local_recording_id == f.recording_id {
                    repl.on_local_recording_stopped(f.stop_position);
                    if repl.local_subscription_id == f.subscription_id {
                        repl_signal_target = Some((repl.control_session_id, repl.replication_id));
                    }
                }
            }
            if let Some((ctrl_id, repl_id)) = repl_signal_target {
                self.send_recording_signal(
                    ctrl_id,
                    repl_id,
                    f.recording_id,
                    f.subscription_id,
                    f.stop_position,
                    RecordingSignal::Stop,
                );
            } else {
                self.broadcast_recording_signal(
                    f.recording_id,
                    f.subscription_id,
                    f.stop_position,
                    RecordingSignal::Stop,
                );
            }

            let auto_stop = self
                .recording_subscriptions
                .iter()
                .find(|s| s.subscription_id == f.subscription_id)
                .map(|s| s.auto_stop)
                .unwrap_or(false);
            if auto_stop {
                self.stop_subscription_by_id(f.subscription_id);
            }
            work += 1;
        }

        work
    }

    fn process_replayer_errors(&mut self) -> usize {
        if !self.replayer_shared.has_errors.load(Ordering::Acquire) {
            return 0;
        }
        let mut errs = Vec::new();
        {
            let mut sh = self.replayer_shared.shared.lock().expect("replayer shared poisoned");
            while let Some(e) = sh.errors.pop_front() {
                errs.push(e);
            }
            self.replayer_shared.has_errors.store(false, Ordering::Release);
        }
        let work = errs.len();
        for (cs_id, corr_id, code, msg) in errs {
            self.send_err(cs_id, corr_id, code, msg);
        }
        work
    }

    fn process_replications(&mut self) -> usize {
        let mut work = 0usize;
        let mut i = 0usize;
        while i < self.replications.len() {
            let mut deferred_actions = Vec::new();
            {
                let repl = &mut self.replications[i];
                work += repl.do_work(&self.aeron);
                std::mem::swap(&mut deferred_actions, &mut repl.actions);
            }

            let repl_ctrl_id = self.replications[i].control_session_id;
            let repl_id = self.replications[i].replication_id;
            for action in deferred_actions {
                match action {
                    ReplicationAction::CreateOrExtendRecording {
                        dst_recording_id,
                        channel,
                        stream_id,
                        replay_destination,
                        live_destination,
                        channel_tag_id,
                        subscription_tag_id,
                        auto_stop,
                        ..
                    } => {
                        let Ok(stripped) = strip_channel_params(&channel) else {
                            continue;
                        };
                        let mut sub_uri = channel.clone();
                        if !live_destination.is_empty() {
                            if let Ok(mut parsed) = ChannelUri::parse(&sub_uri) {
                                if parsed.put("control-mode", "manual").is_ok() {
                                    sub_uri = parsed.to_string();
                                }
                            }
                        }
                        if let Ok(reg) = self.aeron.async_add_subscription(&sub_uri, stream_id) {
                            let sub_id = reg.correlation_id();
                            let mode = if dst_recording_id != NULL_RECORDING_ID {
                                RecordingSubscriptionMode::Extend {
                                    recording_id: dst_recording_id,
                                }
                            } else {
                                RecordingSubscriptionMode::Start
                            };
                            self.replications[i].local_subscription_id = sub_id;
                            self.recording_subscriptions.push(RecordingSubscriptionEntry {
                                subscription_id: sub_id,
                                stripped_channel: stripped,
                                original_channel: channel,
                                stream_id,
                                auto_stop,
                                mode,
                                _channel_tag_id: channel_tag_id,
                                _subscription_tag_id: subscription_tag_id,
                                replay_destination: if replay_destination.is_empty() {
                                    None
                                } else {
                                    Some(replay_destination)
                                },
                                live_destination: if live_destination.is_empty() {
                                    None
                                } else {
                                    Some(live_destination)
                                },
                                live_destination_added: false,
                                sub_reg: Some(reg),
                                subscription: None,
                                known_image_corr_ids: Vec::new(),
                                closed: false,
                            });
                        }
                    }
                    ReplicationAction::Signal {
                        recording_id,
                        subscription_id,
                        position,
                        signal,
                    } => {
                        self.send_recording_signal(
                            repl_ctrl_id,
                            repl_id,
                            recording_id,
                            subscription_id,
                            position,
                            signal,
                        );
                    }
                    ReplicationAction::Failed {
                        correlation_id,
                        code,
                        message,
                    } => {
                        self.send_err(repl_ctrl_id, correlation_id, code, message);
                    }
                    ReplicationAction::Completed => {}
                }
            }

            let sub_id = self.replications[i].local_subscription_id;
            let live_dest = self.replications[i].live_destination.clone();
            if !live_dest.is_empty() {
                if let Some(entry) = self
                    .recording_subscriptions
                    .iter_mut()
                    .find(|s| s.subscription_id == sub_id)
                {
                    if let Some(sub) = entry.subscription.as_ref() {
                        if !entry.live_destination_added {
                            let _ = sub.add_destination(&live_dest);
                            entry.live_destination_added = true;
                        }
                    }
                }
            }

            if self.replications[i].state == ReplicationState::Done {
                let local_sub_id = self.replications[i].local_subscription_id;
                if local_sub_id != NULL_VALUE_I64 {
                    self.stop_subscription_by_id(local_sub_id);
                }
                self.replications.swap_remove(i);
                work += 1;
                continue;
            }
            i += 1;
        }
        work
    }

    fn flush_control_sessions(&mut self) -> usize {
        let now_ms = self.ctx.epoch_clock.time();
        let timeout_ms = self.ctx.control_session_timeout_ms;
        let connect_timeout_ms = self.ctx.connect_timeout_ms;
        let local_imgs = self.local_control_sub.sub.images();
        let udp_imgs = self.udp_control_sub.as_ref().map(|u| u.sub.images());
        let mut work = 0usize;

        for cs in self.control_sessions.values_mut() {
            work += cs.flush_replies(self.ctx.epoch_clock.as_ref(), connect_timeout_ms);
            let source_alive = if cs.source_sub_tag == 0 {
                local_imgs
                    .iter()
                    .any(|img| img.correlation_id() == cs.source_image_correlation_id)
            } else {
                udp_imgs.as_ref().is_some_and(|imgs| {
                    imgs.iter()
                        .any(|img| img.correlation_id() == cs.source_image_correlation_id)
                })
            };
            if !source_alive
                && matches!(
                    cs.state,
                    ControlSessionState::Connected
                        | ControlSessionState::Challenged
                        | ControlSessionState::Rejected
                )
            {
                cs.state = ControlSessionState::Closed;
                if !cs.response_pub.as_ref().is_some_and(|p| p.is_connected()) {
                    cs.reply_queue.clear();
                    cs.auth_rejected_msg = None;
                }
            }
            if matches!(
                cs.state,
                ControlSessionState::Closed | ControlSessionState::Rejected
            ) && connect_timeout_ms > 0
                && now_ms.saturating_sub(cs.last_activity_ms) > connect_timeout_ms
            {
                cs.state = ControlSessionState::Closed;
                cs.reply_queue.clear();
                cs.auth_rejected_msg = None;
            }
            if cs.reply_queue.is_empty()
                && ((cs.state == ControlSessionState::Connected
                    && timeout_ms > 0
                    && now_ms.saturating_sub(cs.last_activity_ms) > timeout_ms)
                    || (cs.state == ControlSessionState::Challenged
                        && connect_timeout_ms > 0
                        && now_ms.saturating_sub(cs.last_activity_ms) > connect_timeout_ms))
            {
                cs.state = ControlSessionState::Closed;
            }
        }

        self.replay_tokens.retain(|_, entry| entry.expiry_ms >= now_ms);
        self.control_sessions
            .retain(|_, cs| cs.state != ControlSessionState::Closed || !cs.reply_queue.is_empty());
        self.counters
            .control_sessions
            .atomic()
            .set_ordered(self.control_sessions.len() as i64);
        work
    }
}

impl Agent for ArchiveConductor {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let start_ns = self.ctx.nano_clock.nano_time();
        let now_ms = self.ctx.epoch_clock.time();

        if now_ms.saturating_sub(self.last_mark_update_ms) >= 500 {
            self.mark_file.update_activity_timestamp(now_ms);
            self.last_mark_update_ms = now_ms;
        }

        let mut work = 0usize;
        work += self.poll_control_subscriptions();
        work += self.poll_recording_subscriptions();
        work += self.process_recorder_events();
        work += self.process_replayer_errors();
        work += self.process_replications();
        work += self.flush_control_sessions();

        let err_count = self.mark_file.error_log().num_observations() as i64;
        self.counters.error_count.atomic().set_ordered(err_count);

        let elapsed = self.ctx.nano_clock.nano_time().saturating_sub(start_ns);
        self.counters
            .max_cycle_time
            .atomic()
            .propose_max_ordered(elapsed);
        if elapsed > self.ctx.cycle_threshold_ns {
            self.counters.cycle_time_exceeded.increment_ordered();
        }

        Ok(work)
    }

    fn on_close(&mut self) {
        self.recording_subscriptions.clear();
        self.control_sessions.clear();
        self.replications.clear();
        self.mark_file.close();
    }

    fn role_name(&self) -> &str {
        "archive-conductor"
    }
}

enum ArchiveRunnerMode {
    Dedicated {
        conductor: AgentRunner,
        recorder: AgentRunner,
        replayer: AgentRunner,
    },
    Shared {
        runner: AgentRunner,
    },
    Invoker {
        invoker: AgentInvoker<CompositeAgent>,
    },
}

/// Running Aeron Archive server instance supporting Dedicated, Shared, and Invoker threading modes.
pub struct Archive {
    ctx: ArchiveContext,
    runners: Mutex<Option<ArchiveRunnerMode>>,
    aeron: Arc<Aeron>,
    closed: AtomicBool,
}

impl Archive {
    pub fn launch(mut ctx: ArchiveContext) -> Result<Self> {
        ctx.conclude()?;

        let client_ctx = ClientContext::new()
            .set_aeron_dir(ctx.get_aeron_directory_name())
            .set_client_name(format!("archive-{}", ctx.archive_id))
            .set_use_conductor_agent_invoker(false);
        let aeron = Arc::new(Aeron::connect(client_ctx)?);

        let mark_file = ArchiveMarkFile::create(
            ctx.get_mark_file_dir(),
            ctx.archive_id,
            ctx.error_buffer_length,
            ctx.liveness_timeout_ms,
            Arc::clone(&ctx.epoch_clock),
            if ctx.is_control_channel_enabled() {
                ctx.get_control_channel().unwrap_or("")
            } else {
                ""
            },
            ctx.get_control_stream_id(),
            ctx.get_local_control_channel(),
            ctx.get_local_control_stream_id(),
            ctx.get_recording_events_channel().unwrap_or(""),
            ctx.get_recording_events_stream_id(),
            &ctx.get_aeron_directory_name().to_string_lossy(),
        )?;

        let catalog = Catalog::open(
            ctx.get_archive_dir(),
            ctx.catalog_capacity,
            ctx.file_sync_level,
            ctx.record_checksum.clone(),
            Arc::clone(&ctx.epoch_clock),
        )?;

        let counters = ArchiveCounters::allocate(&aeron, ctx.archive_id, ctx.threading_mode)?;
        let recorder_shared = Arc::new(RecorderGate::default());
        let replayer_shared = Arc::new(ReplayerGate::default());

        let recorder_cycle = counters
            .recorder_max_cycle_time
            .as_ref()
            .zip(counters.recorder_cycle_time_exceeded.as_ref())
            .map(|(m, e)| (ArchiveCounters::atomic(m), ArchiveCounters::atomic(e)));
        let replayer_cycle = counters
            .replayer_max_cycle_time
            .as_ref()
            .zip(counters.replayer_cycle_time_exceeded.as_ref())
            .map(|(m, e)| (ArchiveCounters::atomic(m), ArchiveCounters::atomic(e)));

        let recorder = RecorderAgent::new(
            Arc::clone(&recorder_shared),
            ArchiveCounters::atomic(&counters.recording_session_count),
            Arc::clone(&ctx.error_handler),
            Arc::clone(&ctx.epoch_clock),
            Arc::clone(&ctx.nano_clock),
            recorder_cycle,
            ctx.cycle_threshold_ns,
        );
        let replayer = ReplayerAgent::new(
            Arc::clone(&replayer_shared),
            ArchiveCounters::atomic(&counters.replay_session_count),
            Arc::clone(&ctx.nano_clock),
            replayer_cycle,
            ctx.cycle_threshold_ns,
        );

        let conductor = ArchiveConductor::new(
            ctx.clone(),
            Arc::clone(&aeron),
            catalog,
            mark_file,
            counters,
            Arc::clone(&recorder_shared),
            Arc::clone(&replayer_shared),
        )?;

        let runners = match ctx.threading_mode {
            ArchiveThreadingMode::Dedicated => ArchiveRunnerMode::Dedicated {
                conductor: AgentRunner::start(
                    conductor,
                    (ctx.idle_strategy_factory)(),
                    Arc::clone(&ctx.error_handler),
                )?,
                recorder: AgentRunner::start(
                    recorder,
                    (ctx.idle_strategy_factory)(),
                    Arc::clone(&ctx.error_handler),
                )?,
                replayer: AgentRunner::start(
                    replayer,
                    (ctx.idle_strategy_factory)(),
                    Arc::clone(&ctx.error_handler),
                )?,
            },
            ArchiveThreadingMode::Shared => {
                let comp = CompositeAgent::new(
                    "archive-shared",
                    vec![Box::new(conductor), Box::new(recorder), Box::new(replayer)],
                );
                ArchiveRunnerMode::Shared {
                    runner: AgentRunner::start(
                        comp,
                        (ctx.idle_strategy_factory)(),
                        Arc::clone(&ctx.error_handler),
                    )?,
                }
            }
            ArchiveThreadingMode::Invoker => {
                let comp = CompositeAgent::new(
                    "archive-invoker",
                    vec![Box::new(conductor), Box::new(recorder), Box::new(replayer)],
                );
                let mut inv = AgentInvoker::new(comp, Arc::clone(&ctx.error_handler));
                inv.start();
                ArchiveRunnerMode::Invoker { invoker: inv }
            }
        };

        Ok(Self {
            ctx,
            runners: Mutex::new(Some(runners)),
            aeron,
            closed: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn archive_id(&self) -> i64 {
        self.ctx.archive_id
    }

    #[inline]
    pub fn context(&self) -> &ArchiveContext {
        &self.ctx
    }

    #[inline]
    pub fn aeron(&self) -> &Aeron {
        &self.aeron
    }

    pub fn do_work(&self) -> usize {
        if self.closed.load(Ordering::Acquire) {
            return 0;
        }
        let mut guard = self.runners.lock().expect("archive runners poisoned");
        if let Some(ArchiveRunnerMode::Invoker { invoker }) = guard.as_mut() {
            invoker.invoke()
        } else {
            0
        }
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut guard = self.runners.lock().expect("archive runners poisoned");
            if let Some(mode) = guard.take() {
                match mode {
                    ArchiveRunnerMode::Dedicated {
                        mut conductor,
                        mut recorder,
                        mut replayer,
                    } => {
                        conductor.close();
                        recorder.close();
                        replayer.close();
                    }
                    ArchiveRunnerMode::Shared { mut runner } => {
                        runner.close();
                    }
                    ArchiveRunnerMode::Invoker { mut invoker } => {
                        invoker.close();
                    }
                }
            }
        }
        self.aeron.close();
    }
}

impl Drop for Archive {
    fn drop(&mut self) {
        self.close();
    }
}

/// Co-located Aeron `MediaDriver` + `Archive` whose teardown drops `Archive` cleanly
/// BEFORE stopping `MediaDriver`.
pub struct ArchivingMediaDriver {
    archive: Option<Archive>,
    driver: Option<MediaDriver>,
}

impl ArchivingMediaDriver {
    pub fn launch(driver_ctx: DriverContext, mut archive_ctx: ArchiveContext) -> Result<Self> {
        let driver = MediaDriver::launch(driver_ctx)?;
        archive_ctx = archive_ctx.aeron_directory_name(driver.context().aeron_dir());
        let archive = Archive::launch(archive_ctx)?;
        Ok(Self {
            archive: Some(archive),
            driver: Some(driver),
        })
    }

    pub fn launch_embedded() -> Result<Self> {
        let d_ctx = DriverContext::new().set_dir_delete_on_start(true);
        let a_ctx = ArchiveContext::new().delete_archive_on_start(true);
        Self::launch(d_ctx, a_ctx)
    }

    pub fn archive(&self) -> &Archive {
        self.archive.as_ref().expect("archive present")
    }

    pub fn driver(&self) -> &MediaDriver {
        self.driver.as_ref().expect("driver present")
    }

    pub fn close(&mut self) {
        if let Some(arch) = self.archive.take() {
            arch.close();
        }
        if let Some(mut drv) = self.driver.take() {
            drv.close();
        }
    }
}

impl Drop for ArchivingMediaDriver {
    fn drop(&mut self) {
        self.close();
    }
}

fn split_host_port(ep: &str) -> Option<(&str, u16)> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (host, port_tail) = rest.split_once("]:")?;
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return None;
        }
        let port = port_tail.parse::<u16>().ok()?;
        Some((host, port))
    } else {
        let (host, port_s) = ep.rsplit_once(':')?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_s.parse::<u16>().ok()?;
        Some((host, port))
    }
}

fn normalize_alias_host(host: &str) -> (&str, Option<std::net::IpAddr>) {
    let stripped = host.trim().split('%').next().unwrap_or(host.trim());
    let normalized = stripped.trim_end_matches('.');
    if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
        let canonical = match ip {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(v6),
            },
            v4 => v4,
        };
        (normalized, Some(canonical))
    } else {
        (normalized, None)
    }
}

pub(crate) fn endpoints_could_alias(a: &str, b: &str) -> bool {
    let Some((raw_ha, pa)) = split_host_port(a) else {
        return true;
    };
    let Some((raw_hb, pb)) = split_host_port(b) else {
        return true;
    };
    if pa != 0 && pb != 0 && pa != pb {
        return false;
    }
    let (ha, ipa) = normalize_alias_host(raw_ha);
    let (hb, ipb) = normalize_alias_host(raw_hb);
    if ha.eq_ignore_ascii_case(hb) {
        return true;
    }
    match (ipa, ipb) {
        (Some(ia), Some(ib)) => {
            if ia.is_unspecified() || ib.is_unspecified() {
                return true;
            }
            if ia.is_loopback() && ib.is_loopback() {
                return true;
            }
            ia == ib
        }
        // Avoid blocking DNS on the conductor thread: treat unresolved non-literal
        // hostnames on matching ports conservatively as potentially local.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::{random_positive_i64, SessionAssembler};
    use aeron_client::ControlledAction;
    use aeron_common::bitutil::NULL_VALUE_I64;
    use aeron_common::concurrent::AtomicBuffer;
    use aeron_common::logbuffer::Header;
    use aeron_common::protocol::{
        DataHeader, CURRENT_VERSION, DATA_BEGIN_FLAG, DATA_END_FLAG, DATA_HEADER_LENGTH,
        HDR_TYPE_DATA,
    };

    fn make_hdr(flags: u8, term_offset: i32, payload_len: usize) -> (Vec<u8>, Header) {
        let mut raw = vec![0u8; DATA_HEADER_LENGTH];
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut raw) };
        DataHeader {
            frame_length: (DATA_HEADER_LENGTH + payload_len) as i32,
            version: CURRENT_VERSION,
            flags,
            header_type: HDR_TYPE_DATA,
            term_offset,
            session_id: 1,
            stream_id: 1,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(ab, 0);
        let mut hdr = Header::new(1, 65536);
        hdr.set_buffer(unsafe { AtomicBuffer::from_slice(&raw) }, 0);
        (raw, hdr)
    }

    #[test]
    fn random_positive_i64_is_positive_and_non_sequential() {
        let a = random_positive_i64();
        let b = random_positive_i64();
        assert!(a > 0 && a != NULL_VALUE_I64);
        assert!(b > 0 && b != NULL_VALUE_I64);
        assert_ne!(b, a);
        assert_ne!(b, a + 1);
    }

    #[test]
    fn session_assembler_abort_rollback_and_max_message_bytes() {
        let mut asm = SessionAssembler::with_max_message_bytes(8);

        // Oversized unfragmented/BEGIN messages are ignored.
        let (_r_big, hdr_big) = make_hdr(DATA_BEGIN_FLAG | DATA_END_FLAG, 0, 12);
        let (_a, _) = asm.on_controlled_fragment(1, b"0123456789ab", &hdr_big, &mut |_| {
            panic!("must not emit oversized unfragmented")
        });

        let (_r_b, hdr_b) = make_hdr(DATA_BEGIN_FLAG, 0, 4);
        let (_r_e, hdr_e) = make_hdr(DATA_END_FLAG, hdr_b.next_term_offset(), 4);
        asm.on_controlled_fragment(1, b"AAAA", &hdr_b, &mut |_| ControlledAction::Continue);

        // First END returns Abort -> prev_len rollback preserves only "AAAA".
        let (act1, stop1) = asm.on_controlled_fragment(1, b"BBBB", &hdr_e, &mut |msg| {
            assert_eq!(msg, b"AAAABBBB");
            ControlledAction::Abort
        });
        assert_eq!(act1, ControlledAction::Abort);
        assert!(stop1);

        // Re-delivery appends "BBBB" once to restored "AAAA", yielding intact "AAAABBBB".
        let mut got = Vec::new();
        let (act2, stop2) = asm.on_controlled_fragment(1, b"BBBB", &hdr_e, &mut |msg| {
            got.push(msg.to_vec());
            ControlledAction::Continue
        });
        assert_eq!(act2, ControlledAction::Continue);
        assert!(!stop2);
        assert_eq!(got, vec![b"AAAABBBB".to_vec()]);
    }

    #[test]
    fn arch_01_endpoint_alias_canonicalization() {
        assert!(super::endpoints_could_alias(
            "localhost:8010",
            "127.0.0.1:8010"
        ));
        assert!(super::endpoints_could_alias(
            "0.0.0.0:8010",
            "127.0.0.1:8010"
        ));
        assert!(!super::endpoints_could_alias(
            "127.0.0.1:8010",
            "127.0.0.1:8011"
        ));
        assert!(!super::endpoints_could_alias(
            "192.0.2.10:8010",
            "192.0.2.11:8010"
        ));
    }
}
