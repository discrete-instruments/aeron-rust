pub mod client;
pub mod codecs;
pub mod counters;
pub mod dedup;
pub mod events;
pub mod replay;
pub mod snapshot;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{ControlledAction, ExclusivePublication, Image, ImageControlledFragmentAssembler};
use aeron_cluster::codecs::{CloseReason, SBE_MESSAGE_HEADER_LENGTH};
use aeron_cluster::error::{ClusterError, Result as ClusterResult};
use aeron_cluster::extension::{
    register_extension_factory, ConsensusControlHandle, ConsensusControlState,
    ConsensusModuleControl, ConsensusModuleExtension,
};
use aeron_cluster::timer::{clamp_deadline, IndexedHeapTimerService, TimerService, POLL_LIMIT};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::Header;
use aeron_common::properties::PropertyStore;
use agrona::collections::Prim2ObjectHashMap;

use crate::codecs::{
    Crc32Hasher, LinearizableReadRequest, LinearizableReadResponse, SBE_HEADER_LENGTH,
    SeqSbeHeader, SequenceEntry, SequencerClientPrincipalSnapshot, SequencerDedupSnapshot,
    SequencerEgressResponse, SequencerGroupHwmSnapshot, SequencerIngressMessageRef,
    SequencerSessionSnapshot, SequencerSnapshotBegin, SequencerSnapshotEnd,
    SequencerTimerSnapshot, SessionOpenMeta, StatusCode, SEQUENCER_SCHEMA_ID,
    TEMPLATE_LINEARIZABLE_READ_REQUEST, TEMPLATE_SEQUENCE_ENTRY,
    TEMPLATE_SEQUENCER_INGRESS_MESSAGE, TEMPLATE_SESSION_OPEN_META, TEMPLATE_SNAPSHOT_BEGIN,
    TEMPLATE_SNAPSHOT_CLIENT_PRINCIPAL, TEMPLATE_SNAPSHOT_DEDUP, TEMPLATE_SNAPSHOT_END,
    TEMPLATE_SNAPSHOT_GROUP_HWM, TEMPLATE_SNAPSHOT_SESSION, TEMPLATE_SNAPSHOT_TIMER,
};
use crate::counters::{SeqCounter, SequencerCounters, SessionCounters};
use crate::dedup::{BoundedDedupCache, DedupEntry, DedupKey};

pub const SEQUENCER_EXTENSION_NAME: &str =
    "io.aeron.sequencer.SequencerConsensusModuleExtension";

pub type SequencerTimerHandler = Box<dyn FnMut(i64, i64) -> bool + Send>;

pub fn register_sequencer_extension(config: SequencerConfig) {
    register_extension_factory(
        SEQUENCER_EXTENSION_NAME,
        Arc::new(move || Box::new(SequencerExtension::new(config.clone()))),
    );
}

pub type Result<T> = std::result::Result<T, SequencerError>;

#[derive(Debug)]
pub enum SequencerError {
    Codec(String),
    Configuration(String),
    InvalidState(String),
    NotFound(String),
    OutOfBounds(String),
    ReadOnlyMode(String),
    Storage(String),
    Aeron(String),
    Io(io::Error),
    MessageGap {
        session_id: i64,
        expected: i64,
        actual: i64,
    },
}

impl fmt::Display for SequencerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(s) => write!(f, "Sequencer codec error: {s}"),
            Self::Configuration(s) => write!(f, "Sequencer configuration error: {s}"),
            Self::InvalidState(s) => write!(f, "Sequencer invalid state: {s}"),
            Self::NotFound(s) => write!(f, "Sequencer not found: {s}"),
            Self::OutOfBounds(s) => write!(f, "Sequencer out of bounds: {s}"),
            Self::ReadOnlyMode(s) => write!(f, "Sequencer read-only mode: {s}"),
            Self::Storage(s) => write!(f, "Sequencer storage error: {s}"),
            Self::Aeron(s) => write!(f, "Sequencer Aeron error: {s}"),
            Self::Io(e) => write!(f, "Sequencer I/O error: {e}"),
            Self::MessageGap {
                session_id,
                expected,
                actual,
            } => write!(
                f,
                "Sequencer message gap on session {session_id}: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for SequencerError {}

impl From<io::Error> for SequencerError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Optional shared telemetry probe enabling tests to inspect exact extension seam arguments
/// (start snapshot presence, ingress vs log offset/length asymmetry, election gating, etc.).
#[derive(Debug, Default)]
pub struct SequencerTelemetry {
    pub start_count: AtomicUsize,
    pub start_had_snapshot: AtomicUsize,
    pub consensus_work_calls: AtomicUsize,
    pub do_work_calls: AtomicUsize,
    pub slow_tick_calls: AtomicUsize,
    pub election_complete_calls: AtomicUsize,
    pub leader_elections: AtomicUsize,
    pub follower_elections: AtomicUsize,
    pub snapshot_taken_count: AtomicUsize,
    pub last_ingress_offset: AtomicI64,
    pub last_ingress_len: AtomicI64,
    pub last_log_offset: AtomicI64,
    pub last_log_len: AtomicI64,
    pub committed_sequence_index: AtomicI64,
    pub next_sequence_index: AtomicI64,
    pub terminate_after_do_work: AtomicUsize,
}

#[derive(Debug, Clone)]
pub struct SequencerConfig {
    pub dedup_capacity: usize,
    pub snapshot_version: i32,
    pub snapshot_timeout_ns: i64,
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            dedup_capacity: 1024,
            snapshot_version: 1,
            snapshot_timeout_ns: 10_000_000_000,
        }
    }
}

impl SequencerConfig {
    pub fn from_property_store(store: &PropertyStore) -> Result<Self> {
        let mut cfg = Self::default();
        let cap = store
            .get_i64("aeron.sequencer.dedup.capacity", cfg.dedup_capacity as i64)
            .map_err(|e| SequencerError::Configuration(e.to_string()))?;
        cfg.dedup_capacity = usize::try_from(cap).map_err(|_| {
            SequencerError::Configuration(format!(
                "aeron.sequencer.dedup.capacity must be non-negative, got {cap}"
            ))
        })?;
        let ver = store
            .get_i32("aeron.sequencer.snapshot.version", cfg.snapshot_version)
            .map_err(|e| SequencerError::Configuration(e.to_string()))?;
        if ver <= 0 {
            return Err(SequencerError::Configuration(format!(
                "aeron.sequencer.snapshot.version must be > 0, got {ver}"
            )));
        }
        cfg.snapshot_version = ver;
        let timeout = store
            .get_duration_ns("aeron.sequencer.snapshot.timeout", cfg.snapshot_timeout_ns)
            .map_err(|e| SequencerError::Configuration(e.to_string()))?;
        if timeout <= 0 {
            return Err(SequencerError::Configuration(format!(
                "aeron.sequencer.snapshot.timeout must be > 0, got {timeout}"
            )));
        }
        cfg.snapshot_timeout_ns = timeout;
        Ok(cfg)
    }
}

const MAX_TRACKED_GROUPS: usize = 4096;
const MAX_DRIVER_GROUP_COUNTERS: usize = 256;
const MAX_PENDING_READS: usize = 4096;
const MAX_PENDING_READS_PER_SESSION: usize = 256;
const MAX_CLIENT_PRINCIPALS: usize = 16_384;

#[derive(Debug, Clone, Default)]
struct SessionSequenceState {
    committed_client_id: Option<i64>,
    pending_client_id: Option<i64>,
    transport_session_id: Option<i32>,
    ingress_image_correlation_id: Option<i64>,
    greatest_message_id: i64,
    committed_message_id: i64,
    message_count: i64,
    greatest_timestamp: i64,
}

#[derive(Debug, Clone)]
enum PendingLogEntry {
    Sequence(SequenceEntry),
    SessionOpen(SessionOpenMeta),
}

#[derive(Debug, Clone)]
struct PendingSequencedEntry {
    entry: PendingLogEntry,
    log_position: i64,
}

#[derive(Debug, Clone, Copy)]
struct PendingLinearizableRead {
    correlation_id: i64,
    cluster_session_id: i64,
    leadership_term_id: i64,
    read_commit_position: i64,
    arrived_ns: i64,
}

/// Consensus Module extension implementing total-order sequencing, bounded `(clientId, correlationId)`
/// deduplication, group HWM tracking, linearizable ReadIndex confirmation, and self-delimiting
/// snapshot composition (`08` §§3–7).
pub struct SequencerExtension {
    config: SequencerConfig,
    control_handle: Option<ConsensusControlHandle>,
    control_state: Option<ConsensusControlState>,
    counters: SequencerCounters,
    sessions: Prim2ObjectHashMap<i64, SessionSequenceState>,
    session_counters: HashMap<i64, SessionCounters>,
    group_hwms: HashMap<i64, i64>,
    group_hwm_counters: HashMap<i64, SeqCounter>,
    client_principals: HashMap<i64, Vec<u8>>,
    pending_client_principals: HashMap<i64, Vec<u8>>,
    deferred_session_closes: HashSet<i64>,
    dedup_cache: BoundedDedupCache,
    in_flight: HashMap<DedupKey, i64>,
    pending_entries: VecDeque<PendingSequencedEntry>,
    pending_reads: VecDeque<PendingLinearizableRead>,
    timers: IndexedHeapTimerService,
    timer_handler: Option<SequencerTimerHandler>,
    next_sequence_index: i64,
    committed_sequence_index: i64,
    group_hwm: i64,
    cluster_time_now: i64,
    last_now_ns: i64,
    encode_buf: Vec<u8>,
    telemetry: Option<Arc<SequencerTelemetry>>,
}

impl SequencerExtension {
    pub fn new(config: SequencerConfig) -> Self {
        let dedup_cap = config.dedup_capacity;
        Self {
            config,
            control_handle: None,
            control_state: None,
            counters: SequencerCounters::local(),
            sessions: Prim2ObjectHashMap::new(),
            session_counters: HashMap::new(),
            group_hwms: HashMap::new(),
            group_hwm_counters: HashMap::new(),
            client_principals: HashMap::new(),
            pending_client_principals: HashMap::new(),
            deferred_session_closes: HashSet::new(),
            dedup_cache: BoundedDedupCache::new(dedup_cap),
            in_flight: HashMap::new(),
            pending_entries: VecDeque::new(),
            pending_reads: VecDeque::new(),
            timers: IndexedHeapTimerService::new(),
            timer_handler: None,
            next_sequence_index: 0,
            committed_sequence_index: -1,
            group_hwm: -1,
            cluster_time_now: 0,
            last_now_ns: 0,
            encode_buf: Vec::with_capacity(512),
            telemetry: None,
        }
    }

    pub fn with_telemetry(mut self, telemetry: Arc<SequencerTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    pub fn with_timer_handler(mut self, handler: SequencerTimerHandler) -> Self {
        self.timer_handler = Some(handler);
        self
    }

    pub fn set_timer_handler(&mut self, handler: Option<SequencerTimerHandler>) {
        self.timer_handler = handler;
    }

    #[inline]
    pub fn cluster_time(&self) -> i64 {
        match self.control_handle.as_ref() {
            Some(handle) => handle.cluster_time(),
            None => self.cluster_time_now,
        }
    }

    pub fn schedule_timer(&mut self, correlation_id: i64, deadline: i64) {
        self.timers.schedule_timer(correlation_id, deadline);
    }

    pub fn schedule_timer_after(&mut self, correlation_id: i64, delay: i64) {
        let deadline = clamp_deadline(self.cluster_time(), delay.max(0));
        self.timers.schedule_timer(correlation_id, deadline);
    }

    pub fn cancel_timer(&mut self, correlation_id: i64) -> bool {
        self.timers.cancel_timer(correlation_id)
    }

    #[inline]
    pub fn active_timer_count(&self) -> usize {
        self.timers.len()
    }

    #[inline]
    pub fn group_hwm(&self, group_id: i64) -> i64 {
        self.group_hwms.get(&group_id).copied().unwrap_or(-1)
    }

    #[inline]
    pub fn global_group_hwm(&self) -> i64 {
        self.group_hwm
    }

    #[inline]
    pub fn session_counters(&self, session_id: i64) -> Option<&SessionCounters> {
        self.session_counters.get(&session_id)
    }

    fn enqueue_read_response(
        handle: &ConsensusControlHandle,
        cluster_session_id: i64,
        correlation_id: i64,
        sequence_index: i64,
    ) {
        let mut buf = Vec::with_capacity(32);
        LinearizableReadResponse {
            correlation_id,
            sequence_index,
        }
        .encode(&mut buf);
        handle.enqueue_egress(cluster_session_id, buf);
    }

    pub fn decline_pending_reads(&mut self) {
        if let Some(ref handle) = self.control_handle {
            while let Some(req) = self.pending_reads.pop_front() {
                Self::enqueue_read_response(handle, req.cluster_session_id, req.correlation_id, -1);
            }
        } else {
            self.pending_reads.clear();
        }
    }

    #[inline]
    pub fn counters(&self) -> &SequencerCounters {
        &self.counters
    }

    #[inline]
    pub fn dedup_len(&self) -> usize {
        self.dedup_cache.len()
    }

    #[inline]
    pub fn dedup_capacity(&self) -> usize {
        self.dedup_cache.capacity()
    }

    fn ensure_session_counters(&mut self, session_id: i64) -> &SessionCounters {
        let handle = self.control_handle.as_ref();
        self.session_counters.entry(session_id).or_insert_with(|| {
            handle
                .and_then(|h| {
                    SessionCounters::allocate(h.aeron(), h.cluster_id(), h.member_id(), session_id)
                        .ok()
                })
                .unwrap_or_else(SessionCounters::local)
        })
    }

    fn ensure_group_hwm_counter(&mut self, group_id: i64) -> &SeqCounter {
        let handle = self.control_handle.as_ref();
        let allow_driver_alloc = self.group_hwm_counters.len() < MAX_DRIVER_GROUP_COUNTERS;
        self.group_hwm_counters.entry(group_id).or_insert_with(|| {
            if allow_driver_alloc {
                if let Some(c) = handle.and_then(|h| {
                    SequencerCounters::allocate_group_hwm(
                        h.aeron(),
                        h.cluster_id(),
                        h.member_id(),
                        group_id,
                    )
                    .ok()
                }) {
                    return c;
                }
            }
            SequencerCounters::local_group_hwm()
        })
    }

    fn commit_client_principal(&mut self, cluster_session_id: i64, client_id: i64) {
        let pending = self.pending_client_principals.remove(&client_id);
        let live = self
            .control_handle
            .as_ref()
            .and_then(|h| h.session_principal(cluster_session_id));
        if let Some(principal) = live.or(pending).filter(|p| !p.is_empty()) {
            if self.client_principals.contains_key(&client_id)
                || self.client_principals.len() < MAX_CLIENT_PRINCIPALS
            {
                self.client_principals.insert(client_id, principal);
            }
        }
    }

    fn has_principal_capacity_for(&self, client_id: i64, principal: &[u8]) -> bool {
        if principal.is_empty()
            || self.client_principals.contains_key(&client_id)
            || self.pending_client_principals.contains_key(&client_id)
        {
            return true;
        }
        let pending_unique = self
            .pending_client_principals
            .keys()
            .filter(|k| !self.client_principals.contains_key(*k))
            .count();
        self.client_principals.len().saturating_add(pending_unique) < MAX_CLIENT_PRINCIPALS
    }

    fn sync_counters(&self) {
        self.counters.index.set(self.committed_sequence_index);
        self.counters.group_hwm.set(self.group_hwm);
        if let Some(ref t) = self.telemetry {
            t.committed_sequence_index
                .store(self.committed_sequence_index, Ordering::Release);
            t.next_sequence_index
                .store(self.next_sequence_index, Ordering::Release);
        }
    }

    fn apply_committed_entry(&mut self, entry: &SequenceEntry, log_position: i64) {
        if entry.sequence_index <= self.committed_sequence_index {
            if let Some(ref handle) = self.control_handle {
                handle.advance_applied_log_position(log_position);
            }
            return;
        }

        self.next_sequence_index = self
            .next_sequence_index
            .max(entry.sequence_index.saturating_add(1));
        self.committed_sequence_index = self.committed_sequence_index.max(entry.sequence_index);
        self.group_hwm = self.group_hwm.max(entry.sequence_index);

        if self.group_hwms.contains_key(&entry.group_id)
            || self.group_hwms.len() < MAX_TRACKED_GROUPS
        {
            let updated_group_hwm = self
                .group_hwms
                .entry(entry.group_id)
                .and_modify(|h| *h = (*h).max(entry.sequence_index))
                .or_insert(entry.sequence_index);
            let group_hwm_val = *updated_group_hwm;
            if self.group_hwm_counters.contains_key(&entry.group_id)
                || self.group_hwm_counters.len() < MAX_TRACKED_GROUPS
            {
                self.ensure_group_hwm_counter(entry.group_id)
                    .update_max(group_hwm_val);
            }
        }

        if !self.sessions.contains_key(entry.cluster_session_id) {
            self.sessions.put(
                entry.cluster_session_id,
                SessionSequenceState {
                    committed_client_id: Some(entry.client_id),
                    pending_client_id: None,
                    transport_session_id: None,
                    ingress_image_correlation_id: None,
                    greatest_message_id: entry.message_id,
                    committed_message_id: entry.message_id,
                    message_count: 1,
                    greatest_timestamp: entry.timestamp,
                },
            );
        } else if let Some(sess) = self.sessions.get_mut(entry.cluster_session_id) {
            sess.committed_client_id = Some(entry.client_id);
            sess.pending_client_id = None;
            sess.greatest_message_id = sess.greatest_message_id.max(entry.message_id);
            sess.committed_message_id = sess.committed_message_id.max(entry.message_id);
            sess.message_count = sess.message_count.saturating_add(1);
            sess.greatest_timestamp = sess.greatest_timestamp.max(entry.timestamp);
        }

        let (greatest_msg_id, greatest_ts, committed_msg_id) = {
            let sess = self.sessions.get(entry.cluster_session_id).expect("present");
            (
                sess.greatest_message_id,
                sess.greatest_timestamp,
                sess.committed_message_id,
            )
        };

        self.counters
            .session_greatest_message_id
            .update_max(greatest_msg_id);
        self.counters.session_messages.increment();
        self.counters
            .session_greatest_message_timestamp
            .update_max(greatest_ts);
        self.counters
            .greatest_committed_message_id
            .update_max(committed_msg_id);

        let sc = self.ensure_session_counters(entry.cluster_session_id);
        sc.greatest_message_id.update_max(greatest_msg_id);
        sc.messages.increment();
        sc.greatest_message_timestamp.update_max(greatest_ts);

        self.commit_client_principal(entry.cluster_session_id, entry.client_id);

        let resp = SequencerEgressResponse {
            sequence_index: entry.sequence_index,
            cluster_session_id: entry.cluster_session_id,
            client_id: entry.client_id,
            correlation_id: entry.correlation_id,
            message_id: entry.message_id,
            is_duplicate: false,
            status: StatusCode::Ok,
            response_payload: entry.payload.clone(),
        };
        let mut resp_bytes = Vec::with_capacity(64 + entry.payload.len());
        resp.encode(&mut resp_bytes);

        let key = DedupKey::new(entry.client_id, entry.correlation_id);
        self.in_flight.remove(&key);
        self.dedup_cache.insert(
            key,
            DedupEntry {
                sequence_index: entry.sequence_index,
                log_position,
                response: resp_bytes.clone(),
            },
        );
        self.sync_counters();

        if let Some(ref handle) = self.control_handle {
            handle.advance_applied_log_position(log_position);
            if handle.is_leader() {
                handle.enqueue_egress(entry.cluster_session_id, resp_bytes);
            }
        }
    }

    fn apply_committed_session_open(&mut self, meta: &SessionOpenMeta, log_position: i64) {
        if let Some(sess) = self.sessions.get_mut(meta.cluster_session_id) {
            sess.committed_client_id = Some(meta.client_id);
            sess.pending_client_id = None;
        }
        self.commit_client_principal(meta.cluster_session_id, meta.client_id);
        if let Some(ref handle) = self.control_handle {
            handle.advance_applied_log_position(log_position);
        }
    }

    fn has_pending_entry_for_session(&self, cluster_session_id: i64) -> bool {
        self.pending_entries.iter().any(|p| match &p.entry {
            PendingLogEntry::Sequence(e) => e.cluster_session_id == cluster_session_id,
            PendingLogEntry::SessionOpen(m) => m.cluster_session_id == cluster_session_id,
        })
    }

    fn current_session_principal(&self, cluster_session_id: i64) -> Vec<u8> {
        self.control_handle
            .as_ref()
            .and_then(|h| h.session_principal(cluster_session_id))
            .unwrap_or_default()
    }

    fn validate_and_pin_session(
        &mut self,
        cluster_session_id: i64,
        transport_session_id: i32,
        ingress_image_correlation_id: Option<i64>,
        client_id: Option<i64>,
        allow_pin: bool,
    ) -> bool {
        if self.deferred_session_closes.contains(&cluster_session_id) {
            return false;
        }
        let current_principal = if client_id.is_some() {
            self.current_session_principal(cluster_session_id)
        } else {
            Vec::new()
        };
        let has_principal_cap =
            client_id.is_none_or(|cid| self.has_principal_capacity_for(cid, &current_principal));
        let Some(sess) = self.sessions.get_mut(cluster_session_id) else {
            return false;
        };
        if let Some(pinned_img) = sess.ingress_image_correlation_id {
            if Some(pinned_img) != ingress_image_correlation_id {
                return false;
            }
        }
        if let Some(pinned) = sess.transport_session_id {
            if pinned != transport_session_id {
                return false;
            }
        }
        if let Some(cid) = client_id {
            if let Some(bound) = sess.pending_client_id.or(sess.committed_client_id) {
                if bound != cid {
                    return false;
                }
            }
            if let Some(expected_principal) = self
                .client_principals
                .get(&cid)
                .or_else(|| self.pending_client_principals.get(&cid))
            {
                if !expected_principal.is_empty() && expected_principal != &current_principal {
                    return false;
                }
            } else if !has_principal_cap {
                return false;
            }
        }
        if allow_pin && client_id.is_some() {
            if sess.transport_session_id.is_none() {
                sess.transport_session_id = Some(transport_session_id);
            }
            if sess.ingress_image_correlation_id.is_none() {
                sess.ingress_image_correlation_id = ingress_image_correlation_id;
            }
        }
        true
    }

    fn emit_error_response(
        &self,
        cluster_session_id: i64,
        client_id: i64,
        correlation_id: i64,
        message_id: i64,
        status: StatusCode,
    ) {
        let Some(ref handle) = self.control_handle else {
            return;
        };
        let resp = SequencerEgressResponse {
            sequence_index: -1,
            cluster_session_id,
            client_id,
            correlation_id,
            message_id,
            is_duplicate: false,
            status,
            response_payload: Vec::new(),
        };
        let mut buf = Vec::with_capacity(64);
        resp.encode(&mut buf);
        handle.enqueue_egress(cluster_session_id, buf);
    }

    fn load_snapshot(&mut self, image: &Image) -> ClusterResult<()> {
        struct StagedSnapshot {
            begin: Option<SequencerSnapshotBegin>,
            end: Option<SequencerSnapshotEnd>,
            sessions: Prim2ObjectHashMap<i64, SessionSequenceState>,
            dedup_cache: BoundedDedupCache,
            dedup_seen: i64,
            timers: Vec<(i64, i64)>,
            group_hwms: HashMap<i64, i64>,
            client_principals: HashMap<i64, Vec<u8>>,
            crc: Crc32Hasher,
        }
        let staged = std::cell::RefCell::new(StagedSnapshot {
            begin: None,
            end: None,
            sessions: Prim2ObjectHashMap::new(),
            dedup_cache: BoundedDedupCache::new(0),
            dedup_seen: 0,
            timers: Vec::new(),
            group_hwms: HashMap::new(),
            client_principals: HashMap::new(),
            crc: Crc32Hasher::new(),
        });
        let seen_end = std::cell::Cell::new(false);
        let err_cell = std::cell::RefCell::new(None::<ClusterError>);
        let mut assembler = ImageControlledFragmentAssembler::with_max_message_length(
            |data, _header| {
            let Ok(hdr) = SeqSbeHeader::decode(data) else {
                *err_cell.borrow_mut() =
                    Some(ClusterError::Codec("truncated snapshot SBE header".into()));
                return ControlledAction::Break;
            };
            let mut st = staged.borrow_mut();
            if hdr.schema_id != SEQUENCER_SCHEMA_ID {
                if st.begin.is_some() && st.end.is_none() {
                    *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                        "unexpected foreign schema_id={} inside sequencer snapshot",
                        hdr.schema_id
                    )));
                    return ControlledAction::Break;
                }
                return ControlledAction::Continue;
            }
            let body = &data[SBE_HEADER_LENGTH..];
            let blk_len = hdr.block_length as usize;
            match hdr.template_id {
                TEMPLATE_SNAPSHOT_BEGIN => {
                    if st.begin.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("duplicate SNAPSHOT_BEGIN".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerSnapshotBegin::decode_body_with_block_length(body, blk_len) {
                        Ok(b) => {
                            if b.version != self.config.snapshot_version {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "unsupported sequencer snapshot version {}",
                                    b.version
                                )));
                                return ControlledAction::Break;
                            }
                            let Ok(cap) = usize::try_from(b.dedup_capacity) else {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "invalid negative dedup_capacity {}",
                                    b.dedup_capacity
                                )));
                                return ControlledAction::Break;
                            };
                            if b.dedup_count < 0 || b.dedup_count > b.dedup_capacity {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "invalid dedup_count {} (capacity {})",
                                    b.dedup_count, b.dedup_capacity
                                )));
                                return ControlledAction::Break;
                            }
                            if b.committed_sequence_index.checked_add(1) != Some(b.next_sequence_index)
                            {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "inconsistent begin indices committed={} next={}",
                                    b.committed_sequence_index, b.next_sequence_index
                                )));
                                return ControlledAction::Break;
                            }
                            let clamped_cap = cap.min(self.config.dedup_capacity);
                            st.crc.update(data);
                            st.dedup_cache = BoundedDedupCache::new(clamped_cap);
                            st.begin = Some(b);
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_SESSION => {
                    if st.begin.is_none() || st.end.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("SNAPSHOT_SESSION outside BEGIN..END".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerSessionSnapshot::decode_body_with_block_length(body, blk_len) {
                        Ok(s) => {
                            st.crc.update(data);
                            st.sessions.put(
                                s.cluster_session_id,
                                SessionSequenceState {
                                    committed_client_id: s.has_client_id.then_some(s.client_id),
                                    pending_client_id: None,
                                    transport_session_id: None,
                                    ingress_image_correlation_id: None,
                                    greatest_message_id: s.greatest_message_id,
                                    committed_message_id: s.committed_message_id,
                                    message_count: s.message_count,
                                    greatest_timestamp: s.greatest_timestamp,
                                },
                            );
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_DEDUP => {
                    if st.begin.is_none() || st.end.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("SNAPSHOT_DEDUP outside BEGIN..END".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerDedupSnapshot::decode_body_with_block_length(body, blk_len) {
                        Ok(d) => {
                            st.crc.update(data);
                            st.dedup_seen += 1;
                            st.dedup_cache.insert(
                                DedupKey::new(d.client_id, d.correlation_id),
                                DedupEntry {
                                    sequence_index: d.sequence_index,
                                    log_position: d.log_position,
                                    response: d.response,
                                },
                            );
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_TIMER => {
                    if st.begin.is_none() || st.end.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("SNAPSHOT_TIMER outside BEGIN..END".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerTimerSnapshot::decode_body_with_block_length(body, blk_len) {
                        Ok(t) => {
                            st.crc.update(data);
                            st.timers.push((t.correlation_id, t.deadline));
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_GROUP_HWM => {
                    if st.begin.is_none() || st.end.is_some() {
                        *err_cell.borrow_mut() = Some(ClusterError::Codec(
                            "SNAPSHOT_GROUP_HWM outside BEGIN..END".into(),
                        ));
                        return ControlledAction::Break;
                    }
                    match SequencerGroupHwmSnapshot::decode_body_with_block_length(body, blk_len) {
                        Ok(g) => {
                            if !st.group_hwms.contains_key(&g.group_id)
                                && st.group_hwms.len() >= MAX_TRACKED_GROUPS
                            {
                                *err_cell.borrow_mut() = Some(ClusterError::InvalidState(format!(
                                    "snapshot group count exceeds MAX_TRACKED_GROUPS ({MAX_TRACKED_GROUPS})"
                                )));
                                return ControlledAction::Break;
                            }
                            st.crc.update(data);
                            st.group_hwms.insert(g.group_id, g.hwm);
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_CLIENT_PRINCIPAL => {
                    if st.begin.is_none() || st.end.is_some() {
                        *err_cell.borrow_mut() = Some(ClusterError::Codec(
                            "SNAPSHOT_CLIENT_PRINCIPAL outside BEGIN..END".into(),
                        ));
                        return ControlledAction::Break;
                    }
                    match SequencerClientPrincipalSnapshot::decode_body_with_block_length(
                        body, blk_len,
                    ) {
                        Ok(cp) => {
                            if !cp.principal.is_empty()
                                && !st.client_principals.contains_key(&cp.client_id)
                                && st.client_principals.len() >= MAX_CLIENT_PRINCIPALS
                            {
                                *err_cell.borrow_mut() = Some(ClusterError::InvalidState(format!(
                                    "snapshot client principal count exceeds MAX_CLIENT_PRINCIPALS ({MAX_CLIENT_PRINCIPALS})"
                                )));
                                return ControlledAction::Break;
                            }
                            st.crc.update(data);
                            if !cp.principal.is_empty() {
                                st.client_principals.insert(cp.client_id, cp.principal);
                            }
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                TEMPLATE_SNAPSHOT_END => {
                    let Some(begin) = st.begin.as_ref() else {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("SNAPSHOT_END before SNAPSHOT_BEGIN".into()));
                        return ControlledAction::Break;
                    };
                    if st.end.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("duplicate SNAPSHOT_END".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerSnapshotEnd::decode_body_with_block_length(body, blk_len) {
                        Ok(end) => {
                            let actual_crc = st.crc.finish();
                            if end.crc32 != actual_crc {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "sequencer snapshot CRC mismatch: expected {:#x}, got {actual_crc:#x}",
                                    end.crc32
                                )));
                            } else if st.dedup_seen != begin.dedup_count
                                || st.dedup_cache.len() as i64 != begin.dedup_count
                            {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "sequencer snapshot dedup_count mismatch: expected {}, got {}",
                                    begin.dedup_count, st.dedup_seen
                                )));
                            } else if end.next_sequence_index != begin.next_sequence_index {
                                *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                                    "sequencer snapshot next_sequence_index mismatch: begin={} end={}",
                                    begin.next_sequence_index, end.next_sequence_index
                                )));
                            } else {
                                st.end = Some(end);
                            }
                            seen_end.set(true);
                            return ControlledAction::Break;
                        }
                        Err(e) => {
                            *err_cell.borrow_mut() = Some(ClusterError::Codec(e.to_string()));
                            return ControlledAction::Break;
                        }
                    }
                }
                other => {
                    *err_cell.borrow_mut() = Some(ClusterError::Codec(format!(
                        "unknown sequencer snapshot template_id={other}"
                    )));
                    return ControlledAction::Break;
                }
            }
            ControlledAction::Continue
        },
            0,
            aeron_cluster::codecs::DEFAULT_MAX_MESSAGE_LENGTH,
        );

        let timeout = Duration::from_nanos(self.config.snapshot_timeout_ns.max(1) as u64);
        let deadline = std::time::Instant::now() + timeout;
        while !seen_end.get() {
            let n = image.controlled_poll(|data, header| assembler.on_fragment(data, header), 16);
            if let Some(e) = err_cell.borrow_mut().take() {
                return Err(e);
            }
            if n == 0 {
                if image.is_end_of_stream() || image.is_closed() || std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        }
        drop(assembler);
        if !seen_end.get() {
            return Err(ClusterError::Codec(
                "incomplete sequencer snapshot: missing SNAPSHOT_END".into(),
            ));
        }

        let staged = staged.into_inner();
        let begin = staged
            .begin
            .ok_or_else(|| ClusterError::Codec("missing SNAPSHOT_BEGIN".into()))?;
        let end = staged
            .end
            .ok_or_else(|| ClusterError::Codec("missing SNAPSHOT_END".into()))?;

        self.sessions = staged.sessions;
        self.session_counters.clear();
        let session_stats: Vec<(i64, i64, i64, i64)> = self
            .sessions
            .iter()
            .map(|(sid, s)| (sid, s.greatest_message_id, s.message_count, s.greatest_timestamp))
            .collect();
        for (sid, msg_id, msg_count, ts) in session_stats {
            let sc = self.ensure_session_counters(sid);
            sc.greatest_message_id.set(msg_id);
            sc.messages.set(msg_count);
            sc.greatest_message_timestamp.set(ts);
        }
        self.group_hwms = staged.group_hwms;
        self.group_hwm_counters.clear();
        let group_pairs: Vec<(i64, i64)> = self.group_hwms.iter().map(|(&g, &h)| (g, h)).collect();
        for (gid, hwm) in group_pairs {
            self.ensure_group_hwm_counter(gid).set(hwm);
        }
        self.client_principals = staged.client_principals;
        self.pending_client_principals.clear();
        self.deferred_session_closes.clear();
        self.dedup_cache = staged.dedup_cache;
        self.timers.clear();
        for (correlation_id, dl) in staged.timers {
            self.timers.schedule_timer(correlation_id, dl);
        }
        self.next_sequence_index = end.next_sequence_index;
        self.committed_sequence_index = begin.committed_sequence_index;
        self.group_hwm = begin.group_hwm;
        self.in_flight.clear();
        self.pending_entries.clear();
        self.pending_reads.clear();
        self.sync_counters();
        Ok(())
    }
}

fn offer_blocking(
    pub_: &mut ExclusivePublication,
    data: &[u8],
    timeout: Duration,
) -> ClusterResult<i64> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match pub_.offer(data) {
            Ok(pos) => return Ok(pos),
            Err(OfferError::BackPressured)
            | Err(OfferError::AdminAction)
            | Err(OfferError::NotConnected) => {
                if std::time::Instant::now() >= deadline {
                    return Err(ClusterError::Timeout("sequencer publication timed out".into()));
                }
                std::thread::yield_now();
            }
            Err(OfferError::Closed) => return Err(ClusterError::Closed),
            Err(OfferError::MaxPositionExceeded) => {
                return Err(ClusterError::InvalidState("max log position exceeded".into()))
            }
        }
    }
}

impl ConsensusModuleExtension for SequencerExtension {
    fn on_start(
        &mut self,
        control: &mut dyn ConsensusModuleControl,
        snapshot_image: Option<&Image>,
    ) -> ClusterResult<()> {
        self.control_handle = Some(control.handle());
        self.counters = SequencerCounters::allocate(
            control.aeron(),
            control.cluster_id(),
            control.member_id(),
        )
        .map_err(|e| ClusterError::InvalidState(e.to_string()))?;

        if let Some(ref handle) = self.control_handle {
            self.cluster_time_now = handle.cluster_time();
        }
        if let Some(ref t) = self.telemetry {
            t.start_count.fetch_add(1, Ordering::AcqRel);
            if snapshot_image.is_some() {
                t.start_had_snapshot.fetch_add(1, Ordering::AcqRel);
            }
        }

        if let Some(img) = snapshot_image {
            self.load_snapshot(img)?;
        }
        self.sync_counters();
        Ok(())
    }

    fn do_work(&mut self, now_ns: i64) -> ClusterResult<usize> {
        self.last_now_ns = now_ns;
        if let Some(ref handle) = self.control_handle {
            self.cluster_time_now = handle.cluster_time();
        }
        if let Some(ref t) = self.telemetry {
            let calls = t.do_work_calls.fetch_add(1, Ordering::AcqRel) + 1;
            let stop_at = t.terminate_after_do_work.load(Ordering::Acquire);
            if stop_at > 0 && calls >= stop_at {
                return Err(ClusterError::AgentTermination(
                    "telemetry requested agent termination".into(),
                ));
            }
        }
        Ok(0)
    }

    fn slow_tick_work(&mut self, _now_ns: i64) -> ClusterResult<usize> {
        if let Some(ref t) = self.telemetry {
            t.slow_tick_calls.fetch_add(1, Ordering::AcqRel);
        }
        Ok(0)
    }

    fn consensus_work(&mut self, _now_ns: i64) -> ClusterResult<usize> {
        if let Some(ref t) = self.telemetry {
            t.consensus_work_calls.fetch_add(1, Ordering::AcqRel);
        }
        let mut work = 0usize;
        let commit_pos = match self.control_handle.as_ref() {
            Some(handle) => handle.commit_position(),
            None => return Ok(0),
        };

        while let Some(front) = self.pending_entries.front() {
            if front.log_position <= commit_pos {
                let pending = self.pending_entries.pop_front().unwrap();
                let sid = match pending.entry {
                    PendingLogEntry::Sequence(entry) => {
                        let s = entry.cluster_session_id;
                        self.apply_committed_entry(&entry, pending.log_position);
                        s
                    }
                    PendingLogEntry::SessionOpen(meta) => {
                        let s = meta.cluster_session_id;
                        self.apply_committed_session_open(&meta, pending.log_position);
                        s
                    }
                };
                if self.deferred_session_closes.contains(&sid)
                    && !self.has_pending_entry_for_session(sid)
                {
                    self.deferred_session_closes.remove(&sid);
                    self.sessions.remove(sid);
                    self.session_counters.remove(&sid);
                }
                work += 1;
            } else {
                break;
            }
        }

        let Some(ref handle) = self.control_handle else {
            return Ok(work);
        };
        while let Some(front) = self.pending_reads.front().copied() {
            if !handle.is_leader() || handle.leadership_term_id() != front.leadership_term_id {
                let req = self.pending_reads.pop_front().unwrap();
                Self::enqueue_read_response(handle, req.cluster_session_id, req.correlation_id, -1);
                work += 1;
                continue;
            }
            let all_applied = match self.pending_entries.front() {
                Some(pending) => pending.log_position > front.read_commit_position,
                None => true,
            };
            if all_applied
                && handle.quorum_confirmed_for_term(front.leadership_term_id, front.arrived_ns)
            {
                let seq_out = self.committed_sequence_index.checked_add(1).ok_or_else(|| {
                    ClusterError::InvalidState(
                        "committed_sequence_index overflow in LinearizableReadResponse".into(),
                    )
                })?;
                let req = self.pending_reads.pop_front().unwrap();
                Self::enqueue_read_response(
                    handle,
                    req.cluster_session_id,
                    req.correlation_id,
                    seq_out,
                );
                work += 1;
            } else {
                break;
            }
        }

        let cluster_now = handle.cluster_time();
        self.cluster_time_now = cluster_now;
        self.timers.current_time(cluster_now);
        if handle.is_leader() {
            if let Some(ref mut handler) = self.timer_handler {
                work += self
                    .timers
                    .poll(cluster_now, POLL_LIMIT, &mut |corr_id| handler(corr_id, cluster_now));
            }
        }

        Ok(work)
    }

    fn on_election_complete(&mut self, state: &ConsensusControlState) -> ClusterResult<()> {
        let prev_term = self.control_state.as_ref().map(|s| s.leadership_term_id());
        if !state.is_leader() || prev_term != Some(state.leadership_term_id()) {
            self.decline_pending_reads();
        }
        self.control_state = Some(state.clone());
        if let Some(ref t) = self.telemetry {
            t.election_complete_calls.fetch_add(1, Ordering::AcqRel);
            if state.is_leader() {
                t.leader_elections.fetch_add(1, Ordering::AcqRel);
            } else {
                t.follower_elections.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(())
    }

    fn on_new_leadership_term(&mut self, state: &ConsensusControlState) -> ClusterResult<()> {
        let prev_term = self.control_state.as_ref().map(|s| s.leadership_term_id());
        if !state.is_leader() || prev_term != Some(state.leadership_term_id()) {
            self.decline_pending_reads();
        }
        self.control_state = Some(state.clone());
        Ok(())
    }

    fn on_prepare_for_new_leadership(&mut self) -> ClusterResult<()> {
        self.decline_pending_reads();
        self.pending_entries.clear();
        self.in_flight.clear();
        self.pending_client_principals.clear();
        for sid in self.deferred_session_closes.drain() {
            self.sessions.remove(sid);
            self.session_counters.remove(&sid);
        }
        self.next_sequence_index = self.committed_sequence_index.saturating_add(1);
        for (_, sess) in self.sessions.iter_mut() {
            sess.greatest_message_id = sess.committed_message_id;
            sess.pending_client_id = None;
            sess.transport_session_id = None;
            sess.ingress_image_correlation_id = None;
        }
        self.control_state = None;
        self.sync_counters();
        Ok(())
    }

    fn on_session_opened(
        &mut self,
        cluster_session_id: i64,
        ingress_image_correlation_id: Option<i64>,
    ) -> ClusterResult<()> {
        self.deferred_session_closes.remove(&cluster_session_id);
        if !self.sessions.contains_key(cluster_session_id) {
            self.sessions.put(
                cluster_session_id,
                SessionSequenceState {
                    committed_client_id: None,
                    pending_client_id: None,
                    transport_session_id: None,
                    ingress_image_correlation_id,
                    greatest_message_id: -1,
                    committed_message_id: -1,
                    message_count: 0,
                    greatest_timestamp: 0,
                },
            );
        } else if let Some(sess) = self.sessions.get_mut(cluster_session_id) {
            if sess.ingress_image_correlation_id.is_none() {
                sess.ingress_image_correlation_id = ingress_image_correlation_id;
            }
        }
        self.ensure_session_counters(cluster_session_id);
        Ok(())
    }

    fn on_session_closed(
        &mut self,
        cluster_session_id: i64,
        _reason: CloseReason,
    ) -> ClusterResult<()> {
        if self.has_pending_entry_for_session(cluster_session_id) {
            self.deferred_session_closes.insert(cluster_session_id);
        } else {
            self.sessions.remove(cluster_session_id);
            self.session_counters.remove(&cluster_session_id);
        }
        Ok(())
    }

    fn on_ingress_extension_message(
        &mut self,
        _acting_block_length: usize,
        template_id: i32,
        schema_id: i32,
        _acting_version: i32,
        data: &[u8],
        offset: usize,
        length: usize,
        header: &Header,
        ingress_image_correlation_id: i64,
    ) -> ClusterResult<ControlledAction> {
        if let Some(ref t) = self.telemetry {
            t.last_ingress_offset.store(offset as i64, Ordering::Release);
            t.last_ingress_len.store(length as i64, Ordering::Release);
        }
        if schema_id != SEQUENCER_SCHEMA_ID as i32
            || offset > data.len()
            || length > data.len() - offset
        {
            return Ok(ControlledAction::Continue);
        }
        let frame = &data[offset..offset + length];
        let Ok(hdr) = SeqSbeHeader::decode(frame) else {
            return Ok(ControlledAction::Continue);
        };
        if hdr.schema_id != SEQUENCER_SCHEMA_ID || u16::try_from(template_id) != Ok(hdr.template_id)
        {
            return Ok(ControlledAction::Continue);
        }
        let blk_len = hdr.block_length as usize;
        let body = &frame[SBE_HEADER_LENGTH..];

        match hdr.template_id {
            TEMPLATE_SESSION_OPEN_META => {
                if frame.len() != SBE_HEADER_LENGTH + blk_len {
                    return Ok(ControlledAction::Continue);
                }
                if let Ok(meta) = SessionOpenMeta::decode_body_with_block_length(body, blk_len) {
                    let Some(state) = self.control_state.clone() else {
                        return Ok(ControlledAction::Continue);
                    };
                    if self
                        .sessions
                        .get(meta.cluster_session_id)
                        .is_some_and(|s| s.pending_client_id.or(s.committed_client_id).is_some())
                    {
                        return Ok(ControlledAction::Continue);
                    }
                    if !state.is_leader()
                        || !self.validate_and_pin_session(
                            meta.cluster_session_id,
                            header.session_id(),
                            Some(ingress_image_correlation_id),
                            Some(meta.client_id),
                            true,
                        )
                    {
                        return Ok(ControlledAction::Continue);
                    }
                    match state.offer_log(frame) {
                        Ok(log_pos) => {
                            let current_principal =
                                self.current_session_principal(meta.cluster_session_id);
                            if !current_principal.is_empty() {
                                self.pending_client_principals
                                    .entry(meta.client_id)
                                    .or_insert(current_principal);
                            }
                            if let Some(sess) = self.sessions.get_mut(meta.cluster_session_id) {
                                sess.pending_client_id = Some(meta.client_id);
                            }
                            self.pending_entries.push_back(PendingSequencedEntry {
                                entry: PendingLogEntry::SessionOpen(meta),
                                log_position: log_pos,
                            });
                        }
                        Err(OfferError::BackPressured)
                        | Err(OfferError::AdminAction)
                        | Err(OfferError::NotConnected) => return Ok(ControlledAction::Abort),
                        Err(_) => {}
                    }
                }
                Ok(ControlledAction::Continue)
            }
            TEMPLATE_LINEARIZABLE_READ_REQUEST => {
                if frame.len() != SBE_HEADER_LENGTH + blk_len {
                    return Ok(ControlledAction::Continue);
                }
                if let Ok(req) =
                    LinearizableReadRequest::decode_body_with_block_length(body, blk_len)
                {
                    let is_pinned = self.sessions.get(req.cluster_session_id).is_some_and(|s| {
                        s.transport_session_id.is_some()
                            || s.ingress_image_correlation_id.is_some()
                    });
                    if !is_pinned
                        || !self.validate_and_pin_session(
                            req.cluster_session_id,
                            header.session_id(),
                            Some(ingress_image_correlation_id),
                            None,
                            false,
                        )
                    {
                        return Ok(ControlledAction::Continue);
                    }
                    let Some(state) = self.control_state.as_ref().filter(|s| s.is_leader()) else {
                        if let Some(ref handle) = self.control_handle {
                            Self::enqueue_read_response(
                                handle,
                                req.cluster_session_id,
                                req.correlation_id,
                                -1,
                            );
                        }
                        return Ok(ControlledAction::Continue);
                    };
                    let sess_pending = self
                        .pending_reads
                        .iter()
                        .filter(|r| r.cluster_session_id == req.cluster_session_id)
                        .count();
                    if self.pending_reads.len() >= MAX_PENDING_READS
                        || sess_pending >= MAX_PENDING_READS_PER_SESSION
                    {
                        return Ok(ControlledAction::Continue);
                    }
                    let (arrived_ns, read_commit_position) = match self.control_handle.as_ref() {
                        Some(h) => (
                            h.latest_quorum_ack_ns().max(self.last_now_ns),
                            h.commit_position(),
                        ),
                        None => (self.last_now_ns, 0),
                    };
                    self.pending_reads.push_back(PendingLinearizableRead {
                        correlation_id: req.correlation_id,
                        cluster_session_id: req.cluster_session_id,
                        leadership_term_id: state.leadership_term_id(),
                        read_commit_position,
                        arrived_ns,
                    });
                }
                Ok(ControlledAction::Continue)
            }
            TEMPLATE_SEQUENCER_INGRESS_MESSAGE => {
                let Ok(msg) =
                    SequencerIngressMessageRef::decode_body_with_block_length(body, blk_len)
                else {
                    return Ok(ControlledAction::Continue);
                };
                let is_leader = self.control_state.as_ref().is_some_and(|s| s.is_leader());
                if !self.validate_and_pin_session(
                    msg.cluster_session_id,
                    header.session_id(),
                    Some(ingress_image_correlation_id),
                    Some(msg.client_id),
                    is_leader,
                ) {
                    if is_leader
                        && !self.deferred_session_closes.contains(&msg.cluster_session_id)
                    {
                        let same_transport = self
                            .sessions
                            .get(msg.cluster_session_id)
                            .is_some_and(|sess| {
                                sess.transport_session_id
                                    .is_none_or(|pinned| pinned == header.session_id())
                                    && sess.ingress_image_correlation_id.is_none_or(|pinned| {
                                        pinned == ingress_image_correlation_id
                                    })
                            });
                        if same_transport {
                            self.emit_error_response(
                                msg.cluster_session_id,
                                msg.client_id,
                                msg.correlation_id,
                                msg.message_id,
                                StatusCode::Unauthorized,
                            );
                        }
                    }
                    return Ok(ControlledAction::Continue);
                }

                let Some(ref state) = self.control_state else {
                    self.emit_error_response(
                        msg.cluster_session_id,
                        msg.client_id,
                        msg.correlation_id,
                        msg.message_id,
                        StatusCode::NotLeader,
                    );
                    return Ok(ControlledAction::Continue);
                };
                if !state.is_leader() {
                    self.emit_error_response(
                        msg.cluster_session_id,
                        msg.client_id,
                        msg.correlation_id,
                        msg.message_id,
                        StatusCode::NotLeader,
                    );
                    return Ok(ControlledAction::Continue);
                }

                let key = DedupKey::new(msg.client_id, msg.correlation_id);
                if let Some(cached) = self.dedup_cache.get(&key) {
                    let min_len = SBE_HEADER_LENGTH + SequencerEgressResponse::BLOCK_LENGTH as usize;
                    if cached.response.len() >= min_len {
                        let mut buf = cached.response.clone();
                        buf[SBE_HEADER_LENGTH + 8..SBE_HEADER_LENGTH + 16]
                            .copy_from_slice(&msg.cluster_session_id.to_le_bytes());
                        buf[SBE_HEADER_LENGTH + 40] = 1;
                        if let Some(ref handle) = self.control_handle {
                            handle.enqueue_egress(msg.cluster_session_id, buf);
                        }
                    }
                    return Ok(ControlledAction::Continue);
                }
                if self.in_flight.contains_key(&key) {
                    return Ok(ControlledAction::Continue);
                }

                let existing_greatest = self
                    .sessions
                    .get(msg.cluster_session_id)
                    .map(|s| s.greatest_message_id)
                    .unwrap_or(-1);
                if existing_greatest >= 0 && msg.message_id >= 0 && msg.message_id <= existing_greatest
                {
                    self.emit_error_response(
                        msg.cluster_session_id,
                        msg.client_id,
                        msg.correlation_id,
                        msg.message_id,
                        StatusCode::Duplicate,
                    );
                    return Ok(ControlledAction::Continue);
                }
                if msg.message_id < 0
                    || (existing_greatest < 0 && msg.message_id != 0)
                    || (existing_greatest >= 0
                        && existing_greatest.checked_add(1) != Some(msg.message_id))
                {
                    self.emit_error_response(
                        msg.cluster_session_id,
                        msg.client_id,
                        msg.correlation_id,
                        msg.message_id,
                        StatusCode::GapDetected,
                    );
                    return Ok(ControlledAction::Continue);
                }

                let seq_idx = self.next_sequence_index;
                let next_seq = seq_idx
                    .checked_add(1)
                    .ok_or_else(|| ClusterError::InvalidState("sequence index overflow".into()))?;
                let term_id = state.leadership_term_id();
                self.encode_buf.clear();
                SequenceEntry::encode_fields(
                    &mut self.encode_buf,
                    seq_idx,
                    term_id,
                    msg.cluster_session_id,
                    msg.client_id,
                    msg.correlation_id,
                    msg.message_id,
                    msg.group_id,
                    msg.timestamp_ns,
                    msg.payload,
                );
                match state.offer_log(&self.encode_buf) {
                    Ok(log_pos) => {
                        self.next_sequence_index = next_seq;
                        let current_principal =
                            self.current_session_principal(msg.cluster_session_id);
                        if !current_principal.is_empty() {
                            self.pending_client_principals
                                .entry(msg.client_id)
                                .or_insert(current_principal);
                        }
                        if let Some(sess) = self.sessions.get_mut(msg.cluster_session_id) {
                            sess.pending_client_id = Some(msg.client_id);
                            sess.greatest_message_id = msg.message_id;
                        }

                        let entry = SequenceEntry {
                            sequence_index: seq_idx,
                            leadership_term_id: term_id,
                            cluster_session_id: msg.cluster_session_id,
                            client_id: msg.client_id,
                            correlation_id: msg.correlation_id,
                            message_id: msg.message_id,
                            group_id: msg.group_id,
                            timestamp: msg.timestamp_ns,
                            payload: msg.payload.to_vec(),
                        };
                        self.in_flight.insert(key, seq_idx);
                        self.pending_entries.push_back(PendingSequencedEntry {
                            entry: PendingLogEntry::Sequence(entry),
                            log_position: log_pos,
                        });
                        if let Some(ref t) = self.telemetry {
                            t.next_sequence_index
                                .store(self.next_sequence_index, Ordering::Release);
                        }
                        Ok(ControlledAction::Continue)
                    }
                    Err(OfferError::BackPressured)
                    | Err(OfferError::AdminAction)
                    | Err(OfferError::NotConnected) => Ok(ControlledAction::Abort),
                    Err(_) => Ok(ControlledAction::Continue),
                }
            }
            _ => Ok(ControlledAction::Continue),
        }
    }

    fn on_log_extension_message(
        &mut self,
        acting_block_length: usize,
        template_id: i32,
        schema_id: i32,
        _acting_version: i32,
        data: &[u8],
        offset: usize,
        length: usize,
        header: &Header,
    ) -> ClusterResult<ControlledAction> {
        if let Some(ref t) = self.telemetry {
            t.last_log_offset.store(offset as i64, Ordering::Release);
            t.last_log_len.store(length as i64, Ordering::Release);
        }
        debug_assert_eq!(offset, SBE_MESSAGE_HEADER_LENGTH);
        if schema_id != SEQUENCER_SCHEMA_ID as i32
            || offset > data.len()
            || length > data.len() - offset
        {
            return Ok(ControlledAction::Continue);
        }
        let body = &data[offset..offset + length];
        match template_id as u16 {
            TEMPLATE_SEQUENCE_ENTRY => {
                if let Ok(entry) =
                    SequenceEntry::decode_body_with_block_length(body, acting_block_length)
                {
                    self.apply_committed_entry(&entry, header.position());
                }
            }
            TEMPLATE_SESSION_OPEN_META => {
                if let Ok(meta) =
                    SessionOpenMeta::decode_body_with_block_length(body, acting_block_length)
                {
                    self.apply_committed_session_open(&meta, header.position());
                }
            }
            _ => {}
        }
        Ok(ControlledAction::Continue)
    }

    fn on_take_snapshot(&mut self, snapshot_publication: &mut ExclusivePublication) -> ClusterResult<()> {
        let timeout = Duration::from_nanos(self.config.snapshot_timeout_ns.max(1) as u64);
        let committed_next = self
            .committed_sequence_index
            .checked_add(1)
            .ok_or_else(|| ClusterError::InvalidState("committed_sequence_index overflow in snapshot".into()))?;
        let mut crc = Crc32Hasher::new();
        let mut frame = Vec::with_capacity(256);

        let dedup_capacity = i64::try_from(self.dedup_cache.capacity()).map_err(|_| {
            ClusterError::InvalidState("sequencer snapshot dedup capacity overflow".into())
        })?;
        let dedup_count = i64::try_from(self.dedup_cache.len()).map_err(|_| {
            ClusterError::InvalidState("sequencer snapshot dedup count overflow".into())
        })?;
        let begin = SequencerSnapshotBegin {
            version: self.config.snapshot_version,
            next_sequence_index: committed_next,
            committed_sequence_index: self.committed_sequence_index,
            group_hwm: self.group_hwm,
            dedup_capacity,
            dedup_count,
        };
        frame.clear();
        begin.encode(&mut frame);
        crc.update(&frame);
        offer_blocking(snapshot_publication, &frame, timeout)?;

        let mut sorted_sessions: Vec<(i64, &SessionSequenceState)> =
            self.sessions.iter().collect();
        sorted_sessions.sort_unstable_by_key(|(sid, _)| *sid);
        for (sid, sess) in sorted_sessions {
            let s = SequencerSessionSnapshot {
                cluster_session_id: sid,
                client_id: sess.committed_client_id.unwrap_or(0),
                greatest_message_id: sess.committed_message_id,
                committed_message_id: sess.committed_message_id,
                message_count: sess.message_count,
                greatest_timestamp: sess.greatest_timestamp,
                has_client_id: sess.committed_client_id.is_some(),
            };
            frame.clear();
            s.encode(&mut frame);
            crc.update(&frame);
            offer_blocking(snapshot_publication, &frame, timeout)?;
        }

        for (key, entry) in self.dedup_cache.iter_fifo() {
            let d = SequencerDedupSnapshot {
                client_id: key.client_id,
                correlation_id: key.correlation_id,
                sequence_index: entry.sequence_index,
                log_position: entry.log_position,
                response: entry.response.clone(),
            };
            frame.clear();
            d.encode(&mut frame);
            crc.update(&frame);
            offer_blocking(snapshot_publication, &frame, timeout)?;
        }

        let mut timer_items = Vec::new();
        self.timers.for_each_timer(|correlation_id, deadline| {
            timer_items.push(SequencerTimerSnapshot {
                correlation_id,
                deadline,
            });
        });
        timer_items.sort_unstable_by_key(|t| (t.deadline, t.correlation_id));
        for t in timer_items {
            frame.clear();
            t.encode(&mut frame);
            crc.update(&frame);
            offer_blocking(snapshot_publication, &frame, timeout)?;
        }

        let mut sorted_groups: Vec<(i64, i64)> =
            self.group_hwms.iter().map(|(&g, &h)| (g, h)).collect();
        sorted_groups.sort_unstable_by_key(|(g, _)| *g);
        for (group_id, hwm) in sorted_groups {
            let g = SequencerGroupHwmSnapshot { group_id, hwm };
            frame.clear();
            g.encode(&mut frame);
            crc.update(&frame);
            offer_blocking(snapshot_publication, &frame, timeout)?;
        }

        let mut sorted_principals: Vec<(i64, &Vec<u8>)> = self
            .client_principals
            .iter()
            .filter(|(_, p)| !p.is_empty())
            .map(|(&cid, p)| (cid, p))
            .collect();
        sorted_principals.sort_unstable_by_key(|(cid, _)| *cid);
        for (client_id, principal) in sorted_principals {
            let cp = SequencerClientPrincipalSnapshot {
                client_id,
                principal: principal.clone(),
            };
            frame.clear();
            cp.encode(&mut frame);
            crc.update(&frame);
            offer_blocking(snapshot_publication, &frame, timeout)?;
        }

        let end = SequencerSnapshotEnd {
            next_sequence_index: committed_next,
            crc32: crc.finish(),
        };
        frame.clear();
        end.encode(&mut frame);
        offer_blocking(snapshot_publication, &frame, timeout)?;

        if let Some(ref t) = self.telemetry {
            t.snapshot_taken_count.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn close(&mut self) {
        self.decline_pending_reads();
        self.pending_entries.clear();
        self.in_flight.clear();
        self.pending_client_principals.clear();
        self.deferred_session_closes.clear();
        self.timer_handler = None;
        self.control_state = None;
        self.control_handle = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_pin_session_checks_client_before_pinning_and_respects_allow_pin() {
        let mut ext = SequencerExtension::new(SequencerConfig::default());
        ext.sessions.put(
            7,
            SessionSequenceState {
                committed_client_id: Some(100),
                ..Default::default()
            },
        );

        // Mismatched client must fail without pinning transport session.
        assert!(!ext.validate_and_pin_session(7, 999, Some(10), Some(200), true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);

        // Unauthenticated read or non-leader (allow_pin = false, client_id = None) must not pin.
        assert!(ext.validate_and_pin_session(7, 999, Some(10), None, false));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);
        assert!(ext.validate_and_pin_session(7, 999, Some(10), None, true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);
        assert!(ext.validate_and_pin_session(7, 500, Some(10), Some(100), false));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);

        // Matching client with allow_pin = true pins once; subsequent wrong transport or image fails.
        assert!(ext.validate_and_pin_session(7, 500, Some(10), Some(100), true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, Some(500));
        assert_eq!(
            ext.sessions.get(7).unwrap().ingress_image_correlation_id,
            Some(10)
        );
        assert!(!ext.validate_and_pin_session(7, 999, Some(10), Some(100), true));
        assert!(!ext.validate_and_pin_session(7, 500, Some(11), Some(100), true));
        assert!(!ext.validate_and_pin_session(7, 999, Some(10), None, false));
    }

    #[test]
    fn extension_idempotency_groups_auth_deferred_close_and_timers() {
        let mut store = PropertyStore::new();
        store.set_override("aeron.sequencer.dedup.capacity", "32");
        store.set_override("aeron.sequencer.snapshot.version", "1");
        store.set_override("aeron.sequencer.snapshot.timeout", "2s");
        let cfg = SequencerConfig::from_property_store(&store).unwrap();
        assert_eq!(cfg.dedup_capacity, 32);
        assert_eq!(cfg.snapshot_timeout_ns, 2_000_000_000);

        let mut bad_store = PropertyStore::new();
        bad_store.set_override("aeron.sequencer.snapshot.version", "0");
        assert!(SequencerConfig::from_property_store(&bad_store).is_err());

        let mut ext = SequencerExtension::new(cfg);
        ext.on_session_opened(1, Some(101)).unwrap();
        let entry0 = SequenceEntry {
            sequence_index: 0,
            leadership_term_id: 1,
            cluster_session_id: 1,
            client_id: 10,
            correlation_id: 100,
            message_id: 0,
            group_id: 5,
            timestamp: 1000,
            payload: b"a".to_vec(),
        };
        ext.apply_committed_entry(&entry0, 64);
        assert_eq!(ext.group_hwm(5), 0);
        assert_eq!(ext.group_hwm(99), -1);
        assert_eq!(ext.global_group_hwm(), 0);
        assert_eq!(ext.session_counters(1).unwrap().messages.get(), 1);

        // Idempotent replay of an already-committed sequence_index must not increment messages.
        ext.apply_committed_entry(&entry0, 64);
        assert_eq!(ext.session_counters(1).unwrap().messages.get(), 1);

        // Deferred session close while a pending entry exists for that session.
        let pending_entry = PendingSequencedEntry {
            entry: PendingLogEntry::Sequence(SequenceEntry {
                sequence_index: 1,
                leadership_term_id: 1,
                cluster_session_id: 1,
                client_id: 10,
                correlation_id: 101,
                message_id: 1,
                group_id: 8,
                timestamp: 2000,
                payload: b"b".to_vec(),
            }),
            log_position: 128,
        };
        ext.deferred_session_closes.clear();
        ext.pending_entries.push_back(pending_entry);
        ext.on_session_closed(1, CloseReason::ClientAction).unwrap();
        assert!(ext.sessions.contains_key(1));
        assert!(!ext.validate_and_pin_session(1, 10, Some(101), Some(10), true));
        ext.on_prepare_for_new_leadership().unwrap();
        assert!(!ext.sessions.contains_key(1));

        // Overflow-clamped deadline & cancel.
        ext.cluster_time_now = i64::MAX - 10;
        ext.schedule_timer_after(77, 100);
        assert_eq!(ext.active_timer_count(), 1);
        assert!(ext.cancel_timer(77));
        assert_eq!(ext.active_timer_count(), 0);

        // Principal binding rejection across distinct principals for the same client_id.
        ext.client_principals.insert(55, b"alice".to_vec());
        ext.on_session_opened(2, Some(102)).unwrap();
        // No control_handle => current principal is empty != b"alice".
        assert!(!ext.validate_and_pin_session(2, 20, Some(102), Some(55), true));
    }

    #[test]
    fn seq2_01_frame_validation_pinning_and_group_cap() {
        let mut ext = SequencerExtension::new(SequencerConfig::default());
        ext.on_session_opened(1, Some(77)).unwrap();
        let mut hdr_raw = [0u8; 32];
        hdr_raw[16..20].copy_from_slice(&11i32.to_le_bytes());
        let mut hdr = Header::new(0, 64 * 1024);
        hdr.set_buffer(
            unsafe { aeron_common::concurrent::AtomicBuffer::from_slice(&hdr_raw) },
            0,
        );

        // Wrong schema or mismatched header template_id is ignored safely without mutating state.
        let mut bad_frame = Vec::new();
        LinearizableReadRequest {
            cluster_session_id: 1,
            correlation_id: 9,
        }
        .encode(&mut bad_frame);
        let action = ext
            .on_ingress_extension_message(
                LinearizableReadRequest::BLOCK_LENGTH as usize,
                TEMPLATE_SESSION_OPEN_META as i32,
                SEQUENCER_SCHEMA_ID as i32,
                0,
                &bad_frame,
                0,
                bad_frame.len(),
                &hdr,
                77,
            )
            .unwrap();
        assert_eq!(action, ControlledAction::Continue);
        assert!(ext.pending_reads.is_empty());

        // Trailing bytes on fixed-size SessionOpenMeta or LinearizableReadRequest are rejected.
        bad_frame.extend_from_slice(&[0u8; 4]);
        let _ = ext
            .on_ingress_extension_message(
                LinearizableReadRequest::BLOCK_LENGTH as usize,
                TEMPLATE_LINEARIZABLE_READ_REQUEST as i32,
                SEQUENCER_SCHEMA_ID as i32,
                0,
                &bad_frame,
                0,
                bad_frame.len(),
                &hdr,
                77,
            )
            .unwrap();
        assert!(ext.pending_reads.is_empty());

        // Group HWM tracking stops admitting unbounded new groups past MAX_TRACKED_GROUPS.
        for g in 0..(MAX_TRACKED_GROUPS + 32) {
            let entry = SequenceEntry {
                sequence_index: g as i64,
                leadership_term_id: 1,
                cluster_session_id: 1,
                client_id: 10,
                correlation_id: g as i64,
                message_id: g as i64,
                group_id: g as i64,
                timestamp: 1000,
                payload: Vec::new(),
            };
            ext.apply_committed_entry(&entry, (g as i64 + 1) * 64);
        }
        assert_eq!(ext.group_hwms.len(), MAX_TRACKED_GROUPS);
        assert_eq!(ext.group_hwm(MAX_TRACKED_GROUPS as i64 + 5), -1);

        // SEQ2-01: fail closed when MAX_CLIENT_PRINCIPALS is reached for an unseen principal.
        ext.client_principals.clear();
        ext.pending_client_principals.clear();
        for i in 0..MAX_CLIENT_PRINCIPALS {
            ext.client_principals.insert(10_000 + i as i64, b"p".to_vec());
        }
        assert!(ext.has_principal_capacity_for(10_000, b"other"));
        assert!(ext.has_principal_capacity_for(999_999, b""));
        assert!(!ext.has_principal_capacity_for(999_999, b"unseen-principal"));
    }
}
