pub mod client;
pub mod codecs;
pub mod counters;
pub mod dedup;
pub mod events;
pub mod replay;
pub mod snapshot;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;

use aeron_client::{ControlledAction, ExclusivePublication, Image, ImageControlledFragmentAssembler};
use aeron_cluster::codecs::{CloseReason, SBE_MESSAGE_HEADER_LENGTH};
use aeron_cluster::error::{ClusterError, Result as ClusterResult};
use aeron_cluster::extension::{
    ConsensusControlHandle, ConsensusControlState, ConsensusModuleControl,
    ConsensusModuleExtension,
};
use aeron_cluster::timer::{IndexedHeapTimerService, TimerService, POLL_LIMIT};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::Header;
use agrona::collections::Prim2ObjectHashMap;

use crate::codecs::{
    crc32, LinearizableReadRequest, LinearizableReadResponse, SBE_HEADER_LENGTH, SeqSbeHeader,
    SequenceEntry, SequencerDedupSnapshot, SequencerEgressResponse, SequencerIngressMessageRef,
    SequencerSessionSnapshot, SequencerSnapshotBegin, SequencerSnapshotEnd, SequencerTimerSnapshot,
    SessionOpenMeta, StatusCode, SEQUENCER_SCHEMA_ID, TEMPLATE_LINEARIZABLE_READ_REQUEST,
    TEMPLATE_SEQUENCE_ENTRY, TEMPLATE_SEQUENCER_INGRESS_MESSAGE, TEMPLATE_SESSION_OPEN_META,
    TEMPLATE_SNAPSHOT_BEGIN, TEMPLATE_SNAPSHOT_DEDUP, TEMPLATE_SNAPSHOT_END,
    TEMPLATE_SNAPSHOT_SESSION, TEMPLATE_SNAPSHOT_TIMER,
};
use crate::counters::SequencerCounters;
use crate::dedup::{BoundedDedupCache, DedupEntry, DedupKey};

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
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            dedup_capacity: 1024,
            snapshot_version: 1,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SessionSequenceState {
    committed_client_id: Option<i64>,
    pending_client_id: Option<i64>,
    transport_session_id: Option<i32>,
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
    dedup_cache: BoundedDedupCache,
    in_flight: HashMap<DedupKey, i64>,
    pending_entries: VecDeque<PendingSequencedEntry>,
    pending_reads: VecDeque<PendingLinearizableRead>,
    timers: IndexedHeapTimerService,
    next_sequence_index: i64,
    committed_sequence_index: i64,
    group_hwm: i64,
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
            dedup_cache: BoundedDedupCache::new(dedup_cap),
            in_flight: HashMap::new(),
            pending_entries: VecDeque::new(),
            pending_reads: VecDeque::new(),
            timers: IndexedHeapTimerService::new(),
            next_sequence_index: 0,
            committed_sequence_index: -1,
            group_hwm: -1,
            last_now_ns: 0,
            encode_buf: Vec::with_capacity(512),
            telemetry: None,
        }
    }

    pub fn with_telemetry(mut self, telemetry: Arc<SequencerTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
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
        self.next_sequence_index = self
            .next_sequence_index
            .max(entry.sequence_index.saturating_add(1));
        self.committed_sequence_index = self.committed_sequence_index.max(entry.sequence_index);
        self.group_hwm = self.group_hwm.max(entry.sequence_index);

        let Some(sess) = self.sessions.get_mut(entry.cluster_session_id) else {
            self.sessions.put(
                entry.cluster_session_id,
                SessionSequenceState {
                    committed_client_id: Some(entry.client_id),
                    pending_client_id: None,
                    transport_session_id: None,
                    greatest_message_id: entry.message_id,
                    committed_message_id: entry.message_id,
                    message_count: 1,
                    greatest_timestamp: entry.timestamp,
                },
            );
            let sess = self.sessions.get(entry.cluster_session_id).expect("inserted");
            self.counters
                .session_greatest_message_id
                .update_max(sess.greatest_message_id);
            self.counters.session_messages.increment();
            self.counters
                .session_greatest_message_timestamp
                .update_max(sess.greatest_timestamp);
            self.counters
                .greatest_committed_message_id
                .update_max(sess.committed_message_id);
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
                if handle.is_leader() {
                    handle.enqueue_egress(entry.cluster_session_id, resp_bytes);
                }
            }
            return;
        };
        sess.committed_client_id = Some(entry.client_id);
        sess.pending_client_id = None;
        sess.greatest_message_id = sess.greatest_message_id.max(entry.message_id);
        sess.committed_message_id = sess.committed_message_id.max(entry.message_id);
        sess.message_count = sess.message_count.saturating_add(1);
        sess.greatest_timestamp = sess.greatest_timestamp.max(entry.timestamp);
        let greatest_msg_id = sess.greatest_message_id;
        let greatest_ts = sess.greatest_timestamp;
        let committed_msg_id = sess.committed_message_id;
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
            if handle.is_leader() {
                handle.enqueue_egress(entry.cluster_session_id, resp_bytes);
            }
        }
    }

    fn apply_committed_session_open(&mut self, meta: &SessionOpenMeta) {
        if let Some(sess) = self.sessions.get_mut(meta.cluster_session_id) {
            sess.committed_client_id = Some(meta.client_id);
            sess.pending_client_id = None;
        }
    }

    fn validate_and_pin_session(
        &mut self,
        cluster_session_id: i64,
        transport_session_id: i32,
        client_id: Option<i64>,
        allow_pin: bool,
    ) -> bool {
        let Some(sess) = self.sessions.get_mut(cluster_session_id) else {
            return false;
        };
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
        }
        if allow_pin && sess.transport_session_id.is_none() && client_id.is_some() {
            sess.transport_session_id = Some(transport_session_id);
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
            checksum_buf: Vec<u8>,
        }
        let staged = std::cell::RefCell::new(StagedSnapshot {
            begin: None,
            end: None,
            sessions: Prim2ObjectHashMap::new(),
            dedup_cache: BoundedDedupCache::new(0),
            dedup_seen: 0,
            timers: Vec::new(),
            checksum_buf: Vec::with_capacity(1024),
        });
        let seen_end = std::cell::Cell::new(false);
        let err_cell = std::cell::RefCell::new(None::<ClusterError>);
        let mut assembler = ImageControlledFragmentAssembler::new(|data, _header| {
            let Ok(hdr) = SeqSbeHeader::decode(data) else {
                *err_cell.borrow_mut() =
                    Some(ClusterError::Codec("truncated snapshot SBE header".into()));
                return ControlledAction::Break;
            };
            if hdr.schema_id != SEQUENCER_SCHEMA_ID {
                return ControlledAction::Continue;
            }
            let body = &data[SBE_HEADER_LENGTH..];
            let mut st = staged.borrow_mut();
            match hdr.template_id {
                TEMPLATE_SNAPSHOT_BEGIN => {
                    if st.begin.is_some() {
                        *err_cell.borrow_mut() =
                            Some(ClusterError::Codec("duplicate SNAPSHOT_BEGIN".into()));
                        return ControlledAction::Break;
                    }
                    match SequencerSnapshotBegin::decode_body(body) {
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
                            st.checksum_buf.extend_from_slice(body);
                            st.dedup_cache = BoundedDedupCache::new(cap);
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
                    match SequencerSessionSnapshot::decode_body(body) {
                        Ok(s) => {
                            st.checksum_buf.extend_from_slice(body);
                            st.sessions.put(
                                s.cluster_session_id,
                                SessionSequenceState {
                                    committed_client_id: s.has_client_id.then_some(s.client_id),
                                    pending_client_id: None,
                                    transport_session_id: None,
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
                    match SequencerDedupSnapshot::decode_body(body) {
                        Ok(d) => {
                            st.checksum_buf.extend_from_slice(body);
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
                    match SequencerTimerSnapshot::decode_body(body) {
                        Ok(t) => {
                            st.checksum_buf.extend_from_slice(body);
                            st.timers.push((t.correlation_id, t.deadline));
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
                    match SequencerSnapshotEnd::decode_body(body) {
                        Ok(end) => {
                            let actual_crc = crc32(&st.checksum_buf);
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
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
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

fn offer_blocking(pub_: &mut ExclusivePublication, data: &[u8]) -> ClusterResult<i64> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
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
                match pending.entry {
                    PendingLogEntry::Sequence(entry) => {
                        self.apply_committed_entry(&entry, pending.log_position);
                    }
                    PendingLogEntry::SessionOpen(meta) => {
                        self.apply_committed_session_open(&meta);
                    }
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
            if handle.quorum_confirmed_after(front.arrived_ns) {
                let seq_out = self.committed_sequence_index.checked_add(1).ok_or_else(|| {
                    ClusterError::InvalidState(
                        "committed_sequence_index overflow in LinearizableReadResponse".into(),
                    )
                })?;
                let req = self.pending_reads.pop_front().unwrap();
                let mut buf = Vec::with_capacity(32);
                LinearizableReadResponse {
                    correlation_id: req.correlation_id,
                    sequence_index: seq_out,
                }
                .encode(&mut buf);
                handle.enqueue_egress(req.cluster_session_id, buf);
                work += 1;
            } else {
                break;
            }
        }

        let cluster_now = handle.cluster_time();
        self.timers.poll(cluster_now, POLL_LIMIT, &mut |_corr_id| true);

        Ok(work)
    }

    fn on_election_complete(&mut self, state: &ConsensusControlState) -> ClusterResult<()> {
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
        self.control_state = Some(state.clone());
        Ok(())
    }

    fn on_prepare_for_new_leadership(&mut self) -> ClusterResult<()> {
        if let Some(ref handle) = self.control_handle {
            while let Some(req) = self.pending_reads.pop_front() {
                let mut buf = Vec::with_capacity(32);
                LinearizableReadResponse {
                    correlation_id: req.correlation_id,
                    sequence_index: -1,
                }
                .encode(&mut buf);
                handle.enqueue_egress(req.cluster_session_id, buf);
            }
        } else {
            self.pending_reads.clear();
        }
        self.pending_entries.clear();
        self.in_flight.clear();
        self.next_sequence_index = self.committed_sequence_index.saturating_add(1);
        for (_, sess) in self.sessions.iter_mut() {
            sess.greatest_message_id = sess.committed_message_id;
            sess.pending_client_id = None;
            sess.transport_session_id = None;
        }
        self.control_state = None;
        self.sync_counters();
        Ok(())
    }

    fn on_session_opened(&mut self, cluster_session_id: i64) -> ClusterResult<()> {
        if !self.sessions.contains_key(cluster_session_id) {
            self.sessions.put(
                cluster_session_id,
                SessionSequenceState {
                    committed_client_id: None,
                    pending_client_id: None,
                    transport_session_id: None,
                    greatest_message_id: -1,
                    committed_message_id: -1,
                    message_count: 0,
                    greatest_timestamp: 0,
                },
            );
        }
        Ok(())
    }

    fn on_session_closed(
        &mut self,
        cluster_session_id: i64,
        _reason: CloseReason,
    ) -> ClusterResult<()> {
        self.sessions.remove(cluster_session_id);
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
    ) -> ClusterResult<ControlledAction> {
        if let Some(ref t) = self.telemetry {
            t.last_ingress_offset.store(offset as i64, Ordering::Release);
            t.last_ingress_len.store(length as i64, Ordering::Release);
        }
        if schema_id != SEQUENCER_SCHEMA_ID as i32 || offset > data.len() {
            return Ok(ControlledAction::Continue);
        }
        let end = offset.saturating_add(length).min(data.len());
        let frame = &data[offset..end];
        if frame.len() < SBE_HEADER_LENGTH {
            return Ok(ControlledAction::Continue);
        }
        let body = &frame[SBE_HEADER_LENGTH..];

        match template_id as u16 {
            TEMPLATE_SESSION_OPEN_META => {
                if let Ok(meta) = SessionOpenMeta::decode_body(body) {
                    let Some(state) = self.control_state.clone() else {
                        return Ok(ControlledAction::Continue);
                    };
                    if !state.is_leader()
                        || !self.validate_and_pin_session(
                            meta.cluster_session_id,
                            header.session_id(),
                            Some(meta.client_id),
                            true,
                        )
                    {
                        return Ok(ControlledAction::Continue);
                    }
                    match state.offer_log(frame) {
                        Ok(log_pos) => {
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
                if let Ok(req) = LinearizableReadRequest::decode_body(body) {
                    if !self.validate_and_pin_session(
                        req.cluster_session_id,
                        header.session_id(),
                        None,
                        false,
                    ) {
                        return Ok(ControlledAction::Continue);
                    }
                    if !self.control_state.as_ref().is_some_and(|s| s.is_leader()) {
                        if let Some(ref handle) = self.control_handle {
                            let mut buf = Vec::with_capacity(32);
                            LinearizableReadResponse {
                                correlation_id: req.correlation_id,
                                sequence_index: -1,
                            }
                            .encode(&mut buf);
                            handle.enqueue_egress(req.cluster_session_id, buf);
                        }
                        return Ok(ControlledAction::Continue);
                    }
                    let arrived_ns = self
                        .control_handle
                        .as_ref()
                        .map(|h| h.latest_quorum_ack_ns().max(self.last_now_ns))
                        .unwrap_or(self.last_now_ns);
                    self.pending_reads.push_back(PendingLinearizableRead {
                        correlation_id: req.correlation_id,
                        cluster_session_id: req.cluster_session_id,
                        arrived_ns,
                    });
                }
                Ok(ControlledAction::Continue)
            }
            TEMPLATE_SEQUENCER_INGRESS_MESSAGE => {
                let Ok(msg) = SequencerIngressMessageRef::decode_body(body) else {
                    return Ok(ControlledAction::Continue);
                };
                let is_leader = self.control_state.as_ref().is_some_and(|s| s.is_leader());
                if !self.validate_and_pin_session(
                    msg.cluster_session_id,
                    header.session_id(),
                    Some(msg.client_id),
                    is_leader,
                ) {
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
                if existing_greatest >= 0
                    && existing_greatest.checked_add(1) != Some(msg.message_id)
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
                if existing_greatest < 0 && msg.message_id != 0 {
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
        _acting_block_length: usize,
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
        if schema_id != SEQUENCER_SCHEMA_ID as i32 || offset > data.len() {
            return Ok(ControlledAction::Continue);
        }
        let end = offset.saturating_add(length).min(data.len());
        let body = &data[offset..end];
        match template_id as u16 {
            TEMPLATE_SEQUENCE_ENTRY => {
                if let Ok(entry) = SequenceEntry::decode_body(body) {
                    self.apply_committed_entry(&entry, header.position());
                }
            }
            TEMPLATE_SESSION_OPEN_META => {
                if let Ok(meta) = SessionOpenMeta::decode_body(body) {
                    self.apply_committed_session_open(&meta);
                }
            }
            _ => {}
        }
        Ok(ControlledAction::Continue)
    }

    fn on_take_snapshot(&mut self, snapshot_publication: &mut ExclusivePublication) -> ClusterResult<()> {
        let committed_next = self
            .committed_sequence_index
            .checked_add(1)
            .ok_or_else(|| ClusterError::InvalidState("committed_sequence_index overflow in snapshot".into()))?;
        let mut checksum_buf = Vec::with_capacity(1024);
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
        begin.encode_body(&mut checksum_buf);
        frame.clear();
        begin.encode(&mut frame);
        offer_blocking(snapshot_publication, &frame)?;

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
            s.encode_body(&mut checksum_buf);
            frame.clear();
            s.encode(&mut frame);
            offer_blocking(snapshot_publication, &frame)?;
        }

        for (key, entry) in self.dedup_cache.iter_fifo() {
            let d = SequencerDedupSnapshot {
                client_id: key.client_id,
                correlation_id: key.correlation_id,
                sequence_index: entry.sequence_index,
                log_position: entry.log_position,
                response: entry.response.clone(),
            };
            d.encode_body(&mut checksum_buf);
            frame.clear();
            d.encode(&mut frame);
            offer_blocking(snapshot_publication, &frame)?;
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
            t.encode_body(&mut checksum_buf);
            frame.clear();
            t.encode(&mut frame);
            offer_blocking(snapshot_publication, &frame)?;
        }

        let end = SequencerSnapshotEnd {
            next_sequence_index: committed_next,
            crc32: crc32(&checksum_buf),
        };
        frame.clear();
        end.encode(&mut frame);
        offer_blocking(snapshot_publication, &frame)?;

        if let Some(ref t) = self.telemetry {
            t.snapshot_taken_count.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn close(&mut self) {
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
        assert!(!ext.validate_and_pin_session(7, 999, Some(200), true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);

        // Unauthenticated read or non-leader (allow_pin = false, client_id = None) must not pin.
        assert!(ext.validate_and_pin_session(7, 999, None, false));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);
        assert!(ext.validate_and_pin_session(7, 999, None, true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);
        assert!(ext.validate_and_pin_session(7, 500, Some(100), false));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, None);

        // Matching client with allow_pin = true pins once; subsequent wrong transport fails.
        assert!(ext.validate_and_pin_session(7, 500, Some(100), true));
        assert_eq!(ext.sessions.get(7).unwrap().transport_session_id, Some(500));
        assert!(!ext.validate_and_pin_session(7, 999, Some(100), true));
        assert!(!ext.validate_and_pin_session(7, 999, None, false));
    }
}
