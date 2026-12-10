use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aeron_client::Subscription;
use aeron_cluster::codecs::SessionAssembler;
use aeron_cluster::{AeronCluster, EgressEvent};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::Header;
use agrona::collections::Prim2ObjectHashMap;

use crate::codecs::{
    crc32, get_bytes, get_bytes_slice, get_i64, get_u32, LinearizableReadRequest,
    LinearizableReadResponse, SBE_HEADER_LENGTH, SequenceEntry, SequencerEgressResponse,
    SequencerIngressMessage, SessionOpenMeta, SEQUENCER_SCHEMA_ID, StatusCode,
    TEMPLATE_LINEARIZABLE_READ_RESPONSE, TEMPLATE_SEQUENCER_EGRESS_RESPONSE,
};
use crate::counters::ApplicationCounters;
use crate::dedup::{BoundedDedupCache, DedupEntry, DedupKey};
use crate::snapshot::{SnapshotActivityState, SnapshotMetadata, SnapshotService, SnapshotStorageModule};
use crate::{Result, SequencerError};

/// Operational state of a Sequencer application (`508 SEQUENCER_APPLICATION_STATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum ApplicationState {
    Initializing = 0,
    Active = 1,
    Recovering = 2,
    Stopping = 3,
    Stopped = 4,
    Faulted = 5,
}

impl ApplicationState {
    pub fn can_transition_to(self, next: Self) -> bool {
        self == next
            || matches!(
                (self, next),
                (
                    Self::Initializing,
                    Self::Active | Self::Recovering | Self::Faulted | Self::Stopping
                ) | (
                    Self::Recovering,
                    Self::Active | Self::Faulted | Self::Stopping
                ) | (
                    Self::Active,
                    Self::Recovering | Self::Stopping | Self::Faulted
                ) | (Self::Stopping, Self::Stopped | Self::Faulted)
            )
    }
}

/// Availability role for application instances (`08` §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationMode {
    /// Competes to write with `(clientId, correlationId)` deduplication preventing double-apply.
    ActiveActive,
    /// Consumes log entries read-only without writing.
    ActivePassive,
    /// New version reading live sequenced entries without writing until promoted.
    Canary,
}

impl ApplicationMode {
    #[inline]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::ActiveActive)
    }
}

/// Public task submitted to obtain a linearizable ReadIndex sequence bound (`08` §7).
#[derive(Debug, Clone)]
pub struct LinearizableSequenceIndexTask {
    arrived_ns: i64,
    generation: u64,
    state: Arc<AtomicU8>,
    sequence_index: Arc<AtomicI64>,
}

impl LinearizableSequenceIndexTask {
    const PENDING: u8 = 0;
    const COMPLETING: u8 = 1;
    const DONE: u8 = 2;

    pub fn submit(arrived_ns: i64, generation: u64) -> Self {
        Self {
            arrived_ns,
            generation,
            state: Arc::new(AtomicU8::new(Self::PENDING)),
            sequence_index: Arc::new(AtomicI64::new(-1)),
        }
    }

    #[inline]
    pub fn arrived_ns(&self) -> i64 {
        self.arrived_ns
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::DONE
    }

    /// Returns `Some(seq >= 0)` when confirmed or `Some(seq < 0)` when declined.
    #[inline]
    pub fn result(&self) -> Option<i64> {
        if self.is_done() {
            Some(self.sequence_index.load(Ordering::Acquire))
        } else {
            None
        }
    }

    /// Completes the task: non-negative confirms leadership, negative signals decline.
    pub fn complete(&self, confirmed_or_decline: i64) {
        let _ = self.complete_if_pending(confirmed_or_decline);
    }

    /// Completes the task only if still pending, returning `true` when this call completed it.
    pub fn complete_if_pending(&self, confirmed_or_decline: i64) -> bool {
        if self
            .state
            .compare_exchange(
                Self::PENDING,
                Self::COMPLETING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.sequence_index
            .store(confirmed_or_decline, Ordering::Release);
        self.state.store(Self::DONE, Ordering::Release);
        true
    }
}

#[derive(Debug, Clone)]
pub struct ParkedReadSlot {
    pub reader_id: u64,
    pub arrived_ns: i64,
    pub generation: u64,
    pub required_index: Option<i64>,
}

/// Off-cluster frontend ReadIndex batcher gating reads on `consumed >= required && last_read >= required`
/// where `required = confirmed - 1` (`08` §7).
#[derive(Debug, Default)]
pub struct FrontendReadBatcher {
    generation: u64,
    decline_count: u64,
    last_required_index: Option<i64>,
    waiting_confirmation: Vec<ParkedReadSlot>,
    waiting_tasks: Vec<LinearizableSequenceIndexTask>,
    gated_slots: VecDeque<ParkedReadSlot>,
}

impl FrontendReadBatcher {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn decline_count(&self) -> u64 {
        self.decline_count
    }

    #[inline]
    pub fn waiting_len(&self) -> usize {
        self.waiting_confirmation.len()
    }

    #[inline]
    pub fn gated_len(&self) -> usize {
        self.gated_slots.len()
    }

    pub fn park(&mut self, reader_id: u64, arrived_ns: i64) -> LinearizableSequenceIndexTask {
        let task = LinearizableSequenceIndexTask::submit(arrived_ns, self.generation);
        self.waiting_confirmation.push(ParkedReadSlot {
            reader_id,
            arrived_ns,
            generation: self.generation,
            required_index: None,
        });
        self.waiting_tasks.push(task.clone());
        task
    }

    /// Applies the sequencer ReadIndex outcome for the active generation (`true`) or ignores
    /// stale confirmations from an older generation (`false`).
    pub fn on_confirmation_for_generation(
        &mut self,
        generation: u64,
        confirmed_or_decline: i64,
    ) -> bool {
        if generation != self.generation {
            return false;
        }
        if confirmed_or_decline < 0 {
            self.decline_count += 1;
            self.generation += 1;
            for slot in &mut self.waiting_confirmation {
                slot.generation = self.generation;
                slot.required_index = None;
            }
            return true;
        }
        let base = confirmed_or_decline.saturating_sub(1);
        let required = match self.last_required_index {
            Some(prev) => prev.max(base),
            None => base,
        };
        self.last_required_index = Some(required);
        for (mut slot, task) in self
            .waiting_confirmation
            .drain(..)
            .zip(self.waiting_tasks.drain(..))
        {
            task.complete_if_pending(confirmed_or_decline);
            slot.required_index = Some(required);
            self.gated_slots.push_back(slot);
        }
        true
    }

    /// Applies the sequencer ReadIndex outcome for the current generation:
    /// - Non-negative `confirmed`: completes parked tasks, moves slots to gated queue with
    ///   monotonic `required = confirmed - 1`.
    /// - Negative (`< 0`): increments `decline_count`, advances generation, and re-parks the batch
    ///   onto the fresh generation so the next confirmation covers all parked readers (`08` §7).
    pub fn on_confirmation(&mut self, confirmed_or_decline: i64) {
        let _ = self.on_confirmation_for_generation(self.generation, confirmed_or_decline);
    }

    /// Releases readers whose required index gate is satisfied by both the consumed sequence index
    /// and the latest read sequence index (`consumed >= required && last_read >= required`).
    pub fn drain_servable(&mut self, consumed_seq: i64, last_read_seq: i64) -> Vec<ParkedReadSlot> {
        let mut ready = Vec::new();
        while let Some(front) = self.gated_slots.front() {
            if let Some(req) = front.required_index {
                if consumed_seq >= req && last_read_seq >= req {
                    ready.push(self.gated_slots.pop_front().unwrap());
                    continue;
                }
            }
            break;
        }
        ready
    }
}

#[derive(Debug, Clone)]
pub enum SequencerClientEvent {
    Egress(SequencerEgressResponse),
    LinearizableRead(LinearizableReadResponse),
}

/// Application client wrapping [`AeronCluster`] to send/poll schema `200` Sequencer messages.
pub struct SequencerClient {
    cluster: AeronCluster,
    encode_buf: Vec<u8>,
}

impl SequencerClient {
    pub fn new(cluster: AeronCluster) -> Self {
        Self {
            cluster,
            encode_buf: Vec::with_capacity(256),
        }
    }

    #[inline]
    pub fn cluster(&self) -> &AeronCluster {
        &self.cluster
    }

    #[inline]
    pub fn cluster_mut(&mut self) -> &mut AeronCluster {
        &mut self.cluster
    }

    pub fn send_session_open_meta(
        &mut self,
        client_id: i64,
        correlation_id: i64,
    ) -> std::result::Result<i64, OfferError> {
        let sid = self.cluster.cluster_session_id();
        self.encode_buf.clear();
        SessionOpenMeta {
            cluster_session_id: sid,
            client_id,
            correlation_id,
        }
        .encode(&mut self.encode_buf);
        self.cluster.offer_raw(&self.encode_buf)
    }

    pub fn send_message(
        &mut self,
        client_id: i64,
        correlation_id: i64,
        message_id: i64,
        group_id: i64,
        timestamp_ns: i64,
        payload: &[u8],
    ) -> std::result::Result<i64, OfferError> {
        let sid = self.cluster.cluster_session_id();
        self.encode_buf.clear();
        SequencerIngressMessage::encode_fields(
            &mut self.encode_buf,
            client_id,
            correlation_id,
            sid,
            message_id,
            group_id,
            timestamp_ns,
            payload,
        );
        self.cluster.offer_raw(&self.encode_buf)
    }

    pub fn send_linearizable_read(
        &mut self,
        correlation_id: i64,
    ) -> std::result::Result<i64, OfferError> {
        let sid = self.cluster.cluster_session_id();
        self.encode_buf.clear();
        LinearizableReadRequest {
            correlation_id,
            cluster_session_id: sid,
        }
        .encode(&mut self.encode_buf);
        self.cluster.offer_raw(&self.encode_buf)
    }

    pub fn poll_events(&mut self) -> (Vec<EgressEvent>, Vec<SequencerClientEvent>) {
        let mut out = Vec::new();
        let cluster_events = self.cluster.poll_egress_with_extension(32, |hdr, data| {
            if hdr.schema_id != SEQUENCER_SCHEMA_ID {
                return;
            }
            if data.len() < SBE_HEADER_LENGTH {
                return;
            }
            let body = &data[SBE_HEADER_LENGTH..];
            let blk = hdr.block_length as usize;
            match hdr.template_id {
                TEMPLATE_SEQUENCER_EGRESS_RESPONSE => {
                    if let Ok(ev) =
                        SequencerEgressResponse::decode_body_with_block_length(body, blk)
                    {
                        out.push(SequencerClientEvent::Egress(ev));
                    }
                }
                TEMPLATE_LINEARIZABLE_READ_RESPONSE => {
                    if let Ok(ev) =
                        LinearizableReadResponse::decode_body_with_block_length(body, blk)
                    {
                        out.push(SequencerClientEvent::LinearizableRead(ev));
                    }
                }
                _ => {}
            }
        });
        (cluster_events, out)
    }

    pub fn poll_responses(&mut self) -> Vec<SequencerClientEvent> {
        self.poll_events().1
    }

    pub fn close(mut self) {
        self.cluster.close();
    }
}

/// Pluggable application state machine driven deterministically by [`SequencerApplication`].
pub trait SequencerStateMachine {
    fn apply(&mut self, entry: &SequenceEntry) -> Vec<u8>;
    fn snapshot(&self) -> Vec<u8> {
        Vec::new()
    }
    fn restore(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
}

/// Default deterministic state machine returning the entry payload verbatim.
#[derive(Debug, Default, Clone, Copy)]
pub struct EchoStateMachine;

impl SequencerStateMachine for EchoStateMachine {
    fn apply(&mut self, entry: &SequenceEntry) -> Vec<u8> {
        entry.payload.clone()
    }
}

/// Subscriber helper decoding live or replayed `SequenceEntry` (`templateId=3`) log frames.
pub struct SequenceLogSubscriber {
    assembler: SessionAssembler,
}

impl Default for SequenceLogSubscriber {
    fn default() -> Self {
        Self::new()
    }
}

impl SequenceLogSubscriber {
    pub fn new() -> Self {
        Self {
            assembler: SessionAssembler::new(),
        }
    }

    pub fn poll<F>(&mut self, subscription: &Subscription, fragment_limit: usize, mut handler: F) -> usize
    where
        F: FnMut(SequenceEntry, &Header),
    {
        self.assembler.poll(subscription, fragment_limit, |data, header| {
            if let Ok(entry) = SequenceEntry::decode(data) {
                handler(entry, header);
            }
        })
    }
}

const APP_SNAPSHOT_MAGIC: [u8; 4] = *b"ASEQ";
const APP_SNAPSHOT_VERSION: u32 = 1;

struct ActivityStateResetGuard(crate::counters::SeqCounter);

impl Drop for ActivityStateResetGuard {
    fn drop(&mut self) {
        self.0.set(SnapshotActivityState::Idle as i64);
    }
}

/// Deterministic application-side state machine harness supporting Active/Active & Canary modes,
/// gap detection, deduplicated response application, metrics, and snapshots (`08` §§5–6, §8, §11).
pub struct SequencerApplication<S: SequencerStateMachine = EchoStateMachine> {
    mode: ApplicationMode,
    state: ApplicationState,
    counters: Arc<ApplicationCounters>,
    session_last_msg_id: Prim2ObjectHashMap<i64, i64>,
    dedup: BoundedDedupCache,
    state_machine: S,
    service_time_threshold_ns: i64,
    applied_count: usize,
    last_sequence_index: i64,
    greatest_committed_message_id: i64,
}

impl SequencerApplication<EchoStateMachine> {
    pub fn new(mode: ApplicationMode, dedup_capacity: usize) -> Self {
        Self::with_state_machine(mode, dedup_capacity, EchoStateMachine)
    }
}

const MAX_TRACKED_CLIENT_SESSIONS: usize = 65_536;

impl<S: SequencerStateMachine> SequencerApplication<S> {
    pub fn with_state_machine(
        mode: ApplicationMode,
        dedup_capacity: usize,
        state_machine: S,
    ) -> Self {
        let counters = Arc::new(ApplicationCounters::new());
        counters.state.set(ApplicationState::Initializing as i64);
        counters
            .snapshot_activity_state
            .set(SnapshotActivityState::Idle as i64);
        Self {
            mode,
            state: ApplicationState::Initializing,
            counters,
            session_last_msg_id: Prim2ObjectHashMap::new(),
            dedup: BoundedDedupCache::new(dedup_capacity),
            state_machine,
            service_time_threshold_ns: 0,
            applied_count: 0,
            last_sequence_index: -1,
            greatest_committed_message_id: -1,
        }
    }

    pub fn with_counters(mut self, counters: Arc<ApplicationCounters>) -> Self {
        counters.state.set(self.state as i64);
        counters
            .snapshot_activity_state
            .set(SnapshotActivityState::Idle as i64);
        self.counters = counters;
        self
    }

    pub fn with_service_time_threshold_ns(mut self, threshold_ns: i64) -> Self {
        self.service_time_threshold_ns = threshold_ns;
        self
    }

    #[inline]
    pub fn state_machine(&self) -> &S {
        &self.state_machine
    }

    #[inline]
    pub fn state_machine_mut(&mut self) -> &mut S {
        &mut self.state_machine
    }

    pub fn set_session_id(&self, session_id: i64) {
        self.counters.session_id.set(session_id);
    }

    pub fn record_read_timestamp(&self, timestamp_ns: i64) {
        self.counters.last_read_timestamp.update_max(timestamp_ns);
    }

    pub fn reset_interval_counters(&self) {
        self.counters.interval_service_time.set(0);
        self.counters.interval_max_service_time.set(0);
        self.counters.interval_total_invocations.set(0);
    }

    #[inline]
    pub fn mode(&self) -> ApplicationMode {
        self.mode
    }

    pub fn promote_to_active_active(&mut self) {
        self.mode = ApplicationMode::ActiveActive;
    }

    #[inline]
    pub fn state(&self) -> ApplicationState {
        self.state
    }

    pub fn transition_state(&mut self, next: ApplicationState) -> Result<()> {
        if !self.state.can_transition_to(next) {
            return Err(SequencerError::InvalidState(format!(
                "illegal ApplicationState transition {:?} -> {:?}",
                self.state, next
            )));
        }
        self.state = next;
        self.counters.state.set(next as i64);
        Ok(())
    }

    #[inline]
    pub fn counters(&self) -> &ApplicationCounters {
        &self.counters
    }

    #[inline]
    pub fn applied_count(&self) -> usize {
        self.applied_count
    }

    #[inline]
    pub fn last_sequence_index(&self) -> i64 {
        self.last_sequence_index
    }

    /// Consumes a committed [`SequenceEntry`]; contiguous message IDs are enforced per session and
    /// duplicate `(client_id, correlation_id)` entries replay the cached response without double-applying.
    pub fn on_sequence_entry(&mut self, entry: &SequenceEntry) -> Result<SequencerEgressResponse> {
        let start = Instant::now();
        self.counters.last_read_timestamp.update_max(entry.timestamp);
        self.counters.interval_total_invocations.increment();

        let outcome = self.on_sequence_entry_inner(entry);

        let elapsed_ns = start.elapsed().as_nanos().min(i64::MAX as u128) as i64;
        self.counters.interval_service_time.add(elapsed_ns);
        self.counters.interval_max_service_time.update_max(elapsed_ns);
        self.counters.max_service_time.update_max(elapsed_ns);
        if self.service_time_threshold_ns > 0 && elapsed_ns > self.service_time_threshold_ns {
            self.counters.service_time_threshold_exceeded_count.increment();
        }
        outcome
    }

    fn on_sequence_entry_inner(&mut self, entry: &SequenceEntry) -> Result<SequencerEgressResponse> {
        let key = DedupKey::new(entry.client_id, entry.correlation_id);
        if let Some(cached) = self.dedup.get(&key) {
            let mut resp = SequencerEgressResponse::decode(&cached.response)?;
            resp.is_duplicate = true;
            resp.cluster_session_id = entry.cluster_session_id;
            return Ok(resp);
        }

        if let Some(&prev) = self.session_last_msg_id.get(entry.cluster_session_id) {
            match prev.checked_add(1) {
                Some(expected) if entry.message_id != expected => {
                    self.counters.error_count.increment();
                    return Err(SequencerError::MessageGap {
                        session_id: entry.cluster_session_id,
                        expected,
                        actual: entry.message_id,
                    });
                }
                None => {
                    self.counters.error_count.increment();
                    return Err(SequencerError::OutOfBounds(format!(
                        "session {} message_id overflow after {prev}",
                        entry.cluster_session_id
                    )));
                }
                Some(_) => {}
            }
        }
        if !self.session_last_msg_id.contains_key(entry.cluster_session_id)
            && self.session_last_msg_id.len() >= MAX_TRACKED_CLIENT_SESSIONS
        {
            self.counters.error_count.increment();
            return Err(SequencerError::OutOfBounds(format!(
                "tracked client session map full ({MAX_TRACKED_CLIENT_SESSIONS})"
            )));
        }
        self.session_last_msg_id
            .put(entry.cluster_session_id, entry.message_id);
        let response_payload = self.state_machine.apply(entry);
        self.applied_count = self.applied_count.saturating_add(1);
        self.last_sequence_index = entry.sequence_index;
        self.counters.sequence_index.update_max(entry.sequence_index);
        if entry.message_id > self.greatest_committed_message_id {
            self.greatest_committed_message_id = entry.message_id;
            self.counters
                .greatest_committed_message_id
                .set(entry.message_id);
        }

        let resp = SequencerEgressResponse {
            sequence_index: entry.sequence_index,
            cluster_session_id: entry.cluster_session_id,
            client_id: entry.client_id,
            correlation_id: entry.correlation_id,
            message_id: entry.message_id,
            is_duplicate: false,
            status: StatusCode::Ok,
            response_payload,
        };
        let mut encoded = Vec::with_capacity(64);
        resp.encode(&mut encoded);
        self.dedup.insert(
            key,
            DedupEntry {
                sequence_index: entry.sequence_index,
                log_position: entry.sequence_index,
                response: encoded,
            },
        );
        Ok(resp)
    }

    pub fn take_snapshot<M: SnapshotStorageModule>(
        &mut self,
        service: &mut SnapshotService<M>,
        claim: &str,
        log_position: i64,
        timestamp_ns: i64,
    ) -> Result<SnapshotMetadata> {
        let start = Instant::now();
        self.counters
            .snapshot_activity_state
            .set(SnapshotActivityState::Storing as i64);
        let _guard = ActivityStateResetGuard(self.counters.snapshot_activity_state.clone());

        let res = self.encode_snapshot_payload().and_then(|payload| {
            service.store(
                claim,
                self.last_sequence_index,
                log_position,
                timestamp_ns,
                payload,
            )
        });
        let elapsed_ms = start.elapsed().as_millis().min(i64::MAX as u128) as i64;
        self.counters.snapshot_store_time_ms.set(elapsed_ms);
        match res {
            Ok(meta) => {
                self.counters.take_snapshot_count.increment();
                self.counters
                    .snapshot_last_stored_sequence_index
                    .set(self.last_sequence_index);
                Ok(meta)
            }
            Err(e) => {
                self.counters.take_snapshot_failures.increment();
                Err(e)
            }
        }
    }

    pub fn load_snapshot<M: SnapshotStorageModule>(
        &mut self,
        service: &mut SnapshotService<M>,
        snapshot_id: i64,
    ) -> Result<SnapshotMetadata> {
        let start = Instant::now();
        self.counters
            .snapshot_activity_state
            .set(SnapshotActivityState::Loading as i64);
        let _guard = ActivityStateResetGuard(self.counters.snapshot_activity_state.clone());

        let res = match service.load(snapshot_id) {
            Ok((meta, payload)) => self.decode_snapshot_payload(&payload).map(|()| meta),
            Err(e) => Err(e),
        };
        let elapsed_ms = start.elapsed().as_millis().min(i64::MAX as u128) as i64;
        self.counters.snapshot_load_time_ms.set(elapsed_ms);
        match res {
            Ok(meta) => {
                self.counters
                    .snapshot_last_loaded_sequence_index
                    .set(self.last_sequence_index);
                Ok(meta)
            }
            Err(e) => {
                self.counters.snapshot_load_error_count.increment();
                Err(e)
            }
        }
    }

    pub fn on_session_close(&mut self, cluster_session_id: i64) {
        self.session_last_msg_id.remove(cluster_session_id);
    }

    pub fn load_latest_snapshot<M: SnapshotStorageModule>(
        &mut self,
        service: &mut SnapshotService<M>,
        claim: &str,
    ) -> Result<Option<SnapshotMetadata>> {
        let latest = service.find_latest(claim)?;
        match latest {
            Some(meta) => self.load_snapshot(service, meta.snapshot_id).map(Some),
            None => Ok(None),
        }
    }

    fn encode_snapshot_payload(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&APP_SNAPSHOT_MAGIC);
        out.extend_from_slice(&APP_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.last_sequence_index.to_le_bytes());
        out.extend_from_slice(&self.greatest_committed_message_id.to_le_bytes());
        out.extend_from_slice(&(self.applied_count as u64).to_le_bytes());

        let mut sessions: Vec<(i64, i64)> = self
            .session_last_msg_id
            .iter()
            .map(|(sid, &mid)| (sid, mid))
            .collect();
        sessions.sort_unstable_by_key(|(sid, _)| *sid);
        let sess_len = u32::try_from(sessions.len())
            .map_err(|_| SequencerError::OutOfBounds("too many sessions in snapshot".into()))?;
        out.extend_from_slice(&sess_len.to_le_bytes());
        for (sid, mid) in sessions {
            out.extend_from_slice(&sid.to_le_bytes());
            out.extend_from_slice(&mid.to_le_bytes());
        }

        let dedup_len = u32::try_from(self.dedup.len())
            .map_err(|_| SequencerError::OutOfBounds("too many dedup entries in snapshot".into()))?;
        out.extend_from_slice(&dedup_len.to_le_bytes());
        for (key, entry) in self.dedup.iter_fifo() {
            out.extend_from_slice(&key.client_id.to_le_bytes());
            out.extend_from_slice(&key.correlation_id.to_le_bytes());
            out.extend_from_slice(&entry.sequence_index.to_le_bytes());
            out.extend_from_slice(&entry.log_position.to_le_bytes());
            let rlen = u32::try_from(entry.response.len())
                .map_err(|_| SequencerError::OutOfBounds("dedup response too large".into()))?;
            out.extend_from_slice(&rlen.to_le_bytes());
            out.extend_from_slice(&entry.response);
        }

        let sm_bytes = self.state_machine.snapshot();
        let sm_len = u32::try_from(sm_bytes.len())
            .map_err(|_| SequencerError::OutOfBounds("state machine snapshot too large".into()))?;
        out.extend_from_slice(&sm_len.to_le_bytes());
        out.extend_from_slice(&sm_bytes);

        out.extend_from_slice(&crc32(&out).to_le_bytes());
        Ok(out)
    }

    fn decode_snapshot_payload(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 4 + 4 + 8 + 8 + 8 + 4 + 4 + 4 + 4 {
            return Err(SequencerError::Codec("truncated application snapshot".into()));
        }
        let body_len = data.len() - 4;
        let expected_crc = u32::from_le_bytes(data[body_len..].try_into().unwrap());
        let actual_crc = crc32(&data[..body_len]);
        if expected_crc != actual_crc {
            return Err(SequencerError::Codec(format!(
                "application snapshot CRC mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
            )));
        }
        let body = &data[..body_len];
        let mut off = 0usize;
        if &body[..4] != APP_SNAPSHOT_MAGIC.as_slice() {
            return Err(SequencerError::Codec("invalid application snapshot magic".into()));
        }
        off += 4;
        let version = get_u32(body, &mut off)?;
        if version != APP_SNAPSHOT_VERSION {
            return Err(SequencerError::Codec(format!(
                "unsupported application snapshot version {version}"
            )));
        }
        let last_sequence_index = get_i64(body, &mut off)?;
        let greatest_committed_message_id = get_i64(body, &mut off)?;
        let applied_count_u64 = get_i64(body, &mut off)? as u64;
        let applied_count = usize::try_from(applied_count_u64)
            .map_err(|_| SequencerError::Codec("applied_count overflow".into()))?;

        let sess_count = get_u32(body, &mut off)? as usize;
        let mut sessions = Prim2ObjectHashMap::new();
        for _ in 0..sess_count {
            let sid = get_i64(body, &mut off)?;
            let mid = get_i64(body, &mut off)?;
            sessions.put(sid, mid);
        }

        let dedup_count = get_u32(body, &mut off)? as usize;
        let mut dedup = BoundedDedupCache::new(self.dedup.capacity());
        for _ in 0..dedup_count {
            let client_id = get_i64(body, &mut off)?;
            let correlation_id = get_i64(body, &mut off)?;
            let sequence_index = get_i64(body, &mut off)?;
            let log_position = get_i64(body, &mut off)?;
            let response = get_bytes(body, &mut off)?;
            dedup.insert(
                DedupKey::new(client_id, correlation_id),
                DedupEntry {
                    sequence_index,
                    log_position,
                    response,
                },
            );
        }

        let sm_bytes = get_bytes_slice(body, &mut off)?;
        if off != body.len() {
            return Err(SequencerError::Codec(
                "trailing bytes in application snapshot".into(),
            ));
        }

        self.state_machine.restore(sm_bytes)?;
        self.session_last_msg_id = sessions;
        self.dedup = dedup;
        self.last_sequence_index = last_sequence_index;
        self.greatest_committed_message_id = greatest_committed_message_id;
        self.applied_count = applied_count;
        self.counters.sequence_index.set(last_sequence_index);
        self.counters
            .greatest_committed_message_id
            .set(greatest_committed_message_id);
        Ok(())
    }

    /// Attempts to submit a write through a [`SequencerClient`]; passive/canary instances are
    /// forbidden from writing (`08` §11).
    #[allow(clippy::too_many_arguments)]
    pub fn try_write(
        &self,
        client: &mut SequencerClient,
        client_id: i64,
        correlation_id: i64,
        message_id: i64,
        group_id: i64,
        timestamp_ns: i64,
        payload: &[u8],
    ) -> Result<i64> {
        if !self.mode.can_write() {
            return Err(SequencerError::ReadOnlyMode(format!(
                "{:?} instance cannot submit writes",
                self.mode
            )));
        }
        client
            .send_message(
                client_id,
                correlation_id,
                message_id,
                group_id,
                timestamp_ns,
                payload,
            )
            .map_err(|e| SequencerError::Aeron(format!("offer_raw failed: {e:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::InMemorySnapshotStorage;

    #[test]
    fn read_batcher_state_machine_and_app_snapshots() {
        // Stale-generation confirmation must be ignored and matching generation completes tasks.
        let mut batcher = FrontendReadBatcher::new();
        let t0 = batcher.park(1, 100);
        batcher.on_confirmation(-1); // decline -> gen=1
        assert!(!batcher.on_confirmation_for_generation(0, 5));
        assert!(!t0.is_done());
        assert!(batcher.on_confirmation_for_generation(1, 7));
        assert_eq!(t0.result(), Some(7));
        assert_eq!(batcher.drain_servable(6, 6).len(), 1);

        // Custom state machine + duplicate response sets is_duplicate=true + snapshot/restore.
        #[derive(Default)]
        struct SumStateMachine(i64);
        impl SequencerStateMachine for SumStateMachine {
            fn apply(&mut self, entry: &SequenceEntry) -> Vec<u8> {
                self.0 += entry.message_id + 1;
                self.0.to_le_bytes().to_vec()
            }
            fn snapshot(&self) -> Vec<u8> {
                self.0.to_le_bytes().to_vec()
            }
            fn restore(&mut self, data: &[u8]) -> Result<()> {
                let bytes: [u8; 8] = data
                    .try_into()
                    .map_err(|_| SequencerError::Codec("bad sum bytes".into()))?;
                self.0 = i64::from_le_bytes(bytes);
                Ok(())
            }
        }

        let mut app = SequencerApplication::with_state_machine(
            ApplicationMode::ActiveActive,
            8,
            SumStateMachine::default(),
        );
        app.transition_state(ApplicationState::Active).unwrap();
        let e0 = SequenceEntry {
            sequence_index: 0,
            leadership_term_id: 1,
            cluster_session_id: 1,
            client_id: 9,
            correlation_id: 1,
            message_id: 0,
            group_id: 1,
            timestamp: 555,
            payload: vec![],
        };
        let first = app.on_sequence_entry(&e0).unwrap();
        assert!(!first.is_duplicate);
        assert_eq!(first.response_payload, 1i64.to_le_bytes());

        let mut e0_retry = e0.clone();
        e0_retry.cluster_session_id = 99;
        let dup = app.on_sequence_entry(&e0_retry).unwrap();
        assert!(dup.is_duplicate);
        assert_eq!(dup.cluster_session_id, 99);
        assert_eq!(app.counters().interval_total_invocations.get(), 2);
        assert_eq!(app.counters().last_read_timestamp.get(), 555);

        let mut snap_svc = SnapshotService::new(InMemorySnapshotStorage::new());
        let meta = app.take_snapshot(&mut snap_svc, "sum-app", 64, 999).unwrap();
        assert_eq!(
            app.counters().snapshot_activity_state.get(),
            SnapshotActivityState::Idle as i64
        );
        assert_eq!(app.counters().take_snapshot_count.get(), 1);
        assert_eq!(app.counters().snapshot_last_stored_sequence_index.get(), 0);

        let mut restored = SequencerApplication::with_state_machine(
            ApplicationMode::ActiveActive,
            8,
            SumStateMachine::default(),
        );
        let loaded = restored
            .load_latest_snapshot(&mut snap_svc, "sum-app")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.snapshot_id, meta.snapshot_id);
        assert_eq!(restored.state_machine().0, 1);
        assert_eq!(restored.last_sequence_index(), 0);
        assert_eq!(
            restored.counters().snapshot_activity_state.get(),
            SnapshotActivityState::Idle as i64
        );
        assert_eq!(
            restored
                .counters()
                .snapshot_last_loaded_sequence_index
                .get(),
            0
        );
    }
}
