use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use aeron_cluster::codecs::SessionAssembler;
use aeron_cluster::AeronCluster;
use aeron_common::error::OfferError;
use agrona::collections::Prim2ObjectHashMap;

use crate::codecs::{
    LinearizableReadRequest, LinearizableReadResponse, SBE_HEADER_LENGTH, SeqSbeHeader,
    SequenceEntry, SequencerEgressResponse, SequencerIngressMessage, SEQUENCER_SCHEMA_ID,
    StatusCode, TEMPLATE_LINEARIZABLE_READ_RESPONSE, TEMPLATE_SEQUENCER_EGRESS_RESPONSE,
};
use crate::counters::ApplicationCounters;
use crate::dedup::{BoundedDedupCache, DedupEntry, DedupKey};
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
    done: Arc<AtomicBool>,
    sequence_index: Arc<AtomicI64>,
}

impl LinearizableSequenceIndexTask {
    pub fn submit(arrived_ns: i64, generation: u64) -> Self {
        Self {
            arrived_ns,
            generation,
            done: Arc::new(AtomicBool::new(false)),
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
        self.done.load(Ordering::Acquire)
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
        self.sequence_index
            .store(confirmed_or_decline, Ordering::Release);
        self.done.store(true, Ordering::Release);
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
    waiting_confirmation: Vec<ParkedReadSlot>,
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
        task
    }

    /// Applies the sequencer ReadIndex outcome:
    /// - Non-negative `confirmed`: moves parked readers to gated queue with `required = confirmed - 1`.
    /// - Negative (`< 0`): increments `decline_count`, advances generation, and re-parks the batch
    ///   onto the fresh generation so the next confirmation covers all parked readers (`08` §7).
    pub fn on_confirmation(&mut self, confirmed_or_decline: i64) {
        if confirmed_or_decline < 0 {
            self.decline_count += 1;
            self.generation += 1;
            for slot in &mut self.waiting_confirmation {
                slot.generation = self.generation;
                slot.required_index = None;
            }
            return;
        }
        let required = confirmed_or_decline - 1;
        for mut slot in self.waiting_confirmation.drain(..) {
            slot.required_index = Some(required);
            self.gated_slots.push_back(slot);
        }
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
    assembler: SessionAssembler,
    encode_buf: Vec<u8>,
}

impl SequencerClient {
    pub fn new(cluster: AeronCluster) -> Self {
        Self {
            cluster,
            assembler: SessionAssembler::new(),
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

    pub fn poll_responses(&mut self) -> Vec<SequencerClientEvent> {
        let mut out = Vec::new();
        let sub = self.cluster.egress_subscription();
        self.assembler.poll(sub, 32, |data, _| {
            let Ok(hdr) = SeqSbeHeader::decode(data) else {
                return;
            };
            if hdr.schema_id != SEQUENCER_SCHEMA_ID {
                return;
            }
            let body = &data[SBE_HEADER_LENGTH..];
            match hdr.template_id {
                TEMPLATE_SEQUENCER_EGRESS_RESPONSE => {
                    if let Ok(ev) = SequencerEgressResponse::decode_body(body) {
                        out.push(SequencerClientEvent::Egress(ev));
                    }
                }
                TEMPLATE_LINEARIZABLE_READ_RESPONSE => {
                    if let Ok(ev) = LinearizableReadResponse::decode_body(body) {
                        out.push(SequencerClientEvent::LinearizableRead(ev));
                    }
                }
                _ => {}
            }
        });
        out
    }

    pub fn close(mut self) {
        self.cluster.close();
    }
}

/// Deterministic application-side state machine harness supporting Active/Active & Canary modes,
/// gap detection, and deduplicated response application (`08` §§5–6, §11).
pub struct SequencerApplication {
    mode: ApplicationMode,
    state: ApplicationState,
    counters: Arc<ApplicationCounters>,
    session_last_msg_id: Prim2ObjectHashMap<i64, i64>,
    dedup: BoundedDedupCache,
    applied_count: usize,
    last_sequence_index: i64,
    greatest_committed_message_id: i64,
}

impl SequencerApplication {
    pub fn new(mode: ApplicationMode, dedup_capacity: usize) -> Self {
        let counters = Arc::new(ApplicationCounters::new());
        counters.state.set(ApplicationState::Initializing as i64);
        Self {
            mode,
            state: ApplicationState::Initializing,
            counters,
            session_last_msg_id: Prim2ObjectHashMap::new(),
            dedup: BoundedDedupCache::new(dedup_capacity),
            applied_count: 0,
            last_sequence_index: -1,
            greatest_committed_message_id: -1,
        }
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
        let key = DedupKey::new(entry.client_id, entry.correlation_id);
        if let Some(cached) = self.dedup.get(&key) {
            return SequencerEgressResponse::decode(&cached.response);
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
        self.session_last_msg_id
            .put(entry.cluster_session_id, entry.message_id);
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
            response_payload: entry.payload.clone(),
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
