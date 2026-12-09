use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use aeron_common::bitutil::align;
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, AtomicCounter};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::descriptor::{
    compute_position, compute_term_id_from_position, compute_term_offset_from_position,
    index_by_term, position_bits_to_shift,
};
use aeron_common::logbuffer::frame_descriptor::{
    frame_length_ordered, frame_length_volatile, is_padding_frame, BEGIN_FRAG_FLAG, END_FRAG_FLAG,
    PADDING_FRAME_TYPE, UNFRAGMENTED,
};
use aeron_common::logbuffer::header::Header;
use aeron_common::logbuffer::{term_reader, term_rebuilder, LogBuffers};
use aeron_common::protocol::{
    frame_type as packet_frame_type, CURRENT_VERSION, DATA_HEADER_LENGTH, FRAME_ALIGNMENT,
    HDR_TYPE_DATA, HDR_TYPE_NAK, HDR_TYPE_PAD, HDR_TYPE_SM, NAK_HEADER_LENGTH,
    SM_HEADER_LENGTH_WITH_GROUP_TAG,
};
use aeron_driver::congestion_control::{
    CongestionControl, CubicCongestionControl, StaticWindowCongestionControl,
};
use aeron_driver::flow_control::{FlowControl, UnicastFlowControl};
use aeron_driver::loss_detector::{LossDetector, StaticFeedbackDelayGenerator};
use aeron_driver::retransmit_handler::RetransmitHandler;

use crate::clock::SimClock;
use crate::network::{EndpointId, FaultProfile, NetworkStats, SimNetwork, SimTransport};

pub const SENDER_ENDPOINT: EndpointId = EndpointId(1);
pub const RECEIVER_ENDPOINT: EndpointId = EndpointId(2);

/// Configuration for a single-threaded deterministic [`SimulatedStream`].
#[derive(Debug, Clone)]
pub struct SimStreamConfig {
    pub seed: u64,
    pub session_id: i32,
    pub stream_id: i32,
    pub initial_term_id: i32,
    pub term_length: usize,
    pub mtu_length: usize,
    pub receiver_window: usize,
    pub use_cubic: bool,
    pub fault_profile: FaultProfile,
}

impl Default for SimStreamConfig {
    fn default() -> Self {
        Self {
            seed: 1,
            session_id: 1001,
            stream_id: 2002,
            initial_term_id: 1,
            term_length: 64 * 1024,
            mtu_length: 1408,
            receiver_window: 32 * 1024,
            use_cubic: true,
            fault_profile: FaultProfile::default(),
        }
    }
}

/// Summary trace useful for asserting identical determinism across two runs with the same seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTrace {
    pub now_ns: i64,
    pub sender_append_pos: i64,
    pub sender_position: i64,
    pub sender_limit: i64,
    pub hwm_position: i64,
    pub rebuild_position: i64,
    pub sub_position: i64,
    pub naks_sent: u64,
    pub retransmits: u64,
    pub status_messages: u64,
    pub net_stats: NetworkStats,
}

struct SenderState {
    log: LogBuffers,
    append_pos: i64,
    sender_position: i64,
    sender_limit: i64,
    flow_control: UnicastFlowControl,
    retransmit_handler: RetransmitHandler,
    _overflow_buf: Arc<AlignedBuffer>,
    last_tx_ns: i64,
    retransmits: u64,
}

struct ReceiverState {
    log: LogBuffers,
    hwm_position: i64,
    rebuild_position: i64,
    sub_position: i64,
    _sub_pos_buf: Arc<AlignedBuffer>,
    sub_pos_counter: AtomicCounter,
    loss_detector: LossDetector,
    congestion_control: Box<dyn CongestionControl>,
    receiver_window: usize,
    paused: bool,
    last_sm_ns: i64,
    last_sm_position: i64,
    naks_sent: u64,
    status_messages: u64,
    frag_buf: Vec<u8>,
    frag_active: bool,
    pending_messages: Vec<Vec<u8>>,
    header: Header,
}

/// Single-threaded deterministic simulator wiring real `aeron-common` 3-term log buffers and
/// `aeron-driver` flow control, congestion control, loss detection, and retransmission handlers
/// over a deterministic [`SimNetwork`] and [`SimClock`].
pub struct SimulatedStream {
    cfg: SimStreamConfig,
    bits_to_shift: usize,
    term_mask: usize,
    max_payload_len: usize,
    clock: SimClock,
    network: SimNetwork,
    sender: SenderState,
    receiver: ReceiverState,
    dummy_addr: SocketAddr,
}

impl SimulatedStream {
    pub fn new(cfg: SimStreamConfig) -> aeron_common::error::Result<Self> {
        let term_length = cfg.term_length;
        let bits_to_shift = position_bits_to_shift(term_length);
        let term_mask = term_length - 1;
        let max_payload_len =
            (cfg.mtu_length.saturating_sub(DATA_HEADER_LENGTH)) & !(FRAME_ALIGNMENT - 1);
        assert!(max_payload_len > 0, "mtu_length too small for payload");

        let sender_log = LogBuffers::from_in_memory(term_length)?;
        let receiver_log = LogBuffers::from_in_memory(term_length)?;

        let overflow_buf = Arc::new(AlignedBuffer::with_capacity(256));
        // SAFETY: `overflow_buf` is stored in `SenderState._overflow_buf` for the lifetime of `overflow_counter`.
        let overflow_counter = AtomicCounter::new(unsafe { overflow_buf.as_atomic_buffer() }, 0)?;
        let sub_pos_buf = Arc::new(AlignedBuffer::with_capacity(256));
        // SAFETY: `sub_pos_buf` is stored in `ReceiverState._sub_pos_buf` for the lifetime of `sub_pos_counter`.
        let sub_pos_counter = AtomicCounter::new(unsafe { sub_pos_buf.as_atomic_buffer() }, 0)?;

        let mut flow_control = UnicastFlowControl::new();
        flow_control.initialize(cfg.initial_term_id, term_length, bits_to_shift);

        let congestion_control: Box<dyn CongestionControl> = if cfg.use_cubic {
            Box::new(CubicCongestionControl::new(
                term_length,
                cfg.mtu_length,
                cfg.receiver_window,
            ))
        } else {
            Box::new(StaticWindowCongestionControl::new(
                term_length,
                cfg.receiver_window,
            ))
        };
        let initial_win = congestion_control.initial_window_length();

        let retransmit_handler = RetransmitHandler::new(0, 10_000, 1024, overflow_counter);
        let loss_detector = LossDetector::new(Box::new(StaticFeedbackDelayGenerator::new(0, 5_000)));

        Ok(Self {
            bits_to_shift,
            term_mask,
            max_payload_len,
            clock: SimClock::new(1_000_000_000),
            network: SimNetwork::new(cfg.seed, cfg.fault_profile),
            sender: SenderState {
                log: sender_log,
                append_pos: 0,
                sender_position: 0,
                sender_limit: initial_win as i64,
                flow_control,
                retransmit_handler,
                _overflow_buf: overflow_buf,
                last_tx_ns: 0,
                retransmits: 0,
            },
            receiver: ReceiverState {
                log: receiver_log,
                hwm_position: 0,
                rebuild_position: 0,
                sub_position: 0,
                _sub_pos_buf: sub_pos_buf,
                sub_pos_counter,
                loss_detector,
                congestion_control,
                receiver_window: initial_win,
                paused: false,
                last_sm_ns: 0,
                last_sm_position: 0,
                naks_sent: 0,
                status_messages: 0,
                frag_buf: Vec::new(),
                frag_active: false,
                pending_messages: Vec::new(),
                header: Header::new(cfg.initial_term_id, term_length),
            },
            dummy_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
            cfg,
        })
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    pub fn network_mut(&mut self) -> &mut SimNetwork {
        &mut self.network
    }

    pub fn pause_subscriber(&mut self, paused: bool) {
        self.receiver.paused = paused;
    }

    pub fn partition_data(&mut self, blocked: bool) {
        if blocked {
            self.network.partition(SENDER_ENDPOINT, RECEIVER_ENDPOINT);
        } else {
            self.network.heal(SENDER_ENDPOINT, RECEIVER_ENDPOINT);
        }
    }

    pub fn partition_control(&mut self, blocked: bool) {
        if blocked {
            self.network.partition(RECEIVER_ENDPOINT, SENDER_ENDPOINT);
        } else {
            self.network.heal(RECEIVER_ENDPOINT, SENDER_ENDPOINT);
        }
    }

    pub fn check_liveness_timeout(&self, last_heartbeat_ns: i64, timeout_ns: i64) -> bool {
        self.clock.nano_time().saturating_sub(last_heartbeat_ns) > timeout_ns
    }

    pub fn trace(&self) -> StreamTrace {
        StreamTrace {
            now_ns: self.clock.nano_time(),
            sender_append_pos: self.sender.append_pos,
            sender_position: self.sender.sender_position,
            sender_limit: self.sender.sender_limit,
            hwm_position: self.receiver.hwm_position,
            rebuild_position: self.receiver.rebuild_position,
            sub_position: self.receiver.sub_position,
            naks_sent: self.receiver.naks_sent,
            retransmits: self.sender.retransmits,
            status_messages: self.receiver.status_messages,
            net_stats: self.network.stats,
        }
    }

    /// Offers a message into the sender's 3-term ring buffer, respecting `sender_limit` and
    /// 3-term active window retention before returning [`OfferError::BackPressured`].
    pub fn offer(&mut self, payload: &[u8]) -> std::result::Result<i64, OfferError> {
        let term_len = self.cfg.term_length;
        let max_ring_bytes = (term_len * 2) as i64;
        let mut cursor = 0usize;
        let frag_count = if payload.is_empty() {
            1
        } else {
            payload.len().div_ceil(self.max_payload_len)
        };

        let mut total_bytes = 0usize;
        let mut rem_payload = payload.len();
        for _ in 0..frag_count {
            let chunk = rem_payload.min(self.max_payload_len);
            rem_payload -= chunk;
            total_bytes = total_bytes
                .checked_add(align(DATA_HEADER_LENGTH + chunk, FRAME_ALIGNMENT))
                .ok_or(OfferError::MaxPositionExceeded)?;
        }
        if total_bytes > term_len {
            return Err(OfferError::MaxPositionExceeded);
        }

        let start_off =
            compute_term_offset_from_position(self.sender.append_pos, self.bits_to_shift) as usize;
        let pad_len = if start_off + total_bytes > term_len {
            term_len - start_off
        } else {
            0
        };
        let first_chunk = payload.len().min(self.max_payload_len);
        let first_aligned = align(DATA_HEADER_LENGTH + first_chunk, FRAME_ALIGNMENT);
        let sim_pos = self.sender.append_pos + (pad_len + total_bytes) as i64;
        let first_end = self.sender.append_pos + (pad_len + first_aligned) as i64;
        if first_end > self.sender.sender_limit
            || sim_pos - self.receiver.sub_position >= max_ring_bytes
        {
            if pad_len > 0
                && first_end > self.sender.sender_limit
                && self.sender.append_pos + (pad_len as i64) - self.receiver.sub_position
                    < max_ring_bytes
            {
                self.write_padding_frame(start_off, pad_len);
                return Err(OfferError::AdminAction);
            }
            return Err(OfferError::BackPressured);
        }

        if pad_len > 0 {
            self.write_padding_frame(start_off, pad_len);
        }

        for frag_idx in 0..frag_count {
            let chunk_len = if payload.is_empty() {
                0
            } else {
                (payload.len() - cursor).min(self.max_payload_len)
            };
            let frame_len = DATA_HEADER_LENGTH + chunk_len;
            let aligned = align(frame_len, FRAME_ALIGNMENT);
            let off = compute_term_offset_from_position(self.sender.append_pos, self.bits_to_shift)
                as usize;
            let tid = compute_term_id_from_position(
                self.sender.append_pos,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let part = index_by_term(self.cfg.initial_term_id, tid);
            let term_buf = self.sender.log.term_buffers()[part];

            let flags = if frag_count == 1 {
                UNFRAGMENTED
            } else if frag_idx == 0 {
                BEGIN_FRAG_FLAG
            } else if frag_idx + 1 == frag_count {
                END_FRAG_FLAG
            } else {
                0
            };

            Self::write_frame_to_term(
                term_buf,
                off,
                frame_len as i32,
                flags,
                HDR_TYPE_DATA,
                self.cfg.session_id,
                self.cfg.stream_id,
                tid,
                &payload[cursor..cursor + chunk_len],
            );
            cursor += chunk_len;
            self.sender.append_pos += aligned as i64;
        }
        if compute_term_offset_from_position(self.sender.append_pos, self.bits_to_shift) == 0 {
            self.zero_sender_term_at_append();
        }
        Ok(self.sender.append_pos)
    }

    fn zero_sender_term_at_append(&mut self) {
        let new_tid = compute_term_id_from_position(
            self.sender.append_pos,
            self.bits_to_shift,
            self.cfg.initial_term_id,
        );
        let new_part = index_by_term(self.cfg.initial_term_id, new_tid);
        self.sender.log.term_buffers()[new_part].set_memory_relaxed(0, self.cfg.term_length, 0);
    }

    fn write_padding_frame(&mut self, start_off: usize, pad_len: usize) {
        let tid = compute_term_id_from_position(
            self.sender.append_pos,
            self.bits_to_shift,
            self.cfg.initial_term_id,
        );
        let part = index_by_term(self.cfg.initial_term_id, tid);
        let term_buf = self.sender.log.term_buffers()[part];
        Self::write_frame_to_term(
            term_buf,
            start_off,
            pad_len as i32,
            UNFRAGMENTED,
            PADDING_FRAME_TYPE,
            self.cfg.session_id,
            self.cfg.stream_id,
            tid,
            &[],
        );
        self.sender.append_pos += pad_len as i64;
        self.zero_sender_term_at_append();
    }

    #[allow(clippy::too_many_arguments)]
    fn write_frame_to_term(
        term_buf: AtomicBuffer,
        offset: usize,
        frame_len: i32,
        flags: u8,
        hdr_type: i16,
        session_id: i32,
        stream_id: i32,
        term_id: i32,
        payload: &[u8],
    ) {
        let hdr = aeron_common::protocol::DataHeader {
            frame_length: -frame_len,
            version: CURRENT_VERSION,
            flags,
            header_type: hdr_type,
            term_offset: offset as i32,
            session_id,
            stream_id,
            term_id,
            reserved_value: 0,
        };
        hdr.encode(term_buf, offset);
        if !payload.is_empty() {
            term_buf.put_bytes(offset + DATA_HEADER_LENGTH, payload);
        }
        frame_length_ordered(term_buf, offset, frame_len);
    }

    /// Advances virtual time by `advance_ns` and drives Sender TX, network delivery,
    /// Receiver term rebuild + LossDetector/NAK + CongestionControl/SM, RetransmitHandler,
    /// and subscriber polling.
    pub fn step(&mut self, advance_ns: i64) {
        let now_ns = self.clock.advance_ns(advance_ns);
        self.sender_transmit(now_ns);

        // Retransmit timeouts
        let mut resends = Vec::new();
        self.sender
            .retransmit_handler
            .process_timeouts(now_ns, |tid, toff, len| resends.push((tid, toff, len)));
        for (tid, toff, len) in resends {
            self.resend_range(tid, toff, len, now_ns);
        }

        // Network delivery
        let delivered = self.network.poll_deliver(now_ns);
        for pkt in delivered {
            if pkt.dst == RECEIVER_ENDPOINT {
                self.on_receiver_packet(&pkt.payload, now_ns);
            } else if pkt.dst == SENDER_ENDPOINT {
                self.on_sender_control_packet(&pkt.payload, now_ns);
            }
        }

        // Receiver advance + loss scan + status messages
        self.receiver_process(now_ns);
        self.drain_receiver_to_pending();
    }

    /// Polls reassembled messages ordered from the subscriber. Returns `Vec::new()` while paused.
    pub fn poll_subscriber(&mut self, limit: usize) -> Vec<Vec<u8>> {
        if self.receiver.paused || limit == 0 {
            return Vec::new();
        }
        let n = limit.min(self.receiver.pending_messages.len());
        self.receiver.pending_messages.drain(..n).collect()
    }

    pub fn pending_count(&self) -> usize {
        self.receiver.pending_messages.len()
    }

    fn sender_transmit(&mut self, now_ns: i64) {
        let term_len = self.cfg.term_length;
        let mut sent_any = false;
        while self.sender.sender_position < self.sender.append_pos {
            let tid = compute_term_id_from_position(
                self.sender.sender_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let off = compute_term_offset_from_position(self.sender.sender_position, self.bits_to_shift)
                as usize;
            let part = index_by_term(self.cfg.initial_term_id, tid);
            let term_buf = self.sender.log.term_buffers()[part];
            let flen = frame_length_volatile(term_buf, off);
            if flen <= 0 {
                break;
            }
            let aligned = align(flen as usize, FRAME_ALIGNMENT);
            if self.sender.sender_position + (aligned as i64) > self.sender.sender_limit
                && !is_padding_frame(term_buf, off)
            {
                break;
            }

            let pkt_len = if is_padding_frame(term_buf, off) {
                DATA_HEADER_LENGTH
            } else {
                aligned
            };
            let mut pkt = vec![0u8; pkt_len];
            term_buf.get_bytes(off, &mut pkt);
            self.network
                .send(SENDER_ENDPOINT, RECEIVER_ENDPOINT, pkt, now_ns);
            self.sender.sender_position += aligned as i64;
            self.sender.last_tx_ns = now_ns;
            sent_any = true;
        }

        // Emit tail heartbeat if caught up so dropped tail packets trigger LossDetector -> NAK.
        if !sent_any
            && self.sender.sender_position > 0
            && now_ns.saturating_sub(self.sender.last_tx_ns) >= 5_000
        {
            let tid = compute_term_id_from_position(
                self.sender.sender_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let off = compute_term_offset_from_position(self.sender.sender_position, self.bits_to_shift);
            let mut hb = vec![0u8; DATA_HEADER_LENGTH];
            // SAFETY: `ab` wraps `hb` for exclusive header encoding and does not outlive `hb`.
            let ab = unsafe { AtomicBuffer::from_mut_slice(&mut hb) };
            aeron_common::protocol::DataHeader {
                frame_length: 0,
                version: CURRENT_VERSION,
                flags: 0,
                header_type: HDR_TYPE_DATA,
                term_offset: off,
                session_id: self.cfg.session_id,
                stream_id: self.cfg.stream_id,
                term_id: tid,
                reserved_value: 0,
            }
            .encode(ab, 0);
            self.network
                .send(SENDER_ENDPOINT, RECEIVER_ENDPOINT, hb, now_ns);
            self.sender.last_tx_ns = now_ns;
        }
        let _ = term_len;
    }

    fn resend_range(
        &mut self,
        tid: i32,
        start_offset: usize,
        length: usize,
        now_ns: i64,
    ) {
        let part = index_by_term(self.cfg.initial_term_id, tid);
        let term_buf = self.sender.log.term_buffers()[part];
        let mut off = start_offset;
        let active_tid = compute_term_id_from_position(
            self.sender.append_pos,
            self.bits_to_shift,
            self.cfg.initial_term_id,
        );
        if (active_tid.wrapping_sub(tid) as u32) > 2 {
            return;
        }
        let term_cap = if tid == active_tid {
            compute_term_offset_from_position(self.sender.append_pos, self.bits_to_shift) as usize
        } else {
            self.cfg.term_length
        };
        let end = start_offset.saturating_add(length).min(term_cap);
        while off < end {
            let flen = frame_length_volatile(term_buf, off);
            if flen <= 0 {
                break;
            }
            let aligned = align(flen as usize, FRAME_ALIGNMENT);
            let pkt_len = if is_padding_frame(term_buf, off) {
                DATA_HEADER_LENGTH
            } else {
                aligned
            };
            let mut pkt = vec![0u8; pkt_len];
            term_buf.get_bytes(off, &mut pkt);
            self.network
                .send(SENDER_ENDPOINT, RECEIVER_ENDPOINT, pkt, now_ns);
            self.sender.retransmits += 1;
            off += aligned;
        }
    }

    fn on_sender_control_packet(&mut self, pkt: &[u8], now_ns: i64) {
        if pkt.len() < 8 {
            return;
        }
        // SAFETY: Read-only view over `pkt`; bounded to this function scope.
        let ab = unsafe { AtomicBuffer::from_slice(pkt) };
        match packet_frame_type(ab, 0) {
            HDR_TYPE_SM => {
                if let Some(sm) = aeron_common::protocol::StatusMessageFrame::decode(pkt) {
                    self.sender.sender_limit = self.sender.flow_control.on_status_message(
                        sm.consumption_term_id,
                        sm.consumption_term_offset,
                        sm.receiver_window,
                        sm.receiver_id,
                        sm.group_tag,
                        self.dummy_addr,
                        self.sender.sender_limit,
                        self.sender.sender_position,
                        now_ns,
                    );
                }
            }
            HDR_TYPE_NAK => {
                if let Some(nak) = aeron_common::protocol::NakFrame::decode(pkt) {
                    let mut immediate = Vec::new();
                    self.sender.retransmit_handler.on_nak(
                        nak.term_id,
                        nak.term_offset.max(0) as usize,
                        nak.length.max(0) as usize,
                        self.cfg.term_length,
                        now_ns,
                        |tid, toff, len| immediate.push((tid, toff, len)),
                    );
                    for (tid, toff, len) in immediate {
                        self.resend_range(tid, toff, len, now_ns);
                    }
                }
            }
            _ => {}
        }
    }

    fn on_receiver_packet(&mut self, pkt: &[u8], _now_ns: i64) {
        if !aeron_common::protocol::is_frame_valid(pkt) {
            return;
        }
        // SAFETY: Read-only view over `pkt`; bounded to this function scope.
        let ab = unsafe { AtomicBuffer::from_slice(pkt) };
        let htype = packet_frame_type(ab, 0);
        if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
            return;
        }
        let hdr = aeron_common::protocol::DataHeader::decode(ab, 0);
        if hdr.session_id != self.cfg.session_id || hdr.stream_id != self.cfg.stream_id {
            return;
        }
        let pkt_pos = compute_position(
            hdr.term_id,
            hdr.term_offset,
            self.bits_to_shift,
            self.cfg.initial_term_id,
        );
        if hdr.frame_length == 0 {
            self.receiver.hwm_position = self.receiver.hwm_position.max(pkt_pos);
            return;
        }
        let aligned = align(hdr.frame_length.max(0) as usize, FRAME_ALIGNMENT);
        let pkt_end = pkt_pos.saturating_add(aligned as i64);
        if pkt_pos < self.receiver.sub_position
            || pkt_end
                > self
                    .receiver
                    .sub_position
                    .saturating_add((self.cfg.term_length * 2) as i64)
        {
            return;
        }
        let part = index_by_term(self.cfg.initial_term_id, hdr.term_id);
        let term_buf = self.receiver.log.term_buffers()[part];
        term_rebuilder::insert(term_buf, hdr.term_offset.max(0) as usize, ab, pkt.len());
        self.receiver.hwm_position = self.receiver.hwm_position.max(pkt_end);
    }

    fn receiver_process(&mut self, now_ns: i64) {
        let start_rebuild = self.receiver.rebuild_position;
        let term_len = self.cfg.term_length;

        // Advance rebuild_position across contiguous frames
        while self.receiver.rebuild_position < self.receiver.hwm_position {
            let tid = compute_term_id_from_position(
                self.receiver.rebuild_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let off = compute_term_offset_from_position(
                self.receiver.rebuild_position,
                self.bits_to_shift,
            ) as usize;
            let part = index_by_term(self.cfg.initial_term_id, tid);
            let term_buf = self.receiver.log.term_buffers()[part];
            let flen = frame_length_volatile(term_buf, off);
            if flen <= 0 {
                break;
            }
            let aligned = align(flen as usize, FRAME_ALIGNMENT);
            if off + aligned > term_len {
                break;
            }
            self.receiver.rebuild_position += aligned as i64;
        }

        let loss_occurred = self.receiver.rebuild_position < self.receiver.hwm_position;
        let mut new_naks = 0u64;
        if loss_occurred {
            let tid = compute_term_id_from_position(
                self.receiver.rebuild_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let part = index_by_term(self.cfg.initial_term_id, tid);
            let term_buf = self.receiver.log.term_buffers()[part];
            let mut naks = Vec::new();
            self.receiver.loss_detector.scan(
                term_buf,
                self.receiver.rebuild_position,
                self.receiver.hwm_position,
                now_ns,
                self.term_mask,
                self.bits_to_shift,
                self.cfg.initial_term_id,
                |gap_tid, gap_off, gap_len| naks.push((gap_tid, gap_off, gap_len)),
            );
            for (gap_tid, gap_off, gap_len) in naks {
                let mut pkt = vec![0u8; NAK_HEADER_LENGTH];
                let nak = aeron_common::protocol::NakFrame {
                    session_id: self.cfg.session_id,
                    stream_id: self.cfg.stream_id,
                    term_id: gap_tid,
                    term_offset: gap_off,
                    length: gap_len,
                };
                let arr: &mut [u8; NAK_HEADER_LENGTH] = pkt.as_mut_slice().try_into().unwrap();
                nak.encode(arr);
                self.network
                    .send(RECEIVER_ENDPOINT, SENDER_ENDPOINT, pkt, now_ns);
                self.receiver.naks_sent += 1;
                new_naks += 1;
            }
        }

        let cc_out = self.receiver.congestion_control.on_track_rebuild(
            now_ns,
            self.receiver.sub_position,
            self.receiver.last_sm_position,
            self.receiver.hwm_position,
            start_rebuild,
            self.receiver.rebuild_position,
            new_naks > 0,
        );
        self.receiver.receiver_window = cc_out.receiver_window_length;

        let consumed_delta = self
            .receiver
            .sub_position
            .saturating_sub(self.receiver.last_sm_position);
        let interval_due = now_ns.saturating_sub(self.receiver.last_sm_ns) >= 2_000;
        if cc_out.force_status_message
            || consumed_delta >= (self.receiver.receiver_window as i64 / 4).max(1)
            || interval_due
        {
            let sub_tid = compute_term_id_from_position(
                self.receiver.sub_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let sub_off =
                compute_term_offset_from_position(self.receiver.sub_position, self.bits_to_shift);
            let mut pkt = vec![0u8; SM_HEADER_LENGTH_WITH_GROUP_TAG];
            let sm = aeron_common::protocol::StatusMessageFrame {
                flags: 0,
                session_id: self.cfg.session_id,
                stream_id: self.cfg.stream_id,
                consumption_term_id: sub_tid,
                consumption_term_offset: sub_off,
                receiver_window: self.receiver.receiver_window as i32,
                receiver_id: 1,
                group_tag: None,
            };
            let len = sm.encode(&mut pkt);
            pkt.truncate(len);
            self.network
                .send(RECEIVER_ENDPOINT, SENDER_ENDPOINT, pkt, now_ns);
            self.receiver.last_sm_ns = now_ns;
            self.receiver.last_sm_position = self.receiver.sub_position;
            self.receiver.status_messages += 1;
        }
    }

    fn drain_receiver_to_pending(&mut self) {
        if self.receiver.paused {
            return;
        }
        let term_len = self.cfg.term_length;
        while self.receiver.sub_position < self.receiver.rebuild_position {
            let old_tid = compute_term_id_from_position(
                self.receiver.sub_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let sub_off = compute_term_offset_from_position(
                self.receiver.sub_position,
                self.bits_to_shift,
            ) as usize;
            let rebuild_tid = compute_term_id_from_position(
                self.receiver.rebuild_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            let limit_off = if rebuild_tid != old_tid {
                term_len
            } else {
                compute_term_offset_from_position(
                    self.receiver.rebuild_position,
                    self.bits_to_shift,
                ) as usize
            };
            if sub_off >= limit_off {
                break;
            }
            let part = index_by_term(self.cfg.initial_term_id, old_tid);
            let term_buf = self.receiver.log.term_buffers()[part];

            self.receiver.header.set_initial_term_id(self.cfg.initial_term_id);
            self.receiver
                .sub_pos_counter
                .set_ordered(self.receiver.sub_position);

            let frag_buf = &mut self.receiver.frag_buf;
            let frag_active = &mut self.receiver.frag_active;
            let pending = &mut self.receiver.pending_messages;
            let _read = term_reader::read_bounded(
                term_buf,
                sub_off,
                limit_off,
                64,
                &mut self.receiver.header,
                |data, hdr| {
                    let flags = hdr.flags();
                    if (flags & UNFRAGMENTED) == UNFRAGMENTED {
                        *frag_active = false;
                        frag_buf.clear();
                        pending.push(data.to_vec());
                    } else if (flags & BEGIN_FRAG_FLAG) != 0 {
                        frag_buf.clear();
                        frag_buf.extend_from_slice(data);
                        *frag_active = true;
                    } else if *frag_active {
                        frag_buf.extend_from_slice(data);
                        if (flags & END_FRAG_FLAG) != 0 {
                            pending.push(std::mem::take(frag_buf));
                            *frag_active = false;
                        }
                    }
                },
                self.receiver.sub_position,
                &self.receiver.sub_pos_counter,
            );
            let new_pos = self.receiver.sub_pos_counter.get();
            if new_pos == self.receiver.sub_position {
                break;
            }
            self.receiver.sub_position = new_pos;
            let new_tid = compute_term_id_from_position(
                self.receiver.sub_position,
                self.bits_to_shift,
                self.cfg.initial_term_id,
            );
            if new_tid != old_tid {
                // Zero retired term partition before wraparound.
                term_buf.set_memory_relaxed(0, term_len, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_term_boundary_offer_zeroes_next_sender_partition() {
        let mut sim = SimulatedStream::new(SimStreamConfig {
            term_length: 64 * 1024,
            mtu_length: 1408,
            receiver_window: 64 * 1024,
            ..Default::default()
        })
        .unwrap();
        let next_part = index_by_term(sim.cfg.initial_term_id, sim.cfg.initial_term_id + 1);
        sim.sender.log.term_buffers()[next_part].put_int_ordered(0, 12345);

        let chunk_payload = 1024 - DATA_HEADER_LENGTH;
        let payload = vec![0x7Au8; chunk_payload];
        for i in 0..64 {
            let pos = sim.offer(&payload).unwrap();
            if i < 63 {
                assert_ne!(pos, 64 * 1024);
            } else {
                assert_eq!(pos, 64 * 1024);
            }
            sim.step(1_000);
            let _ = sim.poll_subscriber(64);
        }
        assert_eq!(sim.sender.log.term_buffers()[next_part].get_int_volatile(0), 0);
    }
}
