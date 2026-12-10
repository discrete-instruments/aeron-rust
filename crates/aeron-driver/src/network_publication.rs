use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aeron_common::logbuffer::frame_descriptor::is_frame_aligned;

use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_HEARTBEATS_SENT, SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED,
    SYSTEM_COUNTER_ID_RETRANSMITS_SENT, SYSTEM_COUNTER_ID_RETRANSMITTED_BYTES,
    SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS, SYSTEM_COUNTER_ID_STATUS_MESSAGES_RECEIVED,
    SYSTEM_COUNTER_ID_STATUS_MESSAGES_REJECTED, SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS,
};
use aeron_common::logbuffer::descriptor::{
    active_term_count, compute_position, compute_term_id_from_position,
    compute_term_offset_from_position, end_of_stream_position, index_by_position,
    index_by_term_count, initialise_tail_counters, is_publication_revoked, metadata_init,
    position_bits_to_shift, raw_tail_volatile, set_end_of_stream_position, set_is_connected,
    set_is_publication_revoked, term_id, term_offset, LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION,
};
use aeron_common::logbuffer::term_scanner::scan_for_availability;
use aeron_common::logbuffer::term_unblocker::unblock_log_buffer;
use aeron_common::protocol::{
    CURRENT_VERSION, DATA_EOS_FLAG, DATA_HEADER_LENGTH, DATA_REVOKED_FLAG, DATA_UNFRAGMENTED,
    DataHeader, HDR_TYPE_DATA, NakFrame, RttMeasurementFrame, SetupFrame, SETUP_HEADER_LENGTH,
    SM_EOS_FLAG, SM_SEND_SETUP_FLAG, StatusMessageFrame,
};

use crate::context::{
    Context, PUBLICATION_HEARTBEAT_TIMEOUT_NS, PUBLICATION_SETUP_TIMEOUT_NS,
};
use crate::flow_control::FlowControl;
use crate::ipc_publication::SubscriberPosition;
use crate::raw_log::{clean_log_buffer, MappedRawLog};
use crate::retransmit_handler::RetransmitHandler;
use crate::system_counters::SystemCounters;
use crate::transport::SendChannelEndpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPublicationState {
    Active,
    Drain,
    Linger,
    Done,
}

pub struct NetworkPublicationShared {
    pub registration_id: i64,
    pub channel: String,
    pub tag: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub initial_term_id: i32,
    pub starting_term_id: i32,
    pub starting_term_offset: i32,
    pub term_buffer_length: usize,
    pub mtu_length: usize,
    pub position_bits_to_shift: usize,
    pub term_window_length: usize,
    pub is_exclusive: bool,
    pub spies_simulate_connection: bool,
    pub signal_eos: bool,
    pub raw_log: MappedRawLog,
    pub pub_pos: AtomicCounter,
    pub pub_limit: AtomicCounter,
    pub snd_pos: AtomicCounter,
    pub snd_limit: AtomicCounter,
    pub snd_bpe: AtomicCounter,
    pub snd_naks_received: AtomicCounter,
    pub is_connected: AtomicBool,
    pub has_received_sm: AtomicBool,
    pub is_end_of_stream: AtomicBool,
    pub is_revoked: AtomicBool,
    pub has_spies: AtomicBool,
    pub sender_release_triggered: AtomicBool,
    pub sender_finished: AtomicBool,
}

impl NetworkPublicationShared {
    #[inline]
    pub fn producer_position(&self) -> i64 {
        let meta = self.raw_log.meta_data();
        let active_count = active_term_count(meta);
        let idx = index_by_term_count(active_count);
        let raw_tail = raw_tail_volatile(meta, idx);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, self.term_buffer_length as i32);
        compute_position(tid, toff, self.position_bits_to_shift, self.initial_term_id)
    }

    pub fn update_connected_status(&self) {
        let has_spies = self.spies_simulate_connection && self.has_spies.load(Ordering::Acquire);
        let connected = self.has_received_sm.load(Ordering::Acquire) || has_spies;
        self.is_connected.store(connected, Ordering::Release);
        set_is_connected(self.raw_log.meta_data(), connected);
    }
}

pub struct NetworkPublicationParams {
    pub term_length: usize,
    pub mtu_length: usize,
    pub publication_window_length: usize,
    pub linger_timeout_ns: u64,
    pub untethered_window_limit_timeout_ns: u64,
    pub untethered_linger_timeout_ns: i64,
    pub untethered_resting_timeout_ns: u64,
    pub max_resend: usize,
    pub entity_tag: i64,
    pub response_correlation_id: i64,
    pub is_sparse: bool,
    pub signal_eos: bool,
    pub spies_simulate_connection: bool,
    pub is_response: bool,
    pub has_position: bool,
    pub initial_term_id: i32,
    pub term_id: i32,
    pub term_offset: i32,
}

/// Sender-thread owned state for a network publication.
pub struct NetworkPublicationSender {
    pub shared: Arc<NetworkPublicationShared>,
    pub endpoint: Arc<SendChannelEndpoint>,
    flow_control: Box<dyn FlowControl>,
    retransmit_handler: RetransmitHandler,
    send_buf: Vec<u8>,
    last_sender_position: i64,
    time_of_last_data_or_heartbeat_ns: i64,
    time_of_last_setup_ns: i64,
    time_of_last_sm_ns: i64,
    publication_connection_timeout_ns: i64,
    setup_requested: bool,
    is_draining: bool,
    final_hb_sent: bool,
    heartbeats_sent: AtomicCounter,
    retransmits_sent: AtomicCounter,
    retransmitted_bytes: AtomicCounter,
    sender_flow_control_limits: AtomicCounter,
    status_messages_received: AtomicCounter,
    status_messages_rejected: AtomicCounter,
}

impl NetworkPublicationSender {
    pub fn new(
        shared: Arc<NetworkPublicationShared>,
        endpoint: Arc<SendChannelEndpoint>,
        mut flow_control: Box<dyn FlowControl>,
        max_resend: usize,
        ctx: &Context,
        system_counters: &SystemCounters,
        now_ns: i64,
    ) -> Self {
        flow_control.initialize(
            shared.initial_term_id,
            shared.term_buffer_length,
            shared.position_bits_to_shift,
        );
        let retransmit_handler = RetransmitHandler::new(
            ctx.retransmit_unicast_delay_ns(),
            ctx.retransmit_unicast_linger_ns(),
            max_resend,
            system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_RETRANSMIT_OVERFLOW),
        );
        let init_pos = shared.snd_pos.get();
        let buf_len = shared.mtu_length.max(SETUP_HEADER_LENGTH).max(64);
        Self {
            shared,
            endpoint,
            flow_control,
            retransmit_handler,
            send_buf: vec![0u8; buf_len],
            last_sender_position: init_pos,
            time_of_last_data_or_heartbeat_ns: now_ns - PUBLICATION_HEARTBEAT_TIMEOUT_NS as i64 - 1,
            time_of_last_setup_ns: now_ns - PUBLICATION_SETUP_TIMEOUT_NS as i64 - 1,
            time_of_last_sm_ns: now_ns,
            publication_connection_timeout_ns: ctx.publication_connection_timeout_ns() as i64,
            setup_requested: false,
            is_draining: false,
            final_hb_sent: false,
            heartbeats_sent: system_counters.get(SYSTEM_COUNTER_ID_HEARTBEATS_SENT),
            retransmits_sent: system_counters.get(SYSTEM_COUNTER_ID_RETRANSMITS_SENT),
            retransmitted_bytes: system_counters.get(SYSTEM_COUNTER_ID_RETRANSMITTED_BYTES),
            sender_flow_control_limits: system_counters
                .get(SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS),
            status_messages_received: system_counters
                .get(SYSTEM_COUNTER_ID_STATUS_MESSAGES_RECEIVED),
            status_messages_rejected: system_counters
                .get(SYSTEM_COUNTER_ID_STATUS_MESSAGES_REJECTED),
        }
    }

    pub fn on_status_message(&mut self, sm: &StatusMessageFrame, src_addr: SocketAddr, now_ns: i64) {
        self.status_messages_received.increment();
        if (sm.flags & SM_SEND_SETUP_FLAG) != 0 {
            self.endpoint.on_dynamic_receiver(src_addr, now_ns);
            self.setup_requested = true;
            return;
        }
        if !self.flow_control.accepts_status_message(sm.group_tag) {
            self.status_messages_rejected.increment();
            return;
        }

        let term_len = self.shared.term_buffer_length;
        let sender_pos = self.shared.snd_pos.get();
        if sm.consumption_term_offset < 0
            || (sm.consumption_term_offset as usize) > term_len
            || sm.receiver_window < 0
        {
            self.status_messages_rejected.increment();
            return;
        }
        let sm_pos = compute_position(
            sm.consumption_term_id,
            sm.consumption_term_offset,
            self.shared.position_bits_to_shift,
            self.shared.initial_term_id,
        );
        let half_term = (term_len / 2) as i64;
        if sm_pos < sender_pos.saturating_sub(half_term)
            || sm_pos > sender_pos.saturating_add(term_len as i64 + half_term)
        {
            self.status_messages_rejected.increment();
            return;
        }

        self.time_of_last_sm_ns = now_ns;
        self.endpoint.on_dynamic_receiver(src_addr, now_ns);

        let current_limit = self.shared.snd_limit.get();
        let new_limit = if (sm.flags & SM_EOS_FLAG) != 0 {
            self.flow_control
                .on_receiver_eos(sm.receiver_id, current_limit, sender_pos)
        } else {
            self.flow_control.on_status_message(
                sm.consumption_term_id,
                sm.consumption_term_offset,
                sm.receiver_window,
                sm.receiver_id,
                sm.group_tag,
                src_addr,
                current_limit,
                sender_pos,
                now_ns,
            )
        };
        self.shared.snd_limit.set_ordered(new_limit);

        let has_req = self.flow_control.has_required_receivers();
        if self.shared.has_received_sm.load(Ordering::Relaxed) != has_req
            && self.shared.has_received_sm.swap(has_req, Ordering::AcqRel) != has_req
        {
            self.shared.update_connected_status();
        }
    }

    pub fn on_nak(&mut self, nak: &NakFrame, now_ns: i64) {
        self.shared.snd_naks_received.increment();
        if nak.term_offset < 0
            || !is_frame_aligned(nak.term_offset as usize)
            || nak.length <= 0
        {
            return;
        }
        let term_len = self.shared.term_buffer_length;
        let bits = self.shared.position_bits_to_shift;
        let init_tid = self.shared.initial_term_id;
        let raw_log = &self.shared.raw_log;
        let endpoint = &self.endpoint;
        let mtu = self.shared.mtu_length;
        let send_buf = &mut self.send_buf;
        let retransmits_sent = &self.retransmits_sent;
        let retransmitted_bytes = &self.retransmitted_bytes;
        let sender_pos = self.shared.snd_pos.get();
        let max_resend = self.retransmit_handler.max_resend();

        self.retransmit_handler.on_nak(
            nak.term_id,
            nak.term_offset as usize,
            nak.length as usize,
            term_len,
            now_ns,
            |tid, off, len| {
                resend_frames(
                    raw_log,
                    endpoint,
                    send_buf,
                    init_tid,
                    tid,
                    off,
                    len,
                    term_len,
                    bits,
                    mtu,
                    sender_pos,
                    max_resend,
                    retransmits_sent,
                    retransmitted_bytes,
                );
            },
        );
    }

    pub fn on_rtt_measurement(&self, rttm: &RttMeasurementFrame, src_addr: SocketAddr) {
        if (rttm.flags & aeron_common::protocol::RTTM_REPLY_FLAG) == 0 {
            let reply = RttMeasurementFrame {
                flags: aeron_common::protocol::RTTM_REPLY_FLAG,
                session_id: rttm.session_id,
                stream_id: rttm.stream_id,
                echo_timestamp: rttm.echo_timestamp,
                reception_delta: 0,
                receiver_id: rttm.receiver_id,
            };
            let mut buf = [0u8; aeron_common::protocol::RTTM_HEADER_LENGTH];
            reply.encode(&mut buf);
            self.endpoint.send_to_addr(&buf, src_addr);
        }
    }

    pub fn request_setup(&mut self) {
        self.setup_requested = true;
    }

    pub fn trigger_drain(&mut self, revoke: bool) {
        if revoke {
            self.shared.is_revoked.store(true, Ordering::Release);
            set_is_publication_revoked(self.shared.raw_log.meta_data(), true);
        }
        self.is_draining = true;
    }

    pub fn on_send_event(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;
        let term_len = self.shared.term_buffer_length;
        let bits = self.shared.position_bits_to_shift;
        let init_tid = self.shared.initial_term_id;
        let mtu = self.shared.mtu_length;

        // 1. Retransmit timeouts
        {
            let raw_log = &self.shared.raw_log;
            let endpoint = &self.endpoint;
            let send_buf = &mut self.send_buf;
            let retransmits_sent = &self.retransmits_sent;
            let retransmitted_bytes = &self.retransmitted_bytes;
            let sender_pos = self.shared.snd_pos.get();
            let max_resend = self.retransmit_handler.max_resend();
            work_count += self.retransmit_handler.process_timeouts(now_ns, |tid, off, len| {
                resend_frames(
                    raw_log,
                    endpoint,
                    send_buf,
                    init_tid,
                    tid,
                    off,
                    len,
                    term_len,
                    bits,
                    mtu,
                    sender_pos,
                    max_resend,
                    retransmits_sent,
                    retransmitted_bytes,
                );
            });
        }

        // 2. Flow control idle check & connection timeout
        if self.publication_connection_timeout_ns > 0
            && self.shared.has_received_sm.load(Ordering::Relaxed)
            && now_ns.saturating_sub(self.time_of_last_sm_ns) > self.publication_connection_timeout_ns
            && self.shared.has_received_sm.swap(false, Ordering::AcqRel)
        {
            self.shared.update_connected_status();
        }
        let mut sender_pos = self.shared.snd_pos.get();
        let mut sender_lim = self.shared.snd_limit.get();
        let updated_limit = self.flow_control.on_idle(
            now_ns,
            sender_lim,
            sender_pos,
            self.shared.is_end_of_stream.load(Ordering::Acquire),
        );
        if updated_limit != sender_lim {
            self.shared.snd_limit.set_ordered(updated_limit);
            sender_lim = updated_limit;
        }
        if !self.flow_control.has_required_receivers()
            && self.shared.has_received_sm.load(Ordering::Relaxed)
            && self.shared.has_received_sm.swap(false, Ordering::AcqRel)
        {
            self.shared.update_connected_status();
        }

        // 3. Send SETUP if needed (multicast/manual-MDC ATS send periodically for late joiners;
        //    unicast ATS probes only after SM silence because unestablished ATS_DATA is dropped).
        const ATS_SETUP_INTERVAL_NS: i64 = 250_000_000;
        const ATS_UNICAST_SETUP_IDLE_NS: i64 = 400_000_000;
        const INTERCEPTOR_SETUP_COOLDOWN_NS: i64 = 50_000_000;
        let ats_setup_due = self.endpoint.udp_channel.ats_enabled
            && (self.endpoint.udp_channel.is_multicast
                || self.endpoint.udp_channel.is_manual_control_mode()
                || now_ns.saturating_sub(self.time_of_last_sm_ns) >= ATS_UNICAST_SETUP_IDLE_NS)
            && !self.is_draining
            && now_ns.saturating_sub(self.time_of_last_setup_ns) >= ATS_SETUP_INTERVAL_NS;
        let interceptor_urgent = self
            .endpoint
            .interceptor_needs_urgent_setup(self.shared.session_id, self.shared.stream_id);
        let interceptor_setup_due = !self.is_draining
            && (interceptor_urgent
                || (now_ns.saturating_sub(self.time_of_last_setup_ns)
                    >= INTERCEPTOR_SETUP_COOLDOWN_NS
                    && self
                        .endpoint
                        .interceptor_needs_setup(self.shared.session_id, self.shared.stream_id)));
        let need_setup = self.setup_requested
            || ats_setup_due
            || interceptor_setup_due
            || (!self.shared.has_received_sm.load(Ordering::Acquire)
                && now_ns.saturating_sub(self.time_of_last_setup_ns)
                    >= PUBLICATION_SETUP_TIMEOUT_NS as i64);

        if need_setup {
            let active_tid = compute_term_id_from_position(sender_pos, bits, init_tid);
            let active_toff = compute_term_offset_from_position(sender_pos, bits);
            let setup = SetupFrame {
                flags: 0,
                term_offset: active_toff,
                session_id: self.shared.session_id,
                stream_id: self.shared.stream_id,
                initial_term_id: init_tid,
                active_term_id: active_tid,
                term_length: term_len as i32,
                mtu_length: mtu as i32,
                ttl: self.endpoint.udp_channel.multicast_ttl.unwrap_or(0) as i32,
            };
            let mut buf = [0u8; SETUP_HEADER_LENGTH];
            setup.encode(&mut buf);
            self.endpoint.send_at(&buf, now_ns);
            self.time_of_last_setup_ns = now_ns;
            self.setup_requested = false;
            let fc_lim = self
                .flow_control
                .on_setup(sender_lim, sender_pos, now_ns);
            self.shared.snd_limit.propose_max_ordered(fc_lim);
            sender_lim = sender_lim.max(fc_lim);
            work_count += 1;
        }

        // 4. Send available data frames in bounded bursts
        const MAX_SEND_FRAMES_PER_POLL: usize = 16;
        let is_eos = self.shared.is_end_of_stream.load(Ordering::Acquire);
        let is_revoked = self.shared.is_revoked.load(Ordering::Acquire);
        let mut frames_sent = 0usize;
        while frames_sent < MAX_SEND_FRAMES_PER_POLL {
            let available_window = sender_lim - sender_pos;
            if available_window <= 0 {
                if frames_sent == 0 && self.shared.producer_position() > sender_pos {
                    self.shared.snd_bpe.increment();
                    self.sender_flow_control_limits.increment();
                }
                break;
            }
            if is_revoked || (is_eos && sender_pos >= self.shared.producer_position()) {
                break;
            }
            let term_offset_val = compute_term_offset_from_position(sender_pos, bits) as usize;
            let term_index = index_by_position(sender_pos, bits);
            let term_buffer = self.shared.raw_log.term_buffers()[term_index];
            let max_scan = (available_window as usize).min(mtu);
            let scan = scan_for_availability(term_buffer, term_offset_val, max_scan);
            if scan.available > 0
                && (scan.available as i64 + scan.padding as i64) <= available_window
            {
                let bytes_to_send = scan.available as usize;
                // SAFETY: frames returned by scan_for_availability are release-committed, stay immutable
                // until snd_pos + term_length, and send_at only reads the slice synchronously.
                let slice = unsafe { term_buffer.as_slice(term_offset_val, bytes_to_send) };
                let sent = self.endpoint.send_at(slice, now_ns);
                if sent > 0 {
                    sender_pos += bytes_to_send as i64 + scan.padding as i64;
                    frames_sent += 1;
                } else {
                    break;
                }
            } else {
                if scan.available != 0 && frames_sent == 0 {
                    self.shared.snd_bpe.increment();
                    self.sender_flow_control_limits.increment();
                }
                break;
            }
        }
        if frames_sent > 0 {
            self.shared.snd_pos.set_ordered(sender_pos);
            self.time_of_last_data_or_heartbeat_ns = now_ns;
            work_count += frames_sent;
        }

        // 5. Heartbeats (including EOS and REVOKED signals)
        self.last_sender_position = sender_pos;
        let has_received_sm = self.shared.has_received_sm.load(Ordering::Acquire);
        let is_draining = self.is_draining;
        let hb_due = (has_received_sm || is_revoked)
            && now_ns.saturating_sub(self.time_of_last_data_or_heartbeat_ns)
                >= PUBLICATION_HEARTBEAT_TIMEOUT_NS as i64;

        let (is_at_eos, _prod_pos) = if is_draining {
            let eos_pos = end_of_stream_position(self.shared.raw_log.meta_data());
            let at_eos = sender_pos >= eos_pos && eos_pos != i64::MAX;
            (at_eos, self.shared.producer_position())
        } else if hb_due {
            let eos_pos = end_of_stream_position(self.shared.raw_log.meta_data());
            (sender_pos >= eos_pos && eos_pos != i64::MAX, 0)
        } else {
            (false, 0)
        };

        let force_final_hb = is_draining && (is_at_eos || is_revoked) && !self.final_hb_sent;
        if force_final_hb || hb_due {
            let tid = compute_term_id_from_position(sender_pos, bits, init_tid);
            let toff = compute_term_offset_from_position(sender_pos, bits);
            let mut flags = DATA_UNFRAGMENTED;
            if is_at_eos {
                flags |= DATA_EOS_FLAG;
            }
            if is_revoked {
                flags |= DATA_REVOKED_FLAG;
            }
            let mut hb = [0u8; DATA_HEADER_LENGTH];
            let ab = unsafe { AtomicBuffer::from_mut_slice(&mut hb) };
            DataHeader {
                frame_length: 0,
                version: CURRENT_VERSION,
                flags,
                header_type: HDR_TYPE_DATA,
                term_offset: toff,
                session_id: self.shared.session_id,
                stream_id: self.shared.stream_id,
                term_id: tid,
                reserved_value: 0,
            }
            .encode(ab, 0);
            self.endpoint.send_at(&hb, now_ns);
            self.heartbeats_sent.increment();
            self.time_of_last_data_or_heartbeat_ns = now_ns;
            if force_final_hb {
                self.final_hb_sent = true;
            }
            work_count += 1;
        }

        if self.shared.sender_release_triggered.load(Ordering::Acquire) {
            self.shared.sender_finished.store(true, Ordering::Release);
        }

        work_count
    }
}

#[allow(clippy::too_many_arguments)]
fn resend_frames(
    raw_log: &MappedRawLog,
    endpoint: &SendChannelEndpoint,
    send_buf: &mut [u8],
    initial_term_id: i32,
    term_id_val: i32,
    term_offset_val: usize,
    length: usize,
    term_length: usize,
    position_bits_to_shift: usize,
    mtu: usize,
    sender_pos: i64,
    max_resend: usize,
    retransmits_sent: &AtomicCounter,
    retransmitted_bytes: &AtomicCounter,
) {
    let resend_pos = compute_position(
        term_id_val,
        term_offset_val as i32,
        position_bits_to_shift,
        initial_term_id,
    );
    if resend_pos < sender_pos.saturating_sub(term_length as i64) || resend_pos >= sender_pos {
        return;
    }

    let term_count = term_id_val.wrapping_sub(initial_term_id);
    let idx = index_by_term_count(term_count);
    let meta = raw_log.meta_data();
    let tail = raw_tail_volatile(meta, idx);
    if term_id(tail) != term_id_val {
        return;
    }

    let term_buffer = raw_log.term_buffers()[idx];
    let mut offset = term_offset_val;
    let max_retransmit_bytes = max_resend.saturating_mul(mtu);
    let max_allowed_bytes = term_length
        .saturating_sub(term_offset_val)
        .min((sender_pos - resend_pos) as usize);
    let max_allowed_end = term_offset_val.saturating_add(max_allowed_bytes);
    let mut remaining = length.min(max_allowed_bytes).min(max_retransmit_bytes);

    while remaining > 0 {
        let max_scan = mtu.min(max_allowed_end.saturating_sub(offset));
        let scan = scan_for_availability(term_buffer, offset, max_scan);
        if scan.available <= 0 {
            break;
        }
        let bytes = scan.available as usize;
        if bytes > send_buf.len() {
            break;
        }
        term_buffer.get_bytes(offset, &mut send_buf[..bytes]);
        let sent = endpoint.send(&send_buf[..bytes]);
        if sent == 0 {
            break;
        }
        retransmits_sent.increment();
        retransmitted_bytes.get_and_add(sent as i64);
        let step = bytes + scan.padding as usize;
        offset += step;
        remaining = remaining.saturating_sub(step);
    }
}

/// Conductor-thread owned state for a network publication.
pub struct NetworkPublicationConductor {
    pub shared: Arc<NetworkPublicationShared>,
    pub endpoint: Arc<SendChannelEndpoint>,
    pub ref_count: usize,
    pub state: NetworkPublicationState,
    pub reached_end_of_life: bool,
    trip_limit: i64,
    trip_gain: usize,
    clean_position: i64,
    last_consumer_position: i64,
    last_pub_pos: i64,
    time_of_last_consumer_change_ns: i64,
    linger_deadline_ns: i64,
    linger_timeout_ns: u64,
    unblock_timeout_ns: u64,
    unblocked_publications: AtomicCounter,
    publications_revoked: AtomicCounter,
    pub spy_positions: Vec<SubscriberPosition>,
}

impl NetworkPublicationConductor {
    #[allow(clippy::too_many_arguments)]
    pub fn create_pair(
        registration_id: i64,
        channel: String,
        endpoint: Arc<SendChannelEndpoint>,
        flow_control: Box<dyn FlowControl>,
        ctx: &Context,
        session_id: i32,
        stream_id: i32,
        pub_pos: AtomicCounter,
        pub_limit: AtomicCounter,
        snd_pos: AtomicCounter,
        snd_limit: AtomicCounter,
        snd_bpe: AtomicCounter,
        snd_naks_received: AtomicCounter,
        raw_log: MappedRawLog,
        is_exclusive: bool,
        params: &NetworkPublicationParams,
        system_counters: &SystemCounters,
        now_ns: i64,
    ) -> (Self, NetworkPublicationSender) {
        let meta = raw_log.meta_data();
        initialise_tail_counters(
            meta,
            params.initial_term_id,
            params.term_id,
            params.term_offset,
        );
        let log_type = if is_exclusive {
            LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION
        } else {
            LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION
        };
        metadata_init(
            meta,
            i64::MAX,
            0,
            0,
            registration_id,
            params.initial_term_id,
            params.mtu_length as i32,
            params.term_length as i32,
            ctx.file_page_size() as i32,
            params.publication_window_length as i32,
            0,
            endpoint.udp_channel.socket_sndbuf_length as i32,
            ctx.os_default_socket_sndbuf_length() as i32,
            ctx.os_max_socket_sndbuf_length() as i32,
            endpoint.udp_channel.socket_rcvbuf_length as i32,
            ctx.os_default_socket_rcvbuf_length() as i32,
            ctx.os_max_socket_rcvbuf_length() as i32,
            params.max_resend as i32,
            session_id,
            stream_id,
            params.entity_tag,
            params.response_correlation_id,
            params.linger_timeout_ns as i64,
            params.untethered_window_limit_timeout_ns as i64,
            params.untethered_linger_timeout_ns,
            params.untethered_resting_timeout_ns as i64,
            false,
            params.is_response,
            false,
            false,
            params.is_sparse,
            params.signal_eos,
            params.spies_simulate_connection,
            false,
            log_type,
        );

        let pos_bits = position_bits_to_shift(params.term_length);
        let init_pos = compute_position(
            params.term_id,
            params.term_offset,
            pos_bits,
            params.initial_term_id,
        );
        pub_pos.set_ordered(init_pos);
        pub_limit.set_ordered(init_pos);
        snd_pos.set_ordered(init_pos);
        snd_limit.set_ordered(init_pos);

        let shared = Arc::new(NetworkPublicationShared {
            registration_id,
            channel,
            tag: params.entity_tag,
            session_id,
            stream_id,
            initial_term_id: params.initial_term_id,
            starting_term_id: params.term_id,
            starting_term_offset: params.term_offset,
            term_buffer_length: params.term_length,
            mtu_length: params.mtu_length,
            position_bits_to_shift: pos_bits,
            term_window_length: params.publication_window_length,
            is_exclusive,
            spies_simulate_connection: params.spies_simulate_connection,
            signal_eos: params.signal_eos,
            raw_log,
            pub_pos,
            pub_limit,
            snd_pos,
            snd_limit,
            snd_bpe,
            snd_naks_received,
            is_connected: AtomicBool::new(false),
            has_received_sm: AtomicBool::new(false),
            is_end_of_stream: AtomicBool::new(false),
            is_revoked: AtomicBool::new(false),
            has_spies: AtomicBool::new(false),
            sender_release_triggered: AtomicBool::new(false),
            sender_finished: AtomicBool::new(false),
        });

        let sender = NetworkPublicationSender::new(
            Arc::clone(&shared),
            Arc::clone(&endpoint),
            flow_control,
            params.max_resend,
            ctx,
            system_counters,
            now_ns,
        );

        let conductor = Self {
            shared,
            endpoint,
            ref_count: 1,
            state: NetworkPublicationState::Active,
            reached_end_of_life: false,
            trip_limit: init_pos,
            trip_gain: params.publication_window_length >> 3,
            clean_position: init_pos,
            last_consumer_position: init_pos,
            last_pub_pos: init_pos,
            time_of_last_consumer_change_ns: now_ns,
            linger_deadline_ns: 0,
            linger_timeout_ns: params.linger_timeout_ns,
            unblock_timeout_ns: ctx.publication_unblock_timeout_ns(),
            unblocked_publications: system_counters.get(SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS),
            publications_revoked: system_counters.get(SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED),
            spy_positions: Vec::new(),
        };

        (conductor, sender)
    }

    pub fn add_spy(&mut self, sp: SubscriberPosition) {
        self.spy_positions.push(sp);
        self.shared.has_spies.store(true, Ordering::Release);
        self.shared.update_connected_status();
    }

    pub fn remove_spy(&mut self, subscription_registration_id: i64) -> Option<SubscriberPosition> {
        let pos = self
            .spy_positions
            .iter()
            .position(|s| s.subscription_registration_id == subscription_registration_id)?;
        let removed = self.spy_positions.swap_remove(pos);
        self.shared
            .has_spies
            .store(!self.spy_positions.is_empty(), Ordering::Release);
        self.shared.update_connected_status();
        Some(removed)
    }

    pub fn update_publishers_limit(&mut self) -> usize {
        if self.state != NetworkPublicationState::Active {
            return 0;
        }
        let mut work = 0usize;
        let producer_pos = self.shared.producer_position();
        if producer_pos != self.last_pub_pos {
            self.shared.pub_pos.set_ordered(producer_pos);
            self.last_pub_pos = producer_pos;
        }

        let has_active_spies = self.spy_positions.iter().any(|s| s.is_active());
        let has_received_sm = self.shared.has_received_sm.load(Ordering::Acquire);
        let mut sender_pos = self.shared.snd_pos.get();
        let mut min_pos = sender_pos;
        if self.shared.spies_simulate_connection && !has_received_sm && has_active_spies {
            let mut max_spy = 0i64;
            for s in &self.spy_positions {
                if s.is_active() {
                    max_spy = max_spy.max(s.position.get());
                }
            }
            if max_spy > sender_pos {
                sender_pos = max_spy;
                self.shared.snd_pos.set_ordered(max_spy);
            }
            if self.shared.snd_limit.get() < max_spy {
                self.shared.snd_limit.set_ordered(max_spy);
            }
            min_pos = sender_pos;
        } else {
            for s in &self.spy_positions {
                if s.is_active() {
                    min_pos = min_pos.min(s.position.get());
                }
            }
        }

        let connected = has_received_sm || (self.shared.spies_simulate_connection && has_active_spies);

        if connected {
            let new_limit = min_pos + self.shared.term_window_length as i64;
            if new_limit > self.trip_limit {
                clean_log_buffer(
                    self.shared.raw_log.term_buffers(),
                    self.shared.term_buffer_length,
                    self.shared.position_bits_to_shift,
                    &mut self.clean_position,
                    min_pos,
                );
                self.shared.pub_limit.set_ordered(new_limit);
                self.trip_limit = new_limit + self.trip_gain as i64;
                work += 1;
            }
        } else if self.shared.pub_limit.get() > min_pos {
            self.shared.pub_limit.set_ordered(min_pos);
            self.trip_limit = min_pos;
            clean_log_buffer(
                self.shared.raw_log.term_buffers(),
                self.shared.term_buffer_length,
                self.shared.position_bits_to_shift,
                &mut self.clean_position,
                min_pos,
            );
            work += 1;
        }

        work
    }

    pub fn dec_ref(&mut self, revoke: bool, now_ns: i64) -> bool {
        if self.ref_count > 0 {
            self.ref_count -= 1;
        }
        if self.ref_count == 0 && self.state == NetworkPublicationState::Active {
            if revoke && !is_publication_revoked(self.shared.raw_log.meta_data()) {
                set_is_publication_revoked(self.shared.raw_log.meta_data(), true);
                self.shared.is_revoked.store(true, Ordering::Release);
                self.publications_revoked.increment();
            }
            let eos = self.shared.producer_position();
            if self.shared.signal_eos || revoke {
                set_end_of_stream_position(self.shared.raw_log.meta_data(), eos);
                self.shared.is_end_of_stream.store(true, Ordering::Release);
            }
            self.state = NetworkPublicationState::Drain;
            self.linger_deadline_ns = now_ns + self.linger_timeout_ns as i64;
            return true;
        }
        false
    }

    pub fn on_time_event(&mut self, now_ns: i64) -> usize {
        let mut work = 0usize;
        let sender_pos = self.shared.snd_pos.get();
        let prod_pos = self.shared.producer_position();

        if sender_pos != self.last_consumer_position {
            self.last_consumer_position = sender_pos;
            self.time_of_last_consumer_change_ns = now_ns;
        }

        if !self.shared.is_exclusive
            && self.state == NetworkPublicationState::Active
            && prod_pos > sender_pos
            && now_ns.saturating_sub(self.time_of_last_consumer_change_ns)
                >= self.unblock_timeout_ns as i64
            && unblock_log_buffer(
                self.shared.raw_log.term_buffers(),
                self.shared.raw_log.meta_data(),
                sender_pos,
                self.shared.term_buffer_length,
            )
        {
            self.unblocked_publications.increment();
            work += 1;
        }

        match self.state {
            NetworkPublicationState::Active => {}
            NetworkPublicationState::Drain => {
                if sender_pos >= prod_pos
                    || self.shared.is_revoked.load(Ordering::Acquire)
                    || !self.shared.is_connected.load(Ordering::Acquire)
                    || now_ns >= self.linger_deadline_ns
                {
                    self.state = NetworkPublicationState::Linger;
                    self.linger_deadline_ns = now_ns + self.linger_timeout_ns as i64;
                    work += 1;
                }
            }
            NetworkPublicationState::Linger => {
                if now_ns >= self.linger_deadline_ns {
                    self.shared
                        .sender_release_triggered
                        .store(true, Ordering::Release);
                    self.state = NetworkPublicationState::Done;
                    self.reached_end_of_life = true;
                    work += 1;
                }
            }
            NetworkPublicationState::Done => {
                self.shared
                    .sender_release_triggered
                    .store(true, Ordering::Release);
                self.reached_end_of_life = true;
            }
        }

        work
    }
}
