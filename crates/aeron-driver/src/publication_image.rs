use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::bitutil::align;
use aeron_common::clock::EpochClock;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS, SYSTEM_COUNTER_ID_FLOW_CONTROL_UNDER_RUNS,
    SYSTEM_COUNTER_ID_HEARTBEATS_RECEIVED, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS,
    SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT, SYSTEM_COUNTER_ID_PUBLICATION_IMAGES_REVOKED,
    SYSTEM_COUNTER_ID_STATUS_MESSAGES_SENT,
};
use aeron_common::logbuffer::descriptor::{
    check_term_length, compute_position, compute_term_count, compute_term_id_from_position,
    compute_term_offset_from_position, end_of_stream_position, index_by_position,
    index_by_term_count, initialise_tail_counters, initialise_tail_with_term_id_and_offset,
    is_publication_revoked, metadata_init, position_bits_to_shift, set_active_transport_count,
    set_end_of_stream_position, set_is_connected, set_is_publication_revoked,
    LOG_ACTIVE_TERM_COUNT_OFFSET, LOG_BUFFER_TYPE_PUBLICATION_IMAGE,
};
use aeron_common::logbuffer::frame_descriptor::{frame_length_volatile, is_frame_aligned};
use aeron_common::logbuffer::term_gap_filler::try_fill_gap;
use aeron_common::logbuffer::term_rebuilder::insert;
use aeron_common::protocol::{
    is_frame_valid, DataHeader, NakFrame, RttMeasurementFrame, SetupFrame, StatusMessageFrame,
    CURRENT_VERSION, DATA_EOS_FLAG, DATA_HEADER_LENGTH, DATA_REVOKED_FLAG, FRAME_ALIGNMENT,
    HDR_TYPE_DATA, HDR_TYPE_PAD, HDR_TYPE_RTTM, HDR_TYPE_SETUP, NAK_HEADER_LENGTH,
    RTTM_HEADER_LENGTH, SM_EOS_FLAG, SM_HEADER_LENGTH, SM_HEADER_LENGTH_WITH_GROUP_TAG,
};

use crate::congestion_control::CongestionControl;
use crate::context::Context;
use crate::ipc_publication::{advance_untethered_subscriptions, SubscriberPosition};
use crate::loss_detector::LossDetector;
use crate::loss_report::{LossEntry, LossReport};
use crate::raw_log::{clean_log_buffer, MappedRawLog};
use crate::system_counters::SystemCounters;
use crate::transport::ReceiveChannelEndpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageState {
    Active,
    Drain,
    Linger,
    Done,
}

pub struct PublicationImageShared {
    pub correlation_id: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub initial_term_id: i32,
    pub term_length: usize,
    pub mtu_length: usize,
    pub term_length_mask: usize,
    pub position_bits_to_shift: usize,
    pub is_reliable: bool,
    pub source_identity: String,
    pub raw_log: MappedRawLog,
    pub hwm_position: AtomicCounter,
    pub rebuild_position: AtomicCounter,
    pub rcv_naks_sent: AtomicCounter,
    /// Callers must mutate via `PublicationImageConductor` methods so `subscriber_version` stays coherent.
    pub subscriber_positions: Mutex<Vec<SubscriberPosition>>,
    subscriber_version: AtomicU64,
    pub time_of_last_packet_ns: AtomicI64,
    pub clean_position: AtomicI64,
    pub active_transport_count: AtomicI32,
    pub is_end_of_stream: AtomicBool,
    pub is_revoked: AtomicBool,
    pub receiver_release_triggered: AtomicBool,
    pub receiver_released: AtomicBool,
}

pub struct PublicationImageReceiver {
    pub shared: Arc<PublicationImageShared>,
    pub endpoint: Arc<ReceiveChannelEndpoint>,
    transports: Vec<(usize, SocketAddr)>,
    loss_detector: LossDetector,
    congestion_control: Box<dyn CongestionControl>,
    receiver_id: i64,
    group_tag: Option<i64>,
    last_sm_position: i64,
    next_sm_receiver_window_length: usize,
    time_of_last_sm_ns: i64,
    sm_timeout_ns: u64,
    sent_initial_sm: bool,
    epoch_clock: Arc<dyn EpochClock>,
    loss_report: Arc<LossReport>,
    loss_entry: Option<LossEntry>,
    heartbeats_received: AtomicCounter,
    status_messages_sent: AtomicCounter,
    nak_messages_sent: AtomicCounter,
    flow_control_under_runs: AtomicCounter,
    flow_control_over_runs: AtomicCounter,
    loss_gap_fills: AtomicCounter,
    publication_images_revoked: AtomicCounter,
    cached_subscribers: Vec<SubscriberPosition>,
    cached_sub_version: u64,
    pending_rebuild_start: Option<i64>,
    inserted_spans: BTreeMap<i64, i64>,
}

fn sync_subscriber_cache(
    shared: &PublicationImageShared,
    cache: &mut Vec<SubscriberPosition>,
    cached_version: &mut u64,
) {
    if shared.subscriber_version.load(Ordering::Acquire) != *cached_version {
        let subs = shared
            .subscriber_positions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let locked_ver = shared.subscriber_version.load(Ordering::Relaxed);
        cache.clear();
        cache.extend_from_slice(&subs);
        *cached_version = locked_ver;
    }
}

impl PublicationImageReceiver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        shared: Arc<PublicationImageShared>,
        endpoint: Arc<ReceiveChannelEndpoint>,
        control_address: SocketAddr,
        transport_index: usize,
        loss_detector: LossDetector,
        congestion_control: Box<dyn CongestionControl>,
        receiver_id: i64,
        group_tag: Option<i64>,
        initial_position: i64,
        ctx: &Context,
        system_counters: &SystemCounters,
        loss_report: Arc<LossReport>,
        now_ns: i64,
    ) -> Self {
        let init_wnd = congestion_control.initial_window_length();
        Self {
            shared,
            endpoint,
            transports: vec![(transport_index, control_address)],
            loss_detector,
            congestion_control,
            receiver_id,
            group_tag,
            last_sm_position: initial_position,
            next_sm_receiver_window_length: init_wnd,
            time_of_last_sm_ns: now_ns,
            sm_timeout_ns: ctx.status_message_timeout_ns(),
            sent_initial_sm: false,
            epoch_clock: Arc::clone(ctx.epoch_clock()),
            loss_report,
            loss_entry: None,
            heartbeats_received: system_counters.get(SYSTEM_COUNTER_ID_HEARTBEATS_RECEIVED),
            status_messages_sent: system_counters.get(SYSTEM_COUNTER_ID_STATUS_MESSAGES_SENT),
            nak_messages_sent: system_counters.get(SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT),
            flow_control_under_runs: system_counters.get(SYSTEM_COUNTER_ID_FLOW_CONTROL_UNDER_RUNS),
            flow_control_over_runs: system_counters.get(SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS),
            loss_gap_fills: system_counters.get(SYSTEM_COUNTER_ID_LOSS_GAP_FILLS),
            publication_images_revoked: system_counters
                .get(SYSTEM_COUNTER_ID_PUBLICATION_IMAGES_REVOKED),
            cached_subscribers: Vec::new(),
            cached_sub_version: u64::MAX,
            pending_rebuild_start: None,
            inserted_spans: BTreeMap::new(),
        }
    }

    fn overlaps_inserted(&self, begin: i64, end: i64) -> bool {
        if let Some((_, &prev_end)) = self.inserted_spans.range(..=begin).next_back() {
            if prev_end > begin {
                return true;
            }
        }
        if let Some((&next_begin, _)) = self.inserted_spans.range(begin..end).next() {
            if next_begin < end {
                return true;
            }
        }
        false
    }

    #[inline]
    fn record_transport(&mut self, transport_index: usize, src_addr: SocketAddr) {
        let ctrl_addr = if self.endpoint.udp_channel.is_multicast
            || self.endpoint.udp_channel.has_explicit_control
        {
            self.endpoint.udp_channel.remote_control
        } else {
            src_addr
        };
        if self.transports.len() == 1 && self.transports[0].0 == transport_index {
            if self.transports[0].1 != ctrl_addr {
                self.transports[0].1 = ctrl_addr;
            }
            return;
        }
        self.transports.retain(|(tid, _)| self.endpoint.has_transport(*tid));
        if let Some(entry) = self.transports.iter_mut().find(|(tid, _)| *tid == transport_index) {
            entry.1 = ctrl_addr;
        } else {
            self.transports.push((transport_index, ctrl_addr));
        }
        let count = self.transports.len() as i32;
        if self.shared.active_transport_count.load(Ordering::Relaxed) != count
            && self.shared.active_transport_count.swap(count, Ordering::AcqRel) != count
        {
            set_active_transport_count(self.shared.raw_log.meta_data(), count);
        }
    }

    pub fn insert_packet(
        &mut self,
        pkt: &[u8],
        src_addr: SocketAddr,
        transport_index: usize,
        now_ns: i64,
    ) {
        if !is_frame_valid(pkt) {
            return;
        }
        let ab = unsafe { AtomicBuffer::from_slice(pkt) };
        let htype = aeron_common::protocol::frame_type(ab, 0);

        match htype {
            HDR_TYPE_DATA | HDR_TYPE_PAD => {
                let dh = DataHeader::decode(ab, 0);
                if dh.version != CURRENT_VERSION
                    || dh.session_id != self.shared.session_id
                    || dh.stream_id != self.shared.stream_id
                    || dh.term_offset < 0
                    || !is_frame_aligned(dh.term_offset as usize)
                {
                    return;
                }
                let term_count = compute_term_count(dh.term_id, self.shared.initial_term_id);
                if term_count < 0 {
                    return;
                }
                let packet_begin_pos = compute_position(
                    dh.term_id,
                    dh.term_offset,
                    self.shared.position_bits_to_shift,
                    self.shared.initial_term_id,
                );

                // Heartbeat frame has frame_length == 0
                if dh.frame_length == 0 && htype == HDR_TYPE_DATA {
                    if (dh.term_offset as usize) > self.shared.term_length {
                        return;
                    }
                    let rebuild_pos = self.shared.rebuild_position.get();
                    let window_limit =
                        self.last_sm_position + self.next_sm_receiver_window_length as i64;
                    if packet_begin_pos > window_limit {
                        self.flow_control_over_runs.increment();
                        return;
                    }
                    if packet_begin_pos < rebuild_pos {
                        return;
                    }
                    self.record_transport(transport_index, src_addr);
                    self.shared
                        .time_of_last_packet_ns
                        .store(now_ns, Ordering::Release);
                    self.heartbeats_received.increment();
                    self.shared.hwm_position.propose_max_ordered(packet_begin_pos);
                    if (dh.flags & DATA_REVOKED_FLAG) != 0
                        && !self.shared.is_revoked.swap(true, Ordering::AcqRel)
                    {
                        set_is_publication_revoked(self.shared.raw_log.meta_data(), true);
                        self.publication_images_revoked.increment();
                    }
                    if (dh.flags & DATA_EOS_FLAG) != 0
                        && packet_begin_pos >= self.shared.hwm_position.get()
                        && !self.shared.is_end_of_stream.swap(true, Ordering::AcqRel)
                    {
                        set_end_of_stream_position(
                            self.shared.raw_log.meta_data(),
                            packet_begin_pos,
                        );
                    }
                    return;
                }

                // For PAD frames over UDP, only the 32-byte header is on the wire while frame_length holds aligned length.
                let (packet_term_len, insert_len) = if htype == HDR_TYPE_PAD {
                    if dh.frame_length < DATA_HEADER_LENGTH as i32 {
                        return;
                    }
                    (
                        align(dh.frame_length as usize, FRAME_ALIGNMENT),
                        DATA_HEADER_LENGTH,
                    )
                } else {
                    let mut frame_off = 0usize;
                    let mut packet_term_len = align(pkt.len(), FRAME_ALIGNMENT);
                    while frame_off < pkt.len() {
                        if pkt.len() - frame_off < DATA_HEADER_LENGTH {
                            return;
                        }
                        let fh = DataHeader::decode(ab, frame_off);
                        let Some(expected_off) = i32::try_from(frame_off)
                            .ok()
                            .and_then(|off| dh.term_offset.checked_add(off))
                        else {
                            return;
                        };
                        if fh.version != CURRENT_VERSION
                            || fh.session_id != self.shared.session_id
                            || fh.stream_id != self.shared.stream_id
                            || fh.term_id != dh.term_id
                            || fh.term_offset != expected_off
                        {
                            return;
                        }
                        if fh.header_type != HDR_TYPE_DATA && fh.header_type != HDR_TYPE_PAD {
                            return;
                        }
                        if fh.frame_length < DATA_HEADER_LENGTH as i32 {
                            return;
                        }
                        let flen = fh.frame_length as usize;
                        let Some(aligned) = flen
                            .checked_add(FRAME_ALIGNMENT - 1)
                            .map(|v| v & !(FRAME_ALIGNMENT - 1))
                        else {
                            return;
                        };
                        if fh.header_type == HDR_TYPE_PAD && frame_off + DATA_HEADER_LENGTH == pkt.len() {
                            let Some(end) = frame_off.checked_add(aligned) else {
                                return;
                            };
                            packet_term_len = end;
                            break;
                        }
                        let end_unaligned = match frame_off.checked_add(flen) {
                            Some(e) if e <= pkt.len() => e,
                            _ => return,
                        };
                        let end_aligned = frame_off.checked_add(aligned);
                        let is_valid_end = end_unaligned == pkt.len()
                            || end_aligned.is_some_and(|e| e <= pkt.len());
                        if !is_valid_end {
                            return;
                        }
                        match end_aligned {
                            Some(next) if next <= pkt.len() => frame_off = next,
                            _ => break,
                        }
                    }
                    (packet_term_len, pkt.len())
                };
                if (dh.term_offset as usize)
                    .checked_add(packet_term_len)
                    .is_none_or(|end| end > self.shared.term_length)
                {
                    return;
                }
                let Some(packet_end_pos) = packet_begin_pos.checked_add(packet_term_len as i64)
                else {
                    return;
                };

                let window_limit =
                    self.last_sm_position + self.next_sm_receiver_window_length as i64;
                if packet_begin_pos < self.last_sm_position {
                    self.flow_control_under_runs.increment();
                    return;
                }
                if packet_end_pos > window_limit {
                    self.flow_control_over_runs.increment();
                    return;
                }
                let prev_rebuild = self.shared.rebuild_position.get();
                if packet_begin_pos < prev_rebuild {
                    return;
                }
                if self.overlaps_inserted(packet_begin_pos, packet_end_pos) {
                    return;
                }

                let partition_idx = index_by_term_count(term_count);
                let term_buffer = self.shared.raw_log.term_buffers()[partition_idx];
                if !insert(term_buffer, dh.term_offset as usize, ab, insert_len) {
                    return;
                }
                self.record_transport(transport_index, src_addr);
                self.shared
                    .time_of_last_packet_ns
                    .store(now_ns, Ordering::Release);

                let prev_hwm = self.shared.hwm_position.get();
                if packet_begin_pos == prev_rebuild
                    && packet_begin_pos == prev_hwm
                    && (dh.term_offset as usize) + packet_term_len < self.shared.term_length
                {
                    if self.pending_rebuild_start.is_none() {
                        self.pending_rebuild_start = Some(prev_rebuild);
                    }
                    self.shared.hwm_position.set_ordered(packet_end_pos);
                    self.shared.rebuild_position.set_ordered(packet_end_pos);
                    initialise_tail_with_term_id_and_offset(
                        self.shared.raw_log.meta_data(),
                        partition_idx,
                        dh.term_id,
                        (dh.term_offset as usize + packet_term_len) as i32,
                    );
                } else {
                    self.inserted_spans.insert(packet_begin_pos, packet_end_pos);
                    self.shared.hwm_position.propose_max_ordered(packet_end_pos);
                }

                if htype != HDR_TYPE_PAD {
                    if (dh.flags & DATA_REVOKED_FLAG) != 0
                        && !self.shared.is_revoked.swap(true, Ordering::AcqRel)
                    {
                        set_is_publication_revoked(self.shared.raw_log.meta_data(), true);
                        self.publication_images_revoked.increment();
                    }
                    if (dh.flags & DATA_EOS_FLAG) != 0
                        && packet_end_pos >= self.shared.hwm_position.get()
                        && !self.shared.is_end_of_stream.swap(true, Ordering::AcqRel)
                    {
                        set_end_of_stream_position(self.shared.raw_log.meta_data(), packet_end_pos);
                    }
                }
            }
            HDR_TYPE_SETUP => {
                if let Some(setup) = SetupFrame::decode(pkt) {
                    if setup.session_id == self.shared.session_id
                        && setup.stream_id == self.shared.stream_id
                        && setup.term_length as usize == self.shared.term_length
                        && setup.mtu_length as usize == self.shared.mtu_length
                        && setup.initial_term_id == self.shared.initial_term_id
                    {
                        self.record_transport(transport_index, src_addr);
                        self.shared
                            .time_of_last_packet_ns
                            .store(now_ns, Ordering::Release);
                    }
                }
            }
            HDR_TYPE_RTTM => {
                if let Some(rttm) = RttMeasurementFrame::decode(pkt) {
                    if (rttm.flags & aeron_common::protocol::RTTM_REPLY_FLAG) != 0 {
                        let rtt = now_ns.saturating_sub(rttm.echo_timestamp);
                        self.congestion_control.on_rtt_measurement(now_ns, rtt);
                    }
                }
            }
            _ => {
                let _ = (src_addr, transport_index);
            }
        }
    }

    pub fn track_rebuild(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;

        sync_subscriber_cache(
            &self.shared,
            &mut self.cached_subscribers,
            &mut self.cached_sub_version,
        );
        let mut min_sub_pos = i64::MAX;
        for s in &self.cached_subscribers {
            if s.is_active() {
                min_sub_pos = min_sub_pos.min(s.position.get());
            }
        }
        if min_sub_pos == i64::MAX {
            min_sub_pos = self.shared.rebuild_position.get();
        }

        let pending_start = self.pending_rebuild_start.take();
        let rebuild_pos = self.shared.rebuild_position.get();
        let hwm_pos = self.shared.hwm_position.get();
        let starting_rebuild_pos = pending_start.map_or(rebuild_pos, |s| s.min(rebuild_pos));
        let mut new_rebuild_pos = rebuild_pos;
        let mut loss_occurred = false;

        if rebuild_pos < hwm_pos {
            let term_len = self.shared.term_length;
            let bits = self.shared.position_bits_to_shift;
            let mask = self.shared.term_length_mask;

            let mut cur_pos = rebuild_pos;
            while cur_pos < hwm_pos {
                let cur_offset = (cur_pos as usize) & mask;
                let term_idx = index_by_position(cur_pos, bits);
                let term_buf = self.shared.raw_log.term_buffers()[term_idx];
                let limit_offset = if (cur_pos >> bits) == (hwm_pos >> bits) {
                    (hwm_pos as usize) & mask
                } else {
                    term_len
                };

                let mut off = cur_offset;
                while off < limit_offset {
                    let flen = frame_length_volatile(term_buf, off);
                    if flen < DATA_HEADER_LENGTH as i32 {
                        break;
                    }
                    let aligned = align(flen as usize, FRAME_ALIGNMENT);
                    let Some(next_off) = off.checked_add(aligned) else {
                        break;
                    };
                    if next_off > limit_offset {
                        break;
                    }
                    off = next_off;
                }

                let advanced = off - cur_offset;
                cur_pos += advanced as i64;
                if off < limit_offset || off < term_len {
                    break;
                }
                // Crossed into next term -> update active term count & tail counter in metadata
                let next_tid = compute_term_id_from_position(
                    cur_pos,
                    bits,
                    self.shared.initial_term_id,
                );
                let next_count = compute_term_count(next_tid, self.shared.initial_term_id);
                let next_idx = index_by_term_count(next_count);
                let meta = self.shared.raw_log.meta_data();
                initialise_tail_with_term_id_and_offset(meta, next_idx, next_tid, 0);
                meta.put_int_release(LOG_ACTIVE_TERM_COUNT_OFFSET, next_count);
            }

            if cur_pos > rebuild_pos {
                new_rebuild_pos = cur_pos;
                while let Some(entry) = self.inserted_spans.first_entry() {
                    if *entry.get() <= new_rebuild_pos {
                        entry.remove();
                    } else {
                        break;
                    }
                }
                self.shared.rebuild_position.set_ordered(new_rebuild_pos);
                let tid = compute_term_id_from_position(
                    new_rebuild_pos,
                    bits,
                    self.shared.initial_term_id,
                );
                let toff = compute_term_offset_from_position(new_rebuild_pos, bits);
                let tcount = compute_term_count(tid, self.shared.initial_term_id);
                let idx = index_by_term_count(tcount);
                initialise_tail_with_term_id_and_offset(
                    self.shared.raw_log.meta_data(),
                    idx,
                    tid,
                    toff,
                );
            }

            if new_rebuild_pos < hwm_pos {
                loss_occurred = true;
                let term_idx = index_by_position(new_rebuild_pos, bits);
                let term_buf = self.shared.raw_log.term_buffers()[term_idx];
                let term_hwm = if (new_rebuild_pos >> bits) == (hwm_pos >> bits) {
                    hwm_pos
                } else {
                    ((new_rebuild_pos >> bits) + 1) << bits
                };

                if self.shared.is_reliable {
                    self.transports.retain(|(tid, _)| self.endpoint.has_transport(*tid));
                    let active_len = self.transports.len() as i32;
                    if self.shared.active_transport_count.load(Ordering::Relaxed) != active_len
                        && self.shared.active_transport_count.swap(active_len, Ordering::AcqRel)
                            != active_len
                    {
                        set_active_transport_count(self.shared.raw_log.meta_data(), active_len);
                    }
                    let endpoint = &self.endpoint;
                    let transports = &self.transports;
                    let session_id = self.shared.session_id;
                    let stream_id = self.shared.stream_id;
                    let nak_counter = &self.nak_messages_sent;
                    let rcv_naks = &self.shared.rcv_naks_sent;
                    let epoch_clock = &self.epoch_clock;
                    let loss_report = &self.loss_report;
                    let loss_entry = &mut self.loss_entry;
                    let ch = &self.endpoint.udp_channel.uri_str;
                    let src = &self.shared.source_identity;

                    work_count += self.loss_detector.scan(
                        term_buf,
                        new_rebuild_pos,
                        term_hwm,
                        now_ns,
                        mask,
                        bits,
                        self.shared.initial_term_id,
                        |tid, off, len| {
                            let nak = NakFrame {
                                session_id,
                                stream_id,
                                term_id: tid,
                                term_offset: off,
                                length: len,
                            };
                            let mut buf = [0u8; NAK_HEADER_LENGTH];
                            nak.encode(&mut buf);
                            let mut sent_any = false;
                            for &(t_idx, control_addr) in transports {
                                if endpoint.send_to_at(t_idx, &buf, control_addr, now_ns) > 0 {
                                    sent_any = true;
                                }
                            }
                            if sent_any {
                                nak_counter.increment();
                                rcv_naks.increment();
                            }
                            let epoch_ms = epoch_clock.time();
                            if let Some(entry) = loss_entry {
                                entry.record_observation(len as i64, epoch_ms);
                            } else {
                                *loss_entry = loss_report.create_entry(
                                    len as i64,
                                    epoch_ms,
                                    session_id,
                                    stream_id,
                                    ch,
                                    src,
                                );
                            }
                        },
                    );
                } else {
                    let gap_off = (new_rebuild_pos as usize) & mask;
                    let limit_off = if (new_rebuild_pos >> bits) == (term_hwm >> bits) {
                        (term_hwm as usize) & mask
                    } else {
                        term_len
                    };
                    let scan_limit = limit_off.min(
                        gap_off.saturating_add(crate::context::MTU_LENGTH_DEFAULT.max(self.shared.mtu_length)),
                    );
                    let mut end_off = scan_limit;
                    // Scan forward to find next non-zero frame header
                    let mut probe = gap_off + FRAME_ALIGNMENT;
                    while probe < scan_limit {
                        if frame_length_volatile(term_buf, probe) != 0 {
                            end_off = probe;
                            break;
                        }
                        probe += FRAME_ALIGNMENT;
                    }
                    let gap_len = end_off.saturating_sub(gap_off);
                    if gap_len > 0 {
                        let tid = compute_term_id_from_position(
                            new_rebuild_pos,
                            bits,
                            self.shared.initial_term_id,
                        );
                        if try_fill_gap(
                            self.shared.raw_log.meta_data(),
                            term_buf,
                            tid,
                            gap_off,
                            gap_len,
                        ) {
                            self.loss_gap_fills.increment();
                            work_count += 1;
                        }
                    }
                }
            }
        }

        if new_rebuild_pos > starting_rebuild_pos {
            work_count += 1;
        }
        let outcome = self.congestion_control.on_track_rebuild(
            now_ns,
            min_sub_pos,
            self.last_sm_position,
            hwm_pos,
            starting_rebuild_pos,
            new_rebuild_pos,
            loss_occurred,
        );
        let clean_pos = self.shared.clean_position.load(Ordering::Acquire);
        let max_clean_pos = clean_pos + (self.shared.term_length as i64 * 2);
        let sm_position = min_sub_pos.min(max_clean_pos);

        let threshold = (outcome.receiver_window_length / 4) as i64;
        let window_changed = outcome.receiver_window_length != self.next_sm_receiver_window_length;
        let position_delta = sm_position - self.last_sm_position;
        let timeout_elapsed =
            now_ns.saturating_sub(self.time_of_last_sm_ns) >= self.sm_timeout_ns as i64;

        if !self.sent_initial_sm
            || outcome.force_status_message
            || window_changed
            || position_delta >= threshold
            || timeout_elapsed
        {
            self.next_sm_receiver_window_length = outcome.receiver_window_length;
            self.send_status_message(sm_position, outcome.receiver_window_length as i32, now_ns);
            self.sent_initial_sm = true;
            work_count += 1;
        }

        if self.congestion_control.should_measure_rtt(now_ns) {
            let probe = RttMeasurementFrame {
                flags: 0,
                session_id: self.shared.session_id,
                stream_id: self.shared.stream_id,
                echo_timestamp: now_ns,
                reception_delta: 0,
                receiver_id: self.receiver_id,
            };
            let mut rttm_buf = [0u8; RTTM_HEADER_LENGTH];
            probe.encode(&mut rttm_buf);
            for &(t_idx, ctrl_addr) in &self.transports {
                self.endpoint.send_to_at(t_idx, &rttm_buf, ctrl_addr, now_ns);
            }
            self.congestion_control.on_rtt_measurement_sent(now_ns);
            work_count += 1;
        }

        if self.shared.receiver_release_triggered.load(Ordering::Acquire) {
            self.shared.receiver_released.store(true, Ordering::Release);
        }

        work_count
    }

    fn send_status_message(&mut self, consumption_pos: i64, window_length: i32, now_ns: i64) {
        let bits = self.shared.position_bits_to_shift;
        let tid = compute_term_id_from_position(consumption_pos, bits, self.shared.initial_term_id);
        let toff = compute_term_offset_from_position(consumption_pos, bits);
        let eos_pos = end_of_stream_position(self.shared.raw_log.meta_data());
        let flags = if self.shared.is_end_of_stream.load(Ordering::Acquire) && consumption_pos >= eos_pos
        {
            SM_EOS_FLAG
        } else {
            0
        };

        let sm = StatusMessageFrame {
            flags,
            session_id: self.shared.session_id,
            stream_id: self.shared.stream_id,
            consumption_term_id: tid,
            consumption_term_offset: toff,
            receiver_window: window_length,
            receiver_id: self.receiver_id,
            group_tag: self.group_tag,
        };
        let mut buf = [0u8; SM_HEADER_LENGTH_WITH_GROUP_TAG];
        let len = sm.encode(&mut buf);
        self.transports.retain(|(tid, _)| self.endpoint.has_transport(*tid));
        let active_len = self.transports.len() as i32;
        if self.shared.active_transport_count.load(Ordering::Relaxed) != active_len
            && self.shared.active_transport_count.swap(active_len, Ordering::AcqRel) != active_len
        {
            set_active_transport_count(self.shared.raw_log.meta_data(), active_len);
        }
        for &(t_idx, ctrl_addr) in &self.transports {
            self.endpoint.send_to_at(t_idx, &buf[..len], ctrl_addr, now_ns);
        }
        self.status_messages_sent.increment();
        self.last_sm_position = consumption_pos;
        self.time_of_last_sm_ns = now_ns;
        debug_assert!(len == SM_HEADER_LENGTH || len == SM_HEADER_LENGTH_WITH_GROUP_TAG);
    }
}

/// Conductor-thread owned state for a publication image.
pub struct PublicationImageConductor {
    pub shared: Arc<PublicationImageShared>,
    pub endpoint: Arc<ReceiveChannelEndpoint>,
    pub control_address: SocketAddr,
    pub transport_index: usize,
    pub state: ImageState,
    pub reached_end_of_life: bool,
    pub clean_position: i64,
    pub image_liveness_timeout_ns: u64,
    pub untethered_window_limit_timeout_ns: u64,
    pub untethered_linger_timeout_ns: i64,
    pub untethered_resting_timeout_ns: u64,
    pub time_of_last_state_change_ns: i64,
    cached_subscribers: Vec<SubscriberPosition>,
    cached_sub_version: u64,
}

impl PublicationImageConductor {
    #[allow(clippy::too_many_arguments)]
    pub fn create_pair(
        correlation_id: i64,
        endpoint: Arc<ReceiveChannelEndpoint>,
        transport_index: usize,
        control_address: SocketAddr,
        session_id: i32,
        stream_id: i32,
        initial_term_id: i32,
        active_term_id: i32,
        term_offset: i32,
        term_length: usize,
        mtu_length: usize,
        is_reliable: bool,
        is_sparse: bool,
        untethered_window_limit_timeout_ns: u64,
        untethered_linger_timeout_ns: i64,
        untethered_resting_timeout_ns: u64,
        raw_log: MappedRawLog,
        loss_detector: LossDetector,
        congestion_control: Box<dyn CongestionControl>,
        subscriber_positions: Vec<SubscriberPosition>,
        hwm_position: AtomicCounter,
        rebuild_position: AtomicCounter,
        rcv_naks_sent: AtomicCounter,
        source_identity: String,
        receiver_id: i64,
        group_tag: Option<i64>,
        ctx: &Context,
        system_counters: &SystemCounters,
        loss_report: Arc<LossReport>,
        now_ns: i64,
    ) -> (Self, PublicationImageReceiver) {
        check_term_length(term_length).expect("invalid term_length in PublicationImageConductor");
        let meta = raw_log.meta_data();
        initialise_tail_counters(meta, initial_term_id, active_term_id, term_offset);
        let eff_rcv_wnd = congestion_control.initial_window_length();

        metadata_init(
            meta,
            i64::MAX,
            1,
            1,
            correlation_id,
            initial_term_id,
            mtu_length as i32,
            term_length as i32,
            ctx.file_page_size() as i32,
            0,
            eff_rcv_wnd as i32,
            0,
            ctx.os_default_socket_sndbuf_length() as i32,
            ctx.os_max_socket_sndbuf_length() as i32,
            endpoint.udp_channel.socket_rcvbuf_length as i32,
            ctx.os_default_socket_rcvbuf_length() as i32,
            ctx.os_max_socket_rcvbuf_length() as i32,
            0,
            session_id,
            stream_id,
            -1,
            -1,
            0,
            untethered_window_limit_timeout_ns as i64,
            untethered_linger_timeout_ns,
            untethered_resting_timeout_ns as i64,
            false,
            false,
            true,
            is_reliable,
            is_sparse,
            true,
            false,
            true,
            LOG_BUFFER_TYPE_PUBLICATION_IMAGE,
        );
        set_is_connected(meta, true);
        set_active_transport_count(meta, 1);

        let pos_bits = position_bits_to_shift(term_length);
        let init_pos = compute_position(active_term_id, term_offset, pos_bits, initial_term_id);
        hwm_position.set_ordered(init_pos);
        rebuild_position.set_ordered(init_pos);

        let shared = Arc::new(PublicationImageShared {
            correlation_id,
            session_id,
            stream_id,
            initial_term_id,
            term_length,
            mtu_length,
            term_length_mask: term_length - 1,
            position_bits_to_shift: pos_bits,
            is_reliable,
            source_identity,
            raw_log,
            hwm_position,
            rebuild_position,
            rcv_naks_sent,
            subscriber_positions: Mutex::new(subscriber_positions),
            subscriber_version: AtomicU64::new(0),
            time_of_last_packet_ns: AtomicI64::new(now_ns),
            clean_position: AtomicI64::new(init_pos),
            active_transport_count: AtomicI32::new(1),
            is_end_of_stream: AtomicBool::new(false),
            is_revoked: AtomicBool::new(false),
            receiver_release_triggered: AtomicBool::new(false),
            receiver_released: AtomicBool::new(false),
        });

        let receiver = PublicationImageReceiver::new(
            Arc::clone(&shared),
            Arc::clone(&endpoint),
            control_address,
            transport_index,
            loss_detector,
            congestion_control,
            receiver_id,
            group_tag,
            init_pos,
            ctx,
            system_counters,
            loss_report,
            now_ns,
        );

        let conductor = Self {
            shared,
            endpoint,
            control_address,
            transport_index,
            state: ImageState::Active,
            reached_end_of_life: false,
            clean_position: init_pos,
            image_liveness_timeout_ns: ctx.image_liveness_timeout_ns(),
            untethered_window_limit_timeout_ns,
            untethered_linger_timeout_ns,
            untethered_resting_timeout_ns,
            time_of_last_state_change_ns: now_ns,
            cached_subscribers: Vec::new(),
            cached_sub_version: u64::MAX,
        };

        (conductor, receiver)
    }

    pub fn add_subscriber(&self, sp: SubscriberPosition) {
        let mut subs = self
            .shared
            .subscriber_positions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        subs.push(sp);
        self.shared.subscriber_version.fetch_add(1, Ordering::Release);
    }

    pub fn remove_subscriber(&self, subscription_registration_id: i64) -> Option<SubscriberPosition> {
        let mut subs = self
            .shared
            .subscriber_positions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pos = subs
            .iter()
            .position(|s| s.subscription_registration_id == subscription_registration_id)?;
        let removed = subs.remove(pos);
        self.shared.subscriber_version.fetch_add(1, Ordering::Release);
        Some(removed)
    }

    pub fn subscriber_count(&self) -> usize {
        self.shared
            .subscriber_positions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn reject(&mut self, now_ns: i64) {
        self.shared
            .receiver_release_triggered
            .store(true, Ordering::Release);
        self.state = ImageState::Linger;
        self.time_of_last_state_change_ns = now_ns;
    }

    pub fn clean_buffer_to_subscribers(&mut self) {
        sync_subscriber_cache(
            &self.shared,
            &mut self.cached_subscribers,
            &mut self.cached_sub_version,
        );
        let min_sub = self
            .cached_subscribers
            .iter()
            .filter(|s| s.is_active())
            .map(|s| s.position.get())
            .min()
            .unwrap_or(self.clean_position);
        let rebuild = self.shared.rebuild_position.get();
        let target = min_sub.min(rebuild);
        let prev_clean = self.clean_position;
        clean_log_buffer(
            self.shared.raw_log.term_buffers(),
            self.shared.term_length,
            self.shared.position_bits_to_shift,
            &mut self.clean_position,
            target,
        );
        if self.clean_position != prev_clean {
            self.shared
                .clean_position
                .store(self.clean_position, Ordering::Release);
        }
    }

    pub fn on_time_event(&mut self, now_ns: i64) -> usize {
        let mut work = 0usize;
        sync_subscriber_cache(
            &self.shared,
            &mut self.cached_subscribers,
            &mut self.cached_sub_version,
        );
        if self.cached_subscribers.iter().any(|s| !s.is_tether) {
            let rebuild = self.shared.rebuild_position.get();
            let half_term = (self.shared.term_length / 2) as i64;
            let mut subs = self
                .shared
                .subscriber_positions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let transitions = advance_untethered_subscriptions(
                &mut subs,
                rebuild,
                half_term,
                now_ns,
                self.untethered_window_limit_timeout_ns,
                self.untethered_linger_timeout_ns,
                self.untethered_resting_timeout_ns,
            );
            if transitions > 0 {
                let locked_ver = self
                    .shared
                    .subscriber_version
                    .fetch_add(1, Ordering::Release)
                    .wrapping_add(1);
                self.cached_subscribers.clear();
                self.cached_subscribers.extend_from_slice(&subs);
                self.cached_sub_version = locked_ver;
                let has_active = subs.iter().any(|s| s.is_active());
                set_is_connected(self.shared.raw_log.meta_data(), has_active);
                work += transitions;
            }
        }
        self.clean_buffer_to_subscribers();

        let last_pkt = self.shared.time_of_last_packet_ns.load(Ordering::Acquire);
        let no_subscribers = self.cached_subscribers.is_empty();
        let is_revoked = self.shared.is_revoked.load(Ordering::Acquire)
            || is_publication_revoked(self.shared.raw_log.meta_data());

        match self.state {
            ImageState::Active => {
                if no_subscribers
                    || is_revoked
                    || now_ns.saturating_sub(last_pkt) > self.image_liveness_timeout_ns as i64
                {
                    set_is_connected(self.shared.raw_log.meta_data(), false);
                    set_active_transport_count(self.shared.raw_log.meta_data(), 0);
                    self.state = ImageState::Drain;
                    self.time_of_last_state_change_ns = now_ns;
                    work += 1;
                }
            }
            ImageState::Drain => {
                let rebuild = self.shared.rebuild_position.get();
                let drained = self
                    .cached_subscribers
                    .iter()
                    .all(|s| !s.is_active() || s.position.get() >= rebuild);
                if is_revoked
                    || drained
                    || now_ns.saturating_sub(self.time_of_last_state_change_ns)
                        > self.image_liveness_timeout_ns as i64
                {
                    self.shared
                        .receiver_release_triggered
                        .store(true, Ordering::Release);
                    self.state = ImageState::Linger;
                    self.time_of_last_state_change_ns = now_ns;
                    work += 1;
                }
            }
            ImageState::Linger => {
                let receiver_released = self.shared.receiver_released.load(Ordering::Acquire);
                let timed_out = now_ns.saturating_sub(self.time_of_last_state_change_ns)
                    > self.image_liveness_timeout_ns as i64;
                if (receiver_released && no_subscribers) || timed_out {
                    self.state = ImageState::Done;
                    self.reached_end_of_life = true;
                    work += 1;
                }
            }
            ImageState::Done => {
                self.reached_end_of_life = true;
            }
        }

        work
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use aeron_common::concurrent::counters::{COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH};
    use aeron_common::concurrent::{AlignedBuffer, CountersManager};
    use aeron_common::logbuffer::descriptor::TERM_MIN_LENGTH;
    use aeron_common::protocol::CURRENT_VERSION;
    use aeron_common::SystemEpochClock;

    use crate::congestion_control::StaticWindowCongestionControl;
    use crate::loss_detector::StaticFeedbackDelayGenerator;
    use crate::raw_log::FileStoreLogFactory;
    use crate::udp_channel::UdpChannel;

    #[test]
    fn insert_packet_rejects_malformed_pad_and_multiframe_data_without_panic() {
        let dir = std::env::temp_dir().join(format!(
            "aeron-pub-img-reg-{}-{}",
            std::process::id(),
            aeron_common::bitutil::randomised_int64().unsigned_abs()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 128);
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 128);
        let mut cmgr = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();
        let sys = SystemCounters::new(&mut cmgr).unwrap();
        let mapped_bytes = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED);
        let ctx = Context::new();
        let factory = FileStoreLogFactory::new(
            &dir,
            4096,
            0,
            false,
            Arc::clone(ctx.error_handler()),
            mapped_bytes,
        )
        .unwrap();

        let udp = UdpChannel::parse("aeron:udp?endpoint=127.0.0.1:40123").unwrap();
        let status_ind = cmgr.allocate(1, &[0; 8], "rcv-ch").unwrap();
        let bytes_rx = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_RECEIVED);
        let invalid_pkts = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS);
        let ep = ReceiveChannelEndpoint::new_with_transport(
            udp,
            cmgr.atomic_counter(status_ind).unwrap(),
            &mut cmgr,
            None,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
            bytes_rx,
            invalid_pkts,
            None,
            Arc::from([]),
            Arc::from([]),
            Arc::clone(ctx.nano_clock()),
        )
        .unwrap();

        let hwm_id = cmgr.allocate(2, &[0; 8], "hwm").unwrap();
        let rbd_id = cmgr.allocate(3, &[0; 8], "rbd").unwrap();
        let nak_id = cmgr.allocate(4, &[0; 8], "naks").unwrap();
        let loss_report = LossReport::create(&dir, 4096, mapped_bytes).unwrap();
        let raw_log = factory.new_image(99, TERM_MIN_LENGTH, false).unwrap();

        let (_cond, mut rx) = PublicationImageConductor::create_pair(
            99,
            ep,
            0,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
            10,
            1001,
            1,
            1,
            0,
            TERM_MIN_LENGTH,
            1408,
            true,
            false,
            1_000_000_000,
            1_000_000_000,
            1_000_000_000,
            raw_log,
            LossDetector::new(Box::new(StaticFeedbackDelayGenerator::new(0, 1_000))),
            Box::new(StaticWindowCongestionControl::new(TERM_MIN_LENGTH, 32768)),
            Vec::new(),
            cmgr.atomic_counter(hwm_id).unwrap(),
            cmgr.atomic_counter(rbd_id).unwrap(),
            cmgr.atomic_counter(nak_id).unwrap(),
            "127.0.0.1:40123".to_string(),
            42,
            None,
            &ctx,
            &sys,
            loss_report,
            1_000,
        );
        // Set receiver window to cover whole term so [term_length - 32..term_length) is in window
        rx.next_sm_receiver_window_length = TERM_MIN_LENGTH;

        // 1. Multi-frame DATA packet with bogus 2nd frame_length must be rejected cleanly
        let mut multi = vec![0u8; 96];
        let mab = unsafe { AtomicBuffer::from_mut_slice(&mut multi) };
        DataHeader {
            frame_length: 64,
            version: CURRENT_VERSION,
            flags: 0xC0,
            header_type: HDR_TYPE_DATA,
            term_offset: 0,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(mab, 0);
        DataHeader {
            frame_length: 9999,
            version: CURRENT_VERSION,
            flags: 0xC0,
            header_type: HDR_TYPE_DATA,
            term_offset: 64,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(mab, 64);
        rx.insert_packet(
            &multi,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
            0,
            2_000,
        );
        assert_eq!(frame_length_volatile(rx.shared.raw_log.term_buffers()[0], 0), 0);

        // 2. Malformed 64B PAD packet with frame_length = 32 at (term_length - 32) must not OOB panic
        let mut pad64 = vec![0u8; 64];
        let pab = unsafe { AtomicBuffer::from_mut_slice(&mut pad64) };
        DataHeader {
            frame_length: DATA_HEADER_LENGTH as i32,
            version: CURRENT_VERSION,
            flags: 0xC0,
            header_type: HDR_TYPE_PAD,
            term_offset: (TERM_MIN_LENGTH - DATA_HEADER_LENGTH) as i32,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(pab, 0);
        rx.insert_packet(
            &pad64,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
            0,
            3_000,
        );
        assert_eq!(
            frame_length_volatile(
                rx.shared.raw_log.term_buffers()[0],
                TERM_MIN_LENGTH - DATA_HEADER_LENGTH
            ),
            DATA_HEADER_LENGTH as i32
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prevents_overlap_stale_rebuild_hijack_and_short_packet_panic() {
        let dir = std::env::temp_dir().join(format!(
            "aeron-pub-img-pi01-{}-{}",
            std::process::id(),
            aeron_common::bitutil::randomised_int64().unsigned_abs()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 128);
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 128);
        let mut cmgr = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();
        let sys = SystemCounters::new(&mut cmgr).unwrap();
        let mapped_bytes = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED);
        let ctx = Context::new();
        let factory = FileStoreLogFactory::new(
            &dir,
            4096,
            0,
            false,
            Arc::clone(ctx.error_handler()),
            mapped_bytes,
        )
        .unwrap();

        let primary_addr: SocketAddr = "127.0.0.1:40123".parse().unwrap();
        let spoof_addr: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        let udp = UdpChannel::parse("aeron:udp?endpoint=127.0.0.1:40123").unwrap();
        let status_ind = cmgr.allocate(1, &[0; 8], "rcv-ch").unwrap();
        let ep = ReceiveChannelEndpoint::new_with_transport(
            udp,
            cmgr.atomic_counter(status_ind).unwrap(),
            &mut cmgr,
            None,
            primary_addr,
            sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_RECEIVED),
            sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS),
            None,
            Arc::from([]),
            Arc::from([]),
            Arc::clone(ctx.nano_clock()),
        )
        .unwrap();

        let hwm_id = cmgr.allocate(2, &[0; 8], "hwm").unwrap();
        let rbd_id = cmgr.allocate(3, &[0; 8], "rbd").unwrap();
        let nak_id = cmgr.allocate(4, &[0; 8], "naks").unwrap();
        let loss_report = LossReport::create(&dir, 4096, mapped_bytes).unwrap();
        let raw_log = factory.new_image(99, TERM_MIN_LENGTH, false).unwrap();

        let (_cond, mut rx) = PublicationImageConductor::create_pair(
            99,
            ep,
            0,
            primary_addr,
            10,
            1001,
            1,
            1,
            0,
            TERM_MIN_LENGTH,
            1408,
            true,
            false,
            1_000_000_000,
            1_000_000_000,
            1_000_000_000,
            raw_log,
            LossDetector::new(Box::new(StaticFeedbackDelayGenerator::new(0, 1_000))),
            Box::new(StaticWindowCongestionControl::new(TERM_MIN_LENGTH, 32768)),
            Vec::new(),
            cmgr.atomic_counter(hwm_id).unwrap(),
            cmgr.atomic_counter(rbd_id).unwrap(),
            cmgr.atomic_counter(nak_id).unwrap(),
            "127.0.0.1:40123".to_string(),
            42,
            None,
            &ctx,
            &sys,
            loss_report,
            1_000,
        );
        rx.next_sm_receiver_window_length = TERM_MIN_LENGTH;

        // PI-02: 4-byte short packet returns without panicking.
        rx.insert_packet(&[0u8; 4], spoof_addr, 0, 1_100);
        assert_eq!(rx.shared.time_of_last_packet_ns.load(Ordering::Acquire), 1_000);

        // Insert frame A at offset 64 (length 64, payload 0x41) out-of-order first.
        let mut pkt_a = vec![0x41u8; 64];
        let ab_a = unsafe { AtomicBuffer::from_mut_slice(&mut pkt_a) };
        DataHeader {
            frame_length: 64,
            version: CURRENT_VERSION,
            flags: 0xC0,
            header_type: HDR_TYPE_DATA,
            term_offset: 64,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(ab_a, 0);
        rx.insert_packet(&pkt_a, primary_addr, 0, 2_000);
        assert_eq!(frame_length_volatile(rx.shared.raw_log.term_buffers()[0], 64), 64);

        // PI-01: Overlapping frame B at offset 32 with declared length 64 overlaps [64..96) and must be dropped!
        let mut pkt_b = vec![0x42u8; 64];
        let ab_b = unsafe { AtomicBuffer::from_mut_slice(&mut pkt_b) };
        DataHeader {
            frame_length: 64,
            version: CURRENT_VERSION,
            flags: 0xC0,
            header_type: HDR_TYPE_DATA,
            term_offset: 32,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(ab_b, 0);
        rx.insert_packet(&pkt_b, spoof_addr, 0, 2_500);
        assert_eq!(frame_length_volatile(rx.shared.raw_log.term_buffers()[0], 64), 64);
        assert_eq!(frame_length_volatile(rx.shared.raw_log.term_buffers()[0], 32), 0);

        // Mismatched SETUP geometry ignored and does not advance time_of_last_packet_ns from rejected spoof packet.
        let mut bad_setup = [0u8; aeron_common::protocol::SETUP_HEADER_LENGTH];
        aeron_common::protocol::SetupFrame {
            flags: 0,
            term_offset: 0,
            session_id: 10,
            stream_id: 1001,
            initial_term_id: 1,
            active_term_id: 1,
            term_length: (TERM_MIN_LENGTH * 2) as i32,
            mtu_length: 1408,
            ttl: 0,
        }
        .encode(&mut bad_setup);
        rx.insert_packet(&bad_setup, spoof_addr, 0, 3_000);
        assert_eq!(rx.shared.time_of_last_packet_ns.load(Ordering::Acquire), 2_000);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
