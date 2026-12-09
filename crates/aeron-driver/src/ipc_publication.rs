use aeron_common::concurrent::AtomicCounter;
use aeron_common::logbuffer::descriptor::{
    compute_position, end_of_stream_position, index_by_term_count, initialise_tail_counters,
    is_publication_revoked, metadata_init, position_bits_to_shift, raw_tail_volatile,
    set_end_of_stream_position, set_is_connected, set_is_publication_revoked, term_id,
    term_offset, LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION, LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION,
};
use aeron_common::logbuffer::term_unblocker::unblock_log_buffer;

use crate::context::Context;
use crate::raw_log::{clean_log_buffer, MappedRawLog};
use crate::system_counters::SystemCounters;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcPublicationState {
    Active,
    Drain,
    Linger,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TetherState {
    Active,
    Linger,
    Resting,
}

#[derive(Debug, Clone)]
pub struct SubscriberPosition {
    pub subscription_registration_id: i64,
    pub position: AtomicCounter,
    pub is_tether: bool,
    pub is_rejoin: bool,
    pub state: TetherState,
    pub time_of_last_update_ns: i64,
    pub untethered_window_limit_timeout_ns: Option<u64>,
    pub untethered_linger_timeout_ns: Option<i64>,
    pub untethered_resting_timeout_ns: Option<u64>,
}

impl SubscriberPosition {
    pub fn new(
        subscription_registration_id: i64,
        position: AtomicCounter,
        is_tether: bool,
        is_rejoin: bool,
        now_ns: i64,
    ) -> Self {
        Self {
            subscription_registration_id,
            position,
            is_tether,
            is_rejoin,
            state: TetherState::Active,
            time_of_last_update_ns: now_ns,
            untethered_window_limit_timeout_ns: None,
            untethered_linger_timeout_ns: None,
            untethered_resting_timeout_ns: None,
        }
    }

    pub fn with_untethered_timeouts(
        mut self,
        window_limit_ns: Option<u64>,
        linger_ns: Option<i64>,
        resting_ns: Option<u64>,
    ) -> Self {
        self.untethered_window_limit_timeout_ns = window_limit_ns;
        self.untethered_linger_timeout_ns = linger_ns;
        self.untethered_resting_timeout_ns = resting_ns;
        self
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.state == TetherState::Active
    }
}

/// Advances untethered subscription tether state (`Active -> Linger -> Resting -> Active`).
pub fn advance_untethered_subscriptions(
    subs: &mut [SubscriberPosition],
    limit_ref_position: i64,
    window_length: i64,
    now_ns: i64,
    window_limit_timeout_ns: u64,
    linger_timeout_ns: i64,
    resting_timeout_ns: u64,
) -> usize {
    let mut transitions = 0usize;

    for s in subs.iter_mut() {
        if s.is_tether {
            continue;
        }
        let win_ns = s
            .untethered_window_limit_timeout_ns
            .unwrap_or(window_limit_timeout_ns);
        let raw_linger_ns = s
            .untethered_linger_timeout_ns
            .unwrap_or(linger_timeout_ns);
        let eff_linger = if raw_linger_ns < 0 {
            win_ns as i64
        } else {
            raw_linger_ns
        };
        let rest_ns = s
            .untethered_resting_timeout_ns
            .unwrap_or(resting_timeout_ns);

        match s.state {
            TetherState::Active => {
                let threshold = window_length.saturating_sub(window_length >> 2);
                if limit_ref_position.saturating_sub(s.position.get()) >= threshold {
                    if now_ns.saturating_sub(s.time_of_last_update_ns) >= win_ns as i64 {
                        s.state = if eff_linger == 0 {
                            TetherState::Resting
                        } else {
                            TetherState::Linger
                        };
                        s.time_of_last_update_ns = now_ns;
                        transitions += 1;
                    }
                } else {
                    s.time_of_last_update_ns = now_ns;
                }
            }
            TetherState::Linger => {
                if now_ns.saturating_sub(s.time_of_last_update_ns) >= eff_linger {
                    s.state = TetherState::Resting;
                    s.time_of_last_update_ns = now_ns;
                    transitions += 1;
                }
            }
            TetherState::Resting => {
                if now_ns.saturating_sub(s.time_of_last_update_ns) >= rest_ns as i64
                    && s.is_rejoin
                {
                    s.position.set_ordered(limit_ref_position);
                    s.state = TetherState::Active;
                    s.time_of_last_update_ns = now_ns;
                    transitions += 1;
                }
            }
        }
    }

    transitions
}

pub struct IpcPublicationParams {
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

pub struct IpcPublication {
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
    pub trip_gain: usize,
    pub is_exclusive: bool,
    pub raw_log: MappedRawLog,
    pub pub_pos: AtomicCounter,
    pub pub_limit: AtomicCounter,
    pub subscriber_positions: Vec<SubscriberPosition>,
    pub ref_count: usize,
    pub state: IpcPublicationState,
    pub reached_end_of_life: bool,
    pub consumer_position: i64,
    pub last_consumer_position: i64,
    pub last_producer_position: i64,
    last_pub_pos: i64,
    pub time_of_last_consumer_change_ns: i64,
    pub time_of_last_producer_change_ns: i64,
    pub trip_limit: i64,
    pub clean_position: i64,
    pub linger_deadline_ns: i64,
    pub linger_timeout_ns: u64,
    pub unblock_timeout_ns: u64,
    pub untethered_window_limit_timeout_ns: u64,
    pub untethered_linger_timeout_ns: i64,
    pub untethered_resting_timeout_ns: u64,
    pub image_liveness_timeout_ns: u64,
    pub signal_eos: bool,
    unblocked_publications: AtomicCounter,
    publications_revoked: AtomicCounter,
}

impl IpcPublication {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registration_id: i64,
        channel: String,
        ctx: &Context,
        session_id: i32,
        stream_id: i32,
        pub_pos: AtomicCounter,
        pub_limit: AtomicCounter,
        raw_log: MappedRawLog,
        is_exclusive: bool,
        params: &IpcPublicationParams,
        system_counters: &SystemCounters,
        now_ns: i64,
    ) -> Self {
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
            0,
            ctx.os_default_socket_sndbuf_length() as i32,
            ctx.os_max_socket_sndbuf_length() as i32,
            0,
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

        Self {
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
            trip_gain: params.publication_window_length >> 3,
            is_exclusive,
            raw_log,
            pub_pos,
            pub_limit,
            subscriber_positions: Vec::new(),
            ref_count: 1,
            state: IpcPublicationState::Active,
            reached_end_of_life: false,
            consumer_position: init_pos,
            last_consumer_position: init_pos,
            last_producer_position: init_pos,
            last_pub_pos: init_pos,
            time_of_last_consumer_change_ns: now_ns,
            time_of_last_producer_change_ns: now_ns,
            trip_limit: init_pos,
            clean_position: init_pos,
            linger_deadline_ns: 0,
            linger_timeout_ns: params.linger_timeout_ns,
            unblock_timeout_ns: ctx.publication_unblock_timeout_ns(),
            untethered_window_limit_timeout_ns: params.untethered_window_limit_timeout_ns,
            untethered_linger_timeout_ns: params.untethered_linger_timeout_ns,
            untethered_resting_timeout_ns: params.untethered_resting_timeout_ns,
            image_liveness_timeout_ns: ctx.image_liveness_timeout_ns(),
            signal_eos: params.signal_eos,
            unblocked_publications: system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS),
            publications_revoked: system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED),
        }
    }

    pub fn producer_position(&self) -> i64 {
        let meta = self.raw_log.meta_data();
        let active_count = aeron_common::logbuffer::descriptor::active_term_count(meta);
        let idx = index_by_term_count(active_count);
        let raw_tail = raw_tail_volatile(meta, idx);
        let tid = term_id(raw_tail);
        let toff = term_offset(raw_tail, self.term_buffer_length as i32);
        compute_position(tid, toff, self.position_bits_to_shift, self.initial_term_id)
    }

    pub fn join_position(&self) -> i64 {
        let mut min_pos = self.producer_position();
        for sp in &self.subscriber_positions {
            if sp.is_active() {
                min_pos = min_pos.min(sp.position.get());
            }
        }
        min_pos
    }

    pub fn add_subscriber(&mut self, sp: SubscriberPosition) {
        self.subscriber_positions.push(sp);
        self.update_connected_status();
    }

    pub fn remove_subscriber(&mut self, subscription_registration_id: i64) -> Option<SubscriberPosition> {
        let pos = self
            .subscriber_positions
            .iter()
            .position(|s| s.subscription_registration_id == subscription_registration_id)?;
        let removed = self.subscriber_positions.remove(pos);
        self.update_connected_status();
        Some(removed)
    }

    pub fn update_connected_status(&self) {
        let has_active = self.subscriber_positions.iter().any(|s| s.is_active());
        set_is_connected(self.raw_log.meta_data(), has_active);
    }

    pub fn update_pub_pos_and_lmt(&mut self) -> usize {
        if self.state != IpcPublicationState::Active {
            return 0;
        }
        let mut work_count = 0usize;
        let producer_pos = self.producer_position();
        if producer_pos != self.last_pub_pos {
            self.pub_pos.set_ordered(producer_pos);
            self.last_pub_pos = producer_pos;
        }

        let has_working = self.subscriber_positions.iter().any(|s| s.is_active());
        if has_working {
            let mut min_sub_pos = i64::MAX;
            let mut max_sub_pos = self.consumer_position;
            for s in &self.subscriber_positions {
                if s.is_active() {
                    let p = s.position.get();
                    min_sub_pos = min_sub_pos.min(p);
                    max_sub_pos = max_sub_pos.max(p);
                }
            }

            let new_limit = min_sub_pos + self.term_window_length as i64;
            if new_limit > self.trip_limit {
                clean_log_buffer(
                    self.raw_log.term_buffers(),
                    self.term_buffer_length,
                    self.position_bits_to_shift,
                    &mut self.clean_position,
                    min_sub_pos,
                );
                self.pub_limit.set_ordered(new_limit);
                self.trip_limit = new_limit + self.trip_gain as i64;
                work_count += 1;
            }
            self.consumer_position = max_sub_pos;
        } else if self.pub_limit.get() > self.consumer_position {
            self.pub_limit.set_ordered(self.consumer_position);
            self.trip_limit = self.consumer_position;
            clean_log_buffer(
                self.raw_log.term_buffers(),
                self.term_buffer_length,
                self.position_bits_to_shift,
                &mut self.clean_position,
                self.consumer_position,
            );
            work_count += 1;
        }

        work_count
    }

    pub fn dec_ref(&mut self, revoke: bool, now_ns: i64) {
        if self.ref_count > 0 {
            self.ref_count -= 1;
        }
        if self.ref_count == 0 && self.state == IpcPublicationState::Active {
            if revoke {
                self.revoke(now_ns);
            } else {
                let eos = self.producer_position();
                if self.signal_eos {
                    set_end_of_stream_position(self.raw_log.meta_data(), eos);
                }
                self.state = IpcPublicationState::Drain;
                self.linger_deadline_ns = now_ns + self.linger_timeout_ns as i64;
            }
        }
    }

    pub fn revoke(&mut self, now_ns: i64) {
        if !is_publication_revoked(self.raw_log.meta_data()) {
            set_is_publication_revoked(self.raw_log.meta_data(), true);
            self.publications_revoked.increment();
        }
        let eos = self.producer_position();
        if end_of_stream_position(self.raw_log.meta_data()) == i64::MAX {
            set_end_of_stream_position(self.raw_log.meta_data(), eos);
        }
        self.state = IpcPublicationState::Linger;
        self.linger_deadline_ns = now_ns + self.linger_timeout_ns as i64;
    }

    pub fn on_time_event(&mut self, now_ns: i64) -> usize {
        let mut work = 0usize;
        let prod_pos = self.producer_position();
        if prod_pos != self.last_producer_position {
            self.last_producer_position = prod_pos;
            self.time_of_last_producer_change_ns = now_ns;
        }
        if self.consumer_position != self.last_consumer_position {
            self.last_consumer_position = self.consumer_position;
            self.time_of_last_consumer_change_ns = now_ns;
        }

        let transitions = advance_untethered_subscriptions(
            &mut self.subscriber_positions,
            prod_pos,
            self.term_window_length as i64,
            now_ns,
            self.untethered_window_limit_timeout_ns,
            self.untethered_linger_timeout_ns,
            self.untethered_resting_timeout_ns,
        );
        if transitions > 0 {
            self.update_connected_status();
            work += self.update_pub_pos_and_lmt() + transitions;
        }

        // Unblock stuck concurrent publication if producer died mid-frame
        if !self.is_exclusive
            && self.state == IpcPublicationState::Active
            && prod_pos > self.consumer_position
            && now_ns.saturating_sub(self.time_of_last_consumer_change_ns)
                >= self.unblock_timeout_ns as i64
            && unblock_log_buffer(
                self.raw_log.term_buffers(),
                self.raw_log.meta_data(),
                self.consumer_position,
                self.term_buffer_length,
            )
        {
            self.unblocked_publications.increment();
            work += 1;
        }

        match self.state {
            IpcPublicationState::Active => {}
            IpcPublicationState::Drain => {
                let mut all_drained = true;
                for s in &self.subscriber_positions {
                    if s.is_active() && s.position.get() < prod_pos {
                        all_drained = false;
                        break;
                    }
                }
                if all_drained || now_ns >= self.linger_deadline_ns {
                    self.state = IpcPublicationState::Linger;
                    self.linger_deadline_ns = now_ns + self.linger_timeout_ns as i64;
                    work += 1;
                }
            }
            IpcPublicationState::Linger => {
                if now_ns >= self.linger_deadline_ns {
                    self.state = IpcPublicationState::Done;
                    self.reached_end_of_life = true;
                    work += 1;
                }
            }
            IpcPublicationState::Done => {
                self.reached_end_of_life = true;
            }
        }

        work
    }
}
