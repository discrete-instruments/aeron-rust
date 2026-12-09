use std::net::SocketAddr;

use aeron_common::bitutil::parse_duration_ns;
use aeron_common::channel_uri::FLOW_CONTROL_PARAM_NAME;
use aeron_common::error::{AeronError, Result};
use aeron_common::logbuffer::descriptor::compute_position;

use crate::udp_channel::UdpChannel;

pub trait FlowControl: Send {
    fn initialize(
        &mut self,
        initial_term_id: i32,
        term_buffer_length: usize,
        position_bits_to_shift: usize,
    );

    #[allow(clippy::too_many_arguments)]
    fn on_status_message(
        &mut self,
        term_id: i32,
        term_offset: i32,
        receiver_window: i32,
        receiver_id: i64,
        group_tag: Option<i64>,
        src_addr: SocketAddr,
        current_limit: i64,
        sender_position: i64,
        now_ns: i64,
    ) -> i64;

    fn on_setup(&mut self, sender_limit: i64, sender_position: i64, now_ns: i64) -> i64;

    fn on_idle(&mut self, now_ns: i64, sender_limit: i64, sender_position: i64, is_eos: bool) -> i64;

    fn has_required_receivers(&self) -> bool;

    fn max_retransmits(&self) -> usize {
        0
    }

    fn accepts_status_message(&self, _group_tag: Option<i64>) -> bool {
        true
    }

    fn on_receiver_eos(&mut self, _receiver_id: i64, current_limit: i64, _sender_position: i64) -> i64 {
        current_limit
    }
}

pub struct UnicastFlowControl {
    initial_term_id: i32,
    position_bits_to_shift: usize,
}

impl UnicastFlowControl {
    pub fn new() -> Self {
        Self {
            initial_term_id: 0,
            position_bits_to_shift: 16,
        }
    }
}

impl Default for UnicastFlowControl {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowControl for UnicastFlowControl {
    fn initialize(
        &mut self,
        initial_term_id: i32,
        _term_buffer_length: usize,
        position_bits_to_shift: usize,
    ) {
        self.initial_term_id = initial_term_id;
        self.position_bits_to_shift = position_bits_to_shift;
    }

    #[allow(clippy::too_many_arguments)]
    fn on_status_message(
        &mut self,
        term_id: i32,
        term_offset: i32,
        receiver_window: i32,
        _receiver_id: i64,
        _group_tag: Option<i64>,
        _src_addr: SocketAddr,
        current_limit: i64,
        _sender_position: i64,
        _now_ns: i64,
    ) -> i64 {
        let pos = compute_position(
            term_id,
            term_offset,
            self.position_bits_to_shift,
            self.initial_term_id,
        );
        current_limit.max(pos + receiver_window as i64)
    }

    fn on_setup(&mut self, sender_limit: i64, _sender_position: i64, _now_ns: i64) -> i64 {
        sender_limit
    }

    fn on_idle(
        &mut self,
        _now_ns: i64,
        sender_limit: i64,
        _sender_position: i64,
        _is_eos: bool,
    ) -> i64 {
        sender_limit
    }

    fn has_required_receivers(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MulticastStrategy {
    Max,
    Min,
    Tagged,
}

#[derive(Debug, Clone)]
struct ReceiverState {
    receiver_id: i64,
    last_position: i64,
    last_position_plus_window: i64,
    time_of_last_sm_ns: i64,
}

pub struct MulticastFlowControl {
    strategy: MulticastStrategy,
    group_tag: Option<i64>,
    group_min_size: usize,
    receiver_timeout_ns: u64,
    initial_term_id: i32,
    position_bits_to_shift: usize,
    receivers: Vec<ReceiverState>,
    last_setup_ns: i64,
}

impl MulticastFlowControl {
    pub fn new(
        strategy: MulticastStrategy,
        group_tag: Option<i64>,
        group_min_size: usize,
        receiver_timeout_ns: u64,
    ) -> Self {
        let eff_tag = if strategy == MulticastStrategy::Tagged {
            Some(group_tag.unwrap_or(0))
        } else {
            group_tag
        };
        Self {
            strategy,
            group_tag: eff_tag,
            group_min_size,
            receiver_timeout_ns,
            initial_term_id: 0,
            position_bits_to_shift: 16,
            receivers: Vec::new(),
            last_setup_ns: 0,
        }
    }

    fn compute_limit(&self, current_limit: i64, sender_position: i64) -> i64 {
        if self.receivers.is_empty() {
            return sender_position.max(current_limit);
        }
        match self.strategy {
            MulticastStrategy::Max => {
                let mut max_limit = sender_position;
                for r in &self.receivers {
                    max_limit = max_limit.max(r.last_position_plus_window);
                }
                max_limit
            }
            MulticastStrategy::Min | MulticastStrategy::Tagged => {
                if self.receivers.len() < self.group_min_size {
                    return current_limit;
                }
                let mut min_limit = i64::MAX;
                for r in &self.receivers {
                    min_limit = min_limit.min(r.last_position_plus_window);
                }
                sender_position.max(min_limit)
            }
        }
    }
}

impl FlowControl for MulticastFlowControl {
    fn initialize(
        &mut self,
        initial_term_id: i32,
        _term_buffer_length: usize,
        position_bits_to_shift: usize,
    ) {
        self.initial_term_id = initial_term_id;
        self.position_bits_to_shift = position_bits_to_shift;
    }

    fn accepts_status_message(&self, group_tag: Option<i64>) -> bool {
        if self.strategy == MulticastStrategy::Tagged {
            if let Some(expected_tag) = self.group_tag {
                return group_tag == Some(expected_tag);
            }
        }
        true
    }

    fn on_receiver_eos(&mut self, receiver_id: i64, current_limit: i64, sender_position: i64) -> i64 {
        let before = self.receivers.len();
        self.receivers.retain(|r| r.receiver_id != receiver_id);
        if self.receivers.len() != before {
            self.compute_limit(current_limit, sender_position)
        } else {
            current_limit
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_status_message(
        &mut self,
        term_id: i32,
        term_offset: i32,
        receiver_window: i32,
        receiver_id: i64,
        group_tag: Option<i64>,
        _src_addr: SocketAddr,
        current_limit: i64,
        sender_position: i64,
        now_ns: i64,
    ) -> i64 {
        if !self.accepts_status_message(group_tag) {
            return current_limit;
        }

        let pos = compute_position(
            term_id,
            term_offset,
            self.position_bits_to_shift,
            self.initial_term_id,
        );
        let pos_plus_wnd = pos + receiver_window as i64;

        if let Some(r) = self.receivers.iter_mut().find(|r| r.receiver_id == receiver_id) {
            r.last_position = r.last_position.max(pos);
            r.last_position_plus_window = pos_plus_wnd;
            r.time_of_last_sm_ns = now_ns;
        } else {
            self.receivers.push(ReceiverState {
                receiver_id,
                last_position: pos,
                last_position_plus_window: pos_plus_wnd,
                time_of_last_sm_ns: now_ns,
            });
        }

        self.compute_limit(current_limit, sender_position)
    }

    fn on_setup(&mut self, sender_limit: i64, _sender_position: i64, now_ns: i64) -> i64 {
        self.last_setup_ns = now_ns;
        sender_limit
    }

    fn on_idle(
        &mut self,
        now_ns: i64,
        sender_limit: i64,
        sender_position: i64,
        _is_eos: bool,
    ) -> i64 {
        let timeout = self.receiver_timeout_ns as i64;
        let before = self.receivers.len();
        self.receivers
            .retain(|r| now_ns.saturating_sub(r.time_of_last_sm_ns) <= timeout);
        if self.receivers.len() != before {
            self.compute_limit(sender_limit, sender_position)
        } else {
            sender_limit
        }
    }

    fn has_required_receivers(&self) -> bool {
        match self.strategy {
            MulticastStrategy::Max => !self.receivers.is_empty(),
            MulticastStrategy::Min | MulticastStrategy::Tagged => {
                self.receivers.len() >= self.group_min_size
            }
        }
    }
}

pub fn create_flow_control(
    channel: &UdpChannel,
    default_receiver_timeout_ns: u64,
) -> Result<Box<dyn FlowControl>> {
    let is_multi_dest = channel.is_multicast
        || channel.has_explicit_control
        || channel.is_manual_control_mode();
    let Some(fc_str) = channel.channel_uri.get(FLOW_CONTROL_PARAM_NAME) else {
        return if is_multi_dest {
            Ok(Box::new(MulticastFlowControl::new(
                MulticastStrategy::Max,
                None,
                0,
                default_receiver_timeout_ns,
            )))
        } else {
            Ok(Box::new(UnicastFlowControl::new()))
        };
    };

    let mut parts = fc_str.split(',');
    let kind = parts.next().unwrap_or("");
    let mut group_tag: Option<i64> = None;
    let mut group_min_size: usize = 0;
    let mut timeout_ns = default_receiver_timeout_ns;

    for part in parts {
        if let Some(g) = part.strip_prefix("g:") {
            if let Some((tag_s, sz_s)) = g.split_once('/') {
                if !tag_s.is_empty() {
                    group_tag = Some(tag_s.parse::<i64>().map_err(|_| {
                        AeronError::InvalidChannel(format!("invalid fc group tag: {fc_str}"))
                    })?);
                }
                group_min_size = sz_s.parse::<usize>().map_err(|_| {
                    AeronError::InvalidChannel(format!("invalid fc group size: {fc_str}"))
                })?;
            } else {
                group_tag = Some(g.parse::<i64>().map_err(|_| {
                    AeronError::InvalidChannel(format!("invalid fc group tag: {fc_str}"))
                })?);
            }
        } else if let Some(t) = part.strip_prefix("t:") {
            timeout_ns = parse_duration_ns(t)?;
        } else if !part.is_empty() {
            return Err(AeronError::InvalidChannel(format!(
                "unknown fc parameter '{part}' in {fc_str}"
            )));
        }
    }

    if !is_multi_dest && matches!(kind, "max" | "min" | "tagged") {
        return Err(AeronError::InvalidChannel(format!(
            "multicast flow control strategy '{kind}' not supported on unicast channel: {}",
            channel.uri_str
        )));
    }

    match kind {
        "unicast" => Ok(Box::new(UnicastFlowControl::new())),
        "max" => Ok(Box::new(MulticastFlowControl::new(
            MulticastStrategy::Max,
            group_tag,
            group_min_size,
            timeout_ns,
        ))),
        "min" => Ok(Box::new(MulticastFlowControl::new(
            MulticastStrategy::Min,
            group_tag,
            group_min_size,
            timeout_ns,
        ))),
        "tagged" => Ok(Box::new(MulticastFlowControl::new(
            MulticastStrategy::Tagged,
            group_tag,
            group_min_size,
            timeout_ns,
        ))),
        other => Err(AeronError::InvalidChannel(format!(
            "unknown flow control strategy: {other}"
        ))),
    }
}
