use aeron_common::channel_uri::CONGESTION_CONTROL_PARAM_NAME;
use aeron_common::error::{AeronError, Result};

use crate::context::receiver_window_length;
use crate::udp_channel::UdpChannel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionOutcome {
    pub receiver_window_length: usize,
    pub force_status_message: bool,
}

pub trait CongestionControl: Send {
    fn initial_window_length(&self) -> usize;

    fn should_measure_rtt(&self, now_ns: i64) -> bool;

    fn on_rtt_measurement_sent(&mut self, now_ns: i64);

    fn on_rtt_measurement(&mut self, now_ns: i64, rtt_ns: i64) -> CongestionOutcome;

    fn on_track_rebuild(
        &mut self,
        now_ns: i64,
        new_consumption_position: i64,
        last_sm_position: i64,
        hwm_position: i64,
        starting_rebuild_position: i64,
        ending_rebuild_position: i64,
        loss_occurred: bool,
    ) -> CongestionOutcome;
}

pub struct StaticWindowCongestionControl {
    window_length: usize,
}

impl StaticWindowCongestionControl {
    pub fn new(term_length: usize, initial_window: usize) -> Self {
        Self {
            window_length: receiver_window_length(term_length, initial_window),
        }
    }
}

impl CongestionControl for StaticWindowCongestionControl {
    #[inline]
    fn initial_window_length(&self) -> usize {
        self.window_length
    }

    #[inline]
    fn should_measure_rtt(&self, _now_ns: i64) -> bool {
        false
    }

    #[inline]
    fn on_rtt_measurement_sent(&mut self, _now_ns: i64) {}

    #[inline]
    fn on_rtt_measurement(&mut self, _now_ns: i64, _rtt_ns: i64) -> CongestionOutcome {
        CongestionOutcome {
            receiver_window_length: self.window_length,
            force_status_message: false,
        }
    }

    #[inline]
    fn on_track_rebuild(
        &mut self,
        _now_ns: i64,
        _new_consumption_position: i64,
        _last_sm_position: i64,
        _hwm_position: i64,
        _starting_rebuild_position: i64,
        _ending_rebuild_position: i64,
        _loss_occurred: bool,
    ) -> CongestionOutcome {
        CongestionOutcome {
            receiver_window_length: self.window_length,
            force_status_message: false,
        }
    }
}

pub struct CubicCongestionControl {
    min_window: usize,
    max_window: usize,
    window: usize,
    mtu: usize,
    last_rtt_measurement_ns: i64,
    last_loss_ns: i64,
    rtt_ns: i64,
}

impl CubicCongestionControl {
    pub fn new(term_length: usize, mtu: usize, initial_window: usize) -> Self {
        let max_window = term_length / 2;
        let init = receiver_window_length(term_length, initial_window);
        Self {
            min_window: mtu.min(init),
            max_window,
            window: init,
            mtu,
            last_rtt_measurement_ns: 0,
            last_loss_ns: 0,
            rtt_ns: 100_000,
        }
    }
}

impl CongestionControl for CubicCongestionControl {
    fn initial_window_length(&self) -> usize {
        self.window
    }

    fn should_measure_rtt(&self, now_ns: i64) -> bool {
        now_ns.saturating_sub(self.last_rtt_measurement_ns) >= 100_000_000
    }

    fn on_rtt_measurement_sent(&mut self, now_ns: i64) {
        self.last_rtt_measurement_ns = now_ns;
    }

    fn on_rtt_measurement(&mut self, _now_ns: i64, rtt_ns: i64) -> CongestionOutcome {
        self.rtt_ns = rtt_ns.max(1);
        CongestionOutcome {
            receiver_window_length: self.window,
            force_status_message: false,
        }
    }

    fn on_track_rebuild(
        &mut self,
        now_ns: i64,
        _new_consumption_position: i64,
        _last_sm_position: i64,
        _hwm_position: i64,
        starting_rebuild_position: i64,
        ending_rebuild_position: i64,
        loss_occurred: bool,
    ) -> CongestionOutcome {
        let mut force_sm = false;
        if loss_occurred && now_ns.saturating_sub(self.last_loss_ns) > self.rtt_ns {
            self.last_loss_ns = now_ns;
            self.window = ((self.window * 7) / 10).max(self.min_window);
            force_sm = true;
        } else if ending_rebuild_position > starting_rebuild_position {
            self.window = (self.window + self.mtu).min(self.max_window);
        }
        CongestionOutcome {
            receiver_window_length: self.window,
            force_status_message: force_sm,
        }
    }
}

pub fn create_congestion_control(
    channel: &UdpChannel,
    term_length: usize,
    mtu_length: usize,
    default_initial_window_length: usize,
) -> Result<Box<dyn CongestionControl>> {
    let init_wnd = if channel.receiver_window_length > 0 {
        channel.receiver_window_length
    } else {
        default_initial_window_length
    };
    match channel.channel_uri.get(CONGESTION_CONTROL_PARAM_NAME) {
        None | Some("static") => Ok(Box::new(StaticWindowCongestionControl::new(
            term_length,
            init_wnd,
        ))),
        Some("cubic") => Ok(Box::new(CubicCongestionControl::new(
            term_length,
            mtu_length,
            init_wnd,
        ))),
        Some(other) => Err(AeronError::InvalidChannel(format!(
            "unknown congestion control algorithm: {other}"
        ))),
    }
}
