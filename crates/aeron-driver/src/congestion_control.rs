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

    #[allow(clippy::too_many_arguments)]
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

const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;

pub struct CubicCongestionControl {
    min_window: usize,
    max_window: usize,
    window: usize,
    mtu: usize,
    last_rtt_measurement_ns: i64,
    last_loss_ns: i64,
    has_loss: bool,
    rtt_ns: i64,
    w_max_segments: f64,
    last_max_segments: f64,
    k_sec: f64,
}

impl CubicCongestionControl {
    pub fn new(term_length: usize, mtu: usize, initial_window: usize) -> Self {
        let mtu = mtu.max(1);
        let max_window = term_length / 2;
        let init = receiver_window_length(term_length, initial_window);
        let min_window = mtu.min(init).max(1);
        let segs = (init as f64 / mtu as f64).max(1.0);
        Self {
            min_window,
            max_window,
            window: init,
            mtu,
            last_rtt_measurement_ns: 0,
            last_loss_ns: 0,
            has_loss: false,
            rtt_ns: 100_000,
            w_max_segments: segs,
            last_max_segments: segs,
            k_sec: 0.0,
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
        let clamped = rtt_ns.clamp(10_000, 1_000_000_000);
        self.rtt_ns = (self.rtt_ns * 7 + clamped) / 8;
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
        let mtu_f = self.mtu as f64;
        if loss_occurred && (!self.has_loss || now_ns.saturating_sub(self.last_loss_ns) > self.rtt_ns)
        {
            let cur_segs = (self.window as f64 / mtu_f).max(1.0);
            // RFC 8312 §4.6 fast convergence
            let adjusted_max = if self.has_loss && cur_segs < self.last_max_segments {
                (cur_segs * ((1.0 + CUBIC_BETA) * 0.5)).max(1.0)
            } else {
                cur_segs
            };
            self.has_loss = true;
            self.last_loss_ns = now_ns;
            self.last_max_segments = cur_segs;
            self.w_max_segments = adjusted_max.max(1.0);
            self.k_sec = ((self.w_max_segments * (1.0 - CUBIC_BETA)) / CUBIC_C).cbrt();
            let reduced = ((cur_segs * CUBIC_BETA) * mtu_f).round() as usize;
            let aligned = (reduced / self.mtu).max(1) * self.mtu;
            self.window = aligned.clamp(self.min_window, self.max_window);
            force_sm = true;
        } else if !loss_occurred && ending_rebuild_position > starting_rebuild_position {
            if !self.has_loss {
                self.has_loss = true;
                self.last_loss_ns = now_ns;
            }
            let t_sec = now_ns.saturating_sub(self.last_loss_ns).max(0) as f64 * 1e-9;
            let rtt_sec = (self.rtt_ns as f64 * 1e-9).max(1e-6);
            let dt = t_sec - self.k_sec;
            let w_cubic = CUBIC_C * dt * dt * dt + self.w_max_segments;
            // RFC 8312 §4.2 TCP-friendly region
            let tcp_slope = (3.0 * (1.0 - CUBIC_BETA)) / (1.0 + CUBIC_BETA);
            let w_tcp = self.w_max_segments * CUBIC_BETA + tcp_slope * (t_sec / rtt_sec);
            let target_segs = w_cubic.max(w_tcp).max(1.0);
            let target_bytes = (target_segs * mtu_f) as usize;
            let aligned = (target_bytes / self.mtu).max(1) * self.mtu;
            self.window = aligned.clamp(self.min_window, self.max_window);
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
