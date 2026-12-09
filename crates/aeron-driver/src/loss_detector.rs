use aeron_common::concurrent::AtomicBuffer;
use aeron_common::logbuffer::term_gap_scanner::scan_for_gap;

pub trait FeedbackDelayGenerator: Send {
    fn generate_delay(&mut self) -> i64;
    fn retry_delay(&mut self) -> i64;
}

#[derive(Debug, Clone, Copy)]
pub struct StaticFeedbackDelayGenerator {
    delay_ns: i64,
    retry_delay_ns: i64,
}

impl StaticFeedbackDelayGenerator {
    pub fn new(delay_ns: i64, retry_delay_ns: i64) -> Self {
        Self {
            delay_ns,
            retry_delay_ns,
        }
    }
}

impl FeedbackDelayGenerator for StaticFeedbackDelayGenerator {
    fn generate_delay(&mut self) -> i64 {
        self.delay_ns
    }

    fn retry_delay(&mut self) -> i64 {
        self.retry_delay_ns
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OptimalMulticastDelayGenerator {
    max_backoff_ns: f64,
    rand_max: f64,
    base_x: f64,
    constant_t: f64,
    factor_t: f64,
    rng_state: u64,
}

impl OptimalMulticastDelayGenerator {
    pub fn new(max_backoff_ns: u64, group_size: usize) -> Self {
        let max_b = (max_backoff_ns.max(1)) as f64;
        let g = (group_size.max(2)) as f64;
        let lambda = g.ln() + 1.0;
        let exp_m1 = lambda.exp() - 1.0;
        let constant_t = max_b / lambda;
        Self {
            max_backoff_ns: max_b,
            rand_max: lambda / max_b,
            base_x: lambda / (max_b * exp_m1),
            constant_t,
            factor_t: exp_m1 * constant_t,
            rng_state: aeron_common::randomised_int32() as u64 ^ 0x517C_C1B7_2722_0A95,
        }
    }

    fn next_uniform(&mut self) -> f64 {
        self.rng_state = self
            .rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bits = (self.rng_state >> 11) as f64;
        bits / ((1u64 << 53) as f64)
    }
}

impl FeedbackDelayGenerator for OptimalMulticastDelayGenerator {
    fn generate_delay(&mut self) -> i64 {
        let x = self.next_uniform() * self.rand_max + self.base_x;
        let delay = self.constant_t * (x * self.factor_t).ln();
        delay.clamp(0.0, self.max_backoff_ns) as i64
    }

    fn retry_delay(&mut self) -> i64 {
        self.generate_delay().max(1_000)
    }
}

pub struct LossDetector {
    delay_generator: Box<dyn FeedbackDelayGenerator>,
    active_gap_term_id: i32,
    active_gap_offset: i32,
    active_gap_length: i32,
    expiry_ns: i64,
}

impl LossDetector {
    pub fn new(delay_generator: Box<dyn FeedbackDelayGenerator>) -> Self {
        Self {
            delay_generator,
            active_gap_term_id: 0,
            active_gap_offset: -1,
            active_gap_length: 0,
            expiry_ns: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scan<F>(
        &mut self,
        term_buffer: AtomicBuffer,
        rebuild_position: i64,
        hwm_position: i64,
        now_ns: i64,
        term_length_mask: usize,
        position_bits_to_shift: usize,
        initial_term_id: i32,
        mut on_gap_detected: F,
    ) -> usize
    where
        F: FnMut(i32, i32, i32),
    {
        let mut work_count = 0usize;
        if rebuild_position >= hwm_position {
            self.active_gap_offset = -1;
            return 0;
        }

        let rebuild_offset = (rebuild_position as usize) & term_length_mask;
        let rebuild_term_count = rebuild_position >> position_bits_to_shift;
        let hwm_term_count = hwm_position >> position_bits_to_shift;
        let hwm_offset = if hwm_term_count > rebuild_term_count {
            term_length_mask + 1
        } else {
            (hwm_position as usize) & term_length_mask
        };

        let term_id = aeron_common::logbuffer::descriptor::compute_term_id_from_position(
            rebuild_position,
            position_bits_to_shift,
            initial_term_id,
        );

        let mut found_gap: Option<(i32, i32, i32)> = None;
        let cont = scan_for_gap(term_buffer, term_id, rebuild_offset, hwm_offset, |tid, off, len| {
            found_gap = Some((tid, off as i32, len as i32));
        });
        let _ = cont;

        if let Some((tid, off, len)) = found_gap {
            let same_gap = self.active_gap_offset == off && self.active_gap_term_id == tid;
            if !same_gap {
                self.active_gap_term_id = tid;
                self.active_gap_offset = off;
                self.active_gap_length = len;
                let delay = self.delay_generator.generate_delay();
                if delay <= 0 {
                    on_gap_detected(tid, off, len);
                    self.expiry_ns = now_ns + self.delay_generator.retry_delay();
                    work_count += 1;
                } else {
                    self.expiry_ns = now_ns + delay;
                }
            } else if now_ns >= self.expiry_ns {
                self.active_gap_length = len;
                on_gap_detected(tid, off, len);
                self.expiry_ns = now_ns + self.delay_generator.retry_delay();
                work_count += 1;
            }
        } else {
            self.active_gap_offset = -1;
        }

        work_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeron_common::concurrent::AlignedBuffer;

    #[test]
    fn cross_term_scan_uses_full_term_hwm_and_reports_gap() {
        let term_len = 64 * 1024;
        let term_mask = term_len - 1;
        let initial_term_id = 100;
        let aligned = AlignedBuffer::with_capacity(term_len);
        let term_buf = unsafe { aligned.as_atomic_buffer() };
        // Write a non-zero frame length at offset 512 so scan_for_gap sees data after gap at 256..512.
        term_buf.put_int(512, 64);

        let mut detector = LossDetector::new(Box::new(StaticFeedbackDelayGenerator::new(0, 1_000)));
        let mut reported = None;
        let rebuild_pos = 256i64;
        // HWM is already in the next term (term 101, offset 64 => rebuild_pos is in term 100).
        let hwm_pos = (term_len as i64) + 64;

        let work = detector.scan(
            term_buf,
            rebuild_pos,
            hwm_pos,
            10_000,
            term_mask,
            16,
            initial_term_id,
            |tid, off, len| {
                reported = Some((tid, off, len));
            },
        );

        assert_eq!(work, 1);
        assert_eq!(reported, Some((initial_term_id, 256, 256)));
    }
}
