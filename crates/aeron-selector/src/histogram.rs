/// Fixed-bucket log-linear cycle-time histogram (zero hot-path allocations).
///
/// Tracks `aeronsd` duty-cycle timings in nanoseconds across 64 exponential buckets
/// (`<= 2^k` ns for `k in 0..=63`), exact observed maximum, total samples, and
/// threshold breaches.
#[derive(Debug, Clone)]
pub struct CycleHistogram {
    buckets: [u64; 64],
    total_count: u64,
    max_ns: i64,
    threshold_ns: i64,
    exceeded_count: u64,
}

impl CycleHistogram {
    pub fn new(threshold_ns: i64) -> Self {
        Self {
            buckets: [0; 64],
            total_count: 0,
            max_ns: 0,
            threshold_ns,
            exceeded_count: 0,
        }
    }

    #[inline]
    pub fn record_ns(&mut self, value_ns: i64) -> (bool, bool) {
        let clamped = value_ns.max(0) as u64;
        let idx = if clamped == 0 {
            0
        } else {
            (63 - clamped.leading_zeros() as usize).min(63)
        };
        self.buckets[idx] += 1;
        self.total_count += 1;
        let new_max = if value_ns > self.max_ns {
            self.max_ns = value_ns;
            true
        } else {
            false
        };
        let exceeded = if value_ns > self.threshold_ns {
            self.exceeded_count += 1;
            true
        } else {
            false
        };
        (new_max, exceeded)
    }

    #[inline]
    pub fn max_ns(&self) -> i64 {
        self.max_ns
    }

    #[inline]
    pub fn total_count(&self) -> u64 {
        self.total_count
    }

    #[inline]
    pub fn exceeded_count(&self) -> u64 {
        self.exceeded_count
    }

    #[inline]
    pub fn threshold_ns(&self) -> i64 {
        self.threshold_ns
    }

    pub fn value_at_percentile(&self, percentile: f64) -> i64 {
        if self.total_count == 0 {
            return 0;
        }
        let target = ((self.total_count as f64) * (percentile.clamp(0.0, 100.0) / 100.0))
            .ceil()
            .max(1.0) as u64;
        let mut cumulative = 0u64;
        for (idx, count) in self.buckets.iter().enumerate() {
            cumulative += count;
            if cumulative >= target {
                if idx == 63 {
                    return self.max_ns;
                }
                let upper = 1i64.checked_shl(idx as u32 + 1).unwrap_or(i64::MAX);
                return upper.min(self.max_ns.max(1));
            }
        }
        self.max_ns
    }
}
