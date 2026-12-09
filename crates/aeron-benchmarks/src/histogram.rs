use std::fmt;

const BASE_BUCKETS: usize = 1024;
const HALF_BUCKETS: usize = 512;
const MAX_SHIFT: usize = 37; // covers up to ~140s in nanoseconds
const TOTAL_SLOTS: usize = BASE_BUCKETS + MAX_SHIFT * HALF_BUCKETS;

/// Zero-dependency log-linear HDR latency histogram (`1 ns .. ~140 s`, `< 0.2%` bucket error)
/// with coordinated-omission correction.
#[derive(Clone)]
pub struct HdrHistogram {
    counts: Vec<u64>,
    total_count: u64,
    sum_ns: u128,
    min_ns: u64,
    max_ns: u64,
}

impl Default for HdrHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl HdrHistogram {
    pub fn new() -> Self {
        Self {
            counts: vec![0u64; TOTAL_SLOTS],
            total_count: 0,
            sum_ns: 0,
            min_ns: u64::MAX,
            max_ns: 0,
        }
    }

    #[inline]
    fn slot_for(value_ns: u64) -> usize {
        if value_ns < BASE_BUCKETS as u64 {
            return value_ns as usize;
        }
        let msb = 63 - value_ns.leading_zeros() as usize;
        let shift = (msb - 9).min(MAX_SHIFT);
        let sub = ((value_ns >> shift) as usize).min(BASE_BUCKETS - 1);
        BASE_BUCKETS + (shift - 1) * HALF_BUCKETS + (sub - HALF_BUCKETS)
    }

    #[inline]
    fn value_from_slot(slot: usize) -> u64 {
        if slot < BASE_BUCKETS {
            slot as u64
        } else {
            let adj = slot - BASE_BUCKETS;
            let shift = (adj / HALF_BUCKETS) + 1;
            let sub = HALF_BUCKETS + (adj % HALF_BUCKETS);
            (sub as u64) << shift
        }
    }

    #[inline]
    pub fn record_value(&mut self, value_ns: u64) {
        let slot = Self::slot_for(value_ns);
        self.counts[slot] += 1;
        self.total_count += 1;
        self.sum_ns += value_ns as u128;
        self.min_ns = self.min_ns.min(value_ns);
        self.max_ns = self.max_ns.max(value_ns);
    }

    /// Records `value_ns` plus coordinated-omission backfill samples at `expected_interval_ns`
    /// whenever `value_ns > expected_interval_ns`.
    #[inline]
    pub fn record_corrected_value(&mut self, value_ns: u64, expected_interval_ns: u64) {
        self.record_value(value_ns);
        if expected_interval_ns > 0 && value_ns > expected_interval_ns {
            let mut missing = value_ns - expected_interval_ns;
            while missing >= expected_interval_ns {
                self.record_value(missing);
                missing -= expected_interval_ns;
            }
        }
    }

    #[inline]
    pub fn total_count(&self) -> u64 {
        self.total_count
    }

    #[inline]
    pub fn min(&self) -> u64 {
        if self.total_count == 0 {
            0
        } else {
            self.min_ns
        }
    }

    #[inline]
    pub fn max(&self) -> u64 {
        self.max_ns
    }

    #[inline]
    pub fn mean(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            self.sum_ns as f64 / self.total_count as f64
        }
    }

    pub fn value_at_percentile(&self, percentile: f64) -> u64 {
        if self.total_count == 0 {
            return 0;
        }
        let clamped = percentile.clamp(0.0, 100.0);
        let target = ((clamped / 100.0) * (self.total_count as f64)).ceil() as u64;
        let target = target.max(1);
        let mut cumulative = 0u64;
        for (slot, &c) in self.counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            cumulative += c;
            if cumulative >= target {
                return Self::value_from_slot(slot).max(self.min_ns).min(self.max_ns);
            }
        }
        self.max_ns
    }

    pub fn reset(&mut self) {
        self.counts.fill(0);
        self.total_count = 0;
        self.sum_ns = 0;
        self.min_ns = u64::MAX;
        self.max_ns = 0;
    }
}

/// Process memory and page-fault counters around a benchmark run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResourceUsage {
    pub max_rss_kib: u64,
    pub minor_page_faults: u64,
    pub major_page_faults: u64,
}

impl ResourceUsage {
    pub fn capture() -> Self {
        #[cfg(unix)]
        unsafe {
            let mut ru: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
                #[cfg(target_os = "macos")]
                let max_rss_kib = (ru.ru_maxrss.max(0) as u64) / 1024;
                #[cfg(not(target_os = "macos"))]
                let max_rss_kib = ru.ru_maxrss.max(0) as u64;
                return Self {
                    max_rss_kib,
                    minor_page_faults: ru.ru_minflt.max(0) as u64,
                    major_page_faults: ru.ru_majflt.max(0) as u64,
                };
            }
        }
        Self::default()
    }

    pub fn delta_since(self, before: Self) -> Self {
        Self {
            max_rss_kib: self.max_rss_kib,
            minor_page_faults: self.minor_page_faults.saturating_sub(before.minor_page_faults),
            major_page_faults: self.major_page_faults.saturating_sub(before.major_page_faults),
        }
    }
}

/// Formatted benchmark latency + throughput + OS resource summary.
#[derive(Debug, Clone)]
pub struct LatencySummary {
    pub name: String,
    pub messages: u64,
    pub payload_bytes: usize,
    pub elapsed_ns: u64,
    pub p50_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub p9999_ns: u64,
    pub max_ns: u64,
    pub msgs_per_sec: f64,
    pub mb_per_sec: f64,
    pub resources: ResourceUsage,
}

impl LatencySummary {
    pub fn from_histogram(
        name: impl Into<String>,
        messages: u64,
        payload_bytes: usize,
        elapsed_ns: u64,
        hist: &HdrHistogram,
        resources: ResourceUsage,
    ) -> Self {
        let secs = (elapsed_ns.max(1) as f64) / 1_000_000_000.0;
        let total_bytes = (messages as f64) * (payload_bytes as f64);
        Self {
            name: name.into(),
            messages,
            payload_bytes,
            elapsed_ns,
            p50_ns: hist.value_at_percentile(50.0),
            p99_ns: hist.value_at_percentile(99.0),
            p999_ns: hist.value_at_percentile(99.9),
            p9999_ns: hist.value_at_percentile(99.99),
            max_ns: hist.max(),
            msgs_per_sec: (messages as f64) / secs,
            mb_per_sec: (total_bytes / (1024.0 * 1024.0)) / secs,
            resources,
        }
    }
}

impl fmt::Display for LatencySummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: msgs={} size={}B rate={:.0} msgs/s ({:.2} MB/s) | p50={}ns p99={}ns p99.9={}ns p99.99={}ns max={}ns | rss={}KiB minflt={} majflt={}",
            self.name,
            self.messages,
            self.payload_bytes,
            self.msgs_per_sec,
            self.mb_per_sec,
            self.p50_ns,
            self.p99_ns,
            self.p999_ns,
            self.p9999_ns,
            self.max_ns,
            self.resources.max_rss_kib,
            self.resources.minor_page_faults,
            self.resources.major_page_faults,
        )
    }
}
