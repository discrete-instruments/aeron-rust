use std::sync::Arc;
use std::thread;
use std::time::Duration;

use agrona::concurrent::idle_strategy::IdleStrategy as AgronaIdleStrategy;

use crate::concurrent::AtomicCounter;

pub const CONTROLLABLE_NOT_SET: i64 = 0;
pub const CONTROLLABLE_NOOP: i64 = 1;
pub const CONTROLLABLE_BUSY_SPIN: i64 = 2;
pub const CONTROLLABLE_YIELD: i64 = 3;
pub const CONTROLLABLE_PARK: i64 = 4;

pub trait IdleStrategy: Send + Sync {
    fn idle(&mut self, work_count: usize);
    fn reset(&mut self);
    fn alias(&self) -> &'static str;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BusySpinIdleStrategy;

impl IdleStrategy for BusySpinIdleStrategy {
    #[inline]
    fn idle(&mut self, work_count: usize) {
        let mut inner = agrona::concurrent::idle_strategy::BusySpinIdleStrategy::INSTANCE;
        inner.idle(work_count.min(i32::MAX as usize) as i32);
    }

    #[inline]
    fn reset(&mut self) {}

    fn alias(&self) -> &'static str {
        agrona::concurrent::idle_strategy::BusySpinIdleStrategy::ALIAS
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct YieldingIdleStrategy;

impl IdleStrategy for YieldingIdleStrategy {
    #[inline]
    fn idle(&mut self, work_count: usize) {
        let mut inner = agrona::concurrent::idle_strategy::YieldingIdleStrategy::INSTANCE;
        inner.idle(work_count.min(i32::MAX as usize) as i32);
    }

    #[inline]
    fn reset(&mut self) {}

    fn alias(&self) -> &'static str {
        agrona::concurrent::idle_strategy::YieldingIdleStrategy::ALIAS
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpIdleStrategy;

impl IdleStrategy for NoOpIdleStrategy {
    #[inline]
    fn idle(&mut self, _work_count: usize) {}

    #[inline]
    fn reset(&mut self) {}

    fn alias(&self) -> &'static str {
        agrona::concurrent::idle_strategy::NoOpIdleStrategy::ALIAS
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SleepingIdleStrategy {
    inner: agrona::concurrent::idle_strategy::SleepingIdleStrategy,
}

impl SleepingIdleStrategy {
    pub fn new(duration: Duration) -> Self {
        Self {
            inner: agrona::concurrent::idle_strategy::SleepingIdleStrategy::with_duration(duration),
        }
    }

    pub fn from_nanos(nanos: u64) -> Self {
        Self {
            inner: agrona::concurrent::idle_strategy::SleepingIdleStrategy::with_period_ns(nanos),
        }
    }
}

impl IdleStrategy for SleepingIdleStrategy {
    #[inline]
    fn idle(&mut self, work_count: usize) {
        self.inner.idle(work_count.min(i32::MAX as usize) as i32);
    }

    #[inline]
    fn reset(&mut self) {
        self.inner.reset();
    }

    fn alias(&self) -> &'static str {
        self.inner.alias()
    }
}

#[derive(Debug, Clone)]
pub struct BackoffIdleStrategy {
    inner: agrona::concurrent::idle_strategy::BackoffIdleStrategy,
}

impl BackoffIdleStrategy {
    pub fn default_strategy() -> Self {
        Self::new(10, 20, 1_000, 1_000_000)
    }

    pub fn new(max_spins: u64, max_yields: u64, min_park_ns: u64, max_park_ns: u64) -> Self {
        Self {
            inner: agrona::concurrent::idle_strategy::BackoffIdleStrategy::with_params(
                max_spins,
                max_yields,
                min_park_ns,
                max_park_ns.max(min_park_ns),
            ),
        }
    }
}

impl Default for BackoffIdleStrategy {
    fn default() -> Self {
        Self::default_strategy()
    }
}

impl IdleStrategy for BackoffIdleStrategy {
    #[inline]
    fn idle(&mut self, work_count: usize) {
        self.inner.idle(work_count.min(i32::MAX as usize) as i32);
    }

    #[inline]
    fn reset(&mut self) {
        self.inner.reset();
    }

    fn alias(&self) -> &'static str {
        self.inner.alias()
    }
}

pub struct ControllableIdleStrategy {
    status_indicator: AtomicCounter,
}

impl ControllableIdleStrategy {
    pub fn new(status_indicator: AtomicCounter) -> Self {
        Self { status_indicator }
    }
}

impl IdleStrategy for ControllableIdleStrategy {
    fn idle(&mut self, work_count: usize) {
        if work_count > 0 {
            return;
        }
        match self.status_indicator.get() {
            CONTROLLABLE_NOOP => {}
            CONTROLLABLE_BUSY_SPIN => agrona::ThreadHints::on_spin_wait(),
            CONTROLLABLE_YIELD => thread::yield_now(),
            _ => thread::park_timeout(Duration::from_nanos(1_000)),
        }
    }

    fn reset(&mut self) {}

    fn alias(&self) -> &'static str {
        "controllable"
    }
}

pub fn idle_strategy_by_name(name: &str) -> Box<dyn IdleStrategy> {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case("spin") || trimmed.contains("BusySpinIdleStrategy") {
        Box::new(BusySpinIdleStrategy)
    } else if trimmed.eq_ignore_ascii_case("yield") || trimmed.contains("YieldingIdleStrategy") {
        Box::new(YieldingIdleStrategy)
    } else if trimmed.eq_ignore_ascii_case("noop") || trimmed.contains("NoOpIdleStrategy") {
        Box::new(NoOpIdleStrategy)
    } else if trimmed.eq_ignore_ascii_case("sleep-ms")
        || trimmed.eq_ignore_ascii_case("sleeping-millis")
    {
        Box::new(SleepingIdleStrategy::new(Duration::from_millis(1)))
    } else if trimmed.eq_ignore_ascii_case("sleep-ns")
        || trimmed.contains("SleepingIdleStrategy")
    {
        Box::new(SleepingIdleStrategy::from_nanos(1_000))
    } else {
        Box::new(BackoffIdleStrategy::default_strategy())
    }
}

pub type IdleStrategyFactory = Arc<dyn Fn() -> Box<dyn IdleStrategy> + Send + Sync>;
