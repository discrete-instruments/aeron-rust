use aeron_common::clock::{CachedEpochClock, CachedNanoClock, EpochClock, NanoClock};

/// Deterministic virtual clock backed by Agrona's [`CachedNanoClock`] and [`CachedEpochClock`].
#[derive(Debug)]
pub struct SimClock {
    nano: CachedNanoClock,
    epoch: CachedEpochClock,
}

impl SimClock {
    pub fn new(initial_ns: i64) -> Self {
        let nano = CachedNanoClock::new();
        nano.update(initial_ns);
        let epoch = CachedEpochClock::new();
        epoch.update(initial_ns / 1_000_000);
        Self { nano, epoch }
    }

    #[inline]
    pub fn advance_ns(&self, delta_ns: i64) -> i64 {
        let next = self.nano.nano_time().saturating_add(delta_ns.max(0));
        self.set_ns(next);
        next
    }

    #[inline]
    pub fn set_ns(&self, now_ns: i64) {
        self.nano.update(now_ns);
        self.epoch.update(now_ns / 1_000_000);
    }

    #[inline]
    pub fn nano_time(&self) -> i64 {
        self.nano.nano_time()
    }

    #[inline]
    pub fn epoch_ms(&self) -> i64 {
        self.epoch.time()
    }
}
