pub use agrona::concurrent::clocks::{
    CachedEpochClock, CachedNanoClock, EpochClock, EpochMicroClock, EpochNanoClock, FnClock,
    NanoClock, SystemEpochClock, SystemNanoClock,
};

/// Helper constructing an initialized `agrona::concurrent::clocks::CachedEpochClock`.
#[inline]
pub fn cached_epoch_clock_with_initial(time_ms: i64) -> CachedEpochClock {
    let clock = CachedEpochClock::new();
    clock.update(time_ms);
    clock
}

/// Helper constructing an initialized `agrona::concurrent::clocks::CachedNanoClock`.
#[inline]
pub fn cached_nano_clock_with_initial(time_ns: i64) -> CachedNanoClock {
    let clock = CachedNanoClock::new();
    clock.update(time_ns);
    clock
}
