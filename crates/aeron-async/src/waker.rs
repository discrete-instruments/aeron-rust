use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

/// Async polling backoff strategy when an Aeron publication or subscription returns `Pending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollStrategy {
    /// Immediately re-wake the task on every `Poll::Pending` (lowest latency for cooperative busy loops).
    YieldImmediate,
    /// Exponentially back off from `initial` up to `max` via a background timer thread (never sleeps on executor thread).
    Backoff { initial: Duration, max: Duration },
}

impl Default for PollStrategy {
    fn default() -> Self {
        Self::Backoff {
            initial: Duration::from_micros(50),
            max: Duration::from_millis(1),
        }
    }
}

struct TimerState {
    entries: BTreeMap<(Instant, u64), Waker>,
    next_seq: u64,
}

struct TimerWheelWaker {
    lock: Mutex<TimerState>,
    cvar: Condvar,
}

#[inline]
fn lock_state(wheel: &TimerWheelWaker) -> MutexGuard<'_, TimerState> {
    wheel.lock.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn drop_waker_unguarded(w: Waker) {
    let _ = catch_unwind(AssertUnwindSafe(move || drop(w)));
}

fn global_waker_wheel() -> &'static Arc<TimerWheelWaker> {
    static INSTANCE: OnceLock<Arc<TimerWheelWaker>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let state = TimerState {
            entries: BTreeMap::new(),
            next_seq: 0,
        };
        let wheel = Arc::new(TimerWheelWaker {
            lock: Mutex::new(state),
            cvar: Condvar::new(),
        });
        let bg = Arc::clone(&wheel);
        std::thread::Builder::new()
            .name("aeron-async-waker".into())
            .spawn(move || timer_loop(bg))
            .expect("spawn aeron-async-waker");
        wheel
    })
}

fn timer_loop(wheel: Arc<TimerWheelWaker>) {
    let mut ready = Vec::with_capacity(16);
    loop {
        let mut guard = lock_state(&wheel);
        let now = Instant::now();
        while guard
            .entries
            .first_key_value()
            .is_some_and(|(k, _)| k.0 <= now)
        {
            if let Some((_, w)) = guard.entries.pop_first() {
                ready.push(w);
            }
        }
        if !ready.is_empty() {
            drop(guard);
            for w in ready.drain(..) {
                let _ = catch_unwind(AssertUnwindSafe(|| w.wake()));
            }
            continue;
        }
        if let Some(((deadline, _), _)) = guard.entries.first_key_value() {
            let wait = deadline.saturating_duration_since(now);
            drop(wheel.cvar.wait_timeout(guard, wait));
        } else {
            drop(wheel.cvar.wait(guard));
        }
    }
}

/// Schedules wakeup according to `strategy` and current backoff duration.
pub(crate) struct BackoffTracker {
    strategy: PollStrategy,
    current_delay: Duration,
    pending: Option<(Instant, u64)>,
}

impl BackoffTracker {
    #[inline]
    pub fn new(strategy: PollStrategy) -> Self {
        let current_delay = match strategy {
            PollStrategy::YieldImmediate => Duration::ZERO,
            PollStrategy::Backoff { initial, .. } => initial.max(Duration::from_micros(1)),
        };
        Self {
            strategy,
            current_delay,
            pending: None,
        }
    }

    pub fn cancel(&mut self) {
        let Some(key) = self.pending.take() else {
            return;
        };
        let wheel = global_waker_wheel();
        let removed = {
            let mut guard = lock_state(wheel);
            guard.entries.remove(&key)
        };
        if let Some(w) = removed {
            drop_waker_unguarded(w);
        }
    }

    pub fn schedule_wake(&mut self, cx: &Context<'_>) {
        match self.strategy {
            PollStrategy::YieldImmediate => cx.waker().wake_by_ref(),
            PollStrategy::Backoff { max, .. } => {
                let wheel = global_waker_wheel();
                let mut guard = lock_state(wheel);
                if let Some(key) = self.pending {
                    if let Some(slot) = guard.entries.get_mut(&key) {
                        if !slot.will_wake(cx.waker()) {
                            let old = std::mem::replace(slot, cx.waker().clone());
                            drop(guard);
                            drop_waker_unguarded(old);
                        }
                        return;
                    }
                }

                let delay = self.current_delay.min(max.max(Duration::from_micros(1)));
                let next = self.current_delay.saturating_mul(2).min(max);
                self.current_delay = next.max(Duration::from_micros(1));

                let Some(deadline) = Instant::now().checked_add(delay) else {
                    self.pending = None;
                    return;
                };
                let seq = guard.next_seq;
                guard.next_seq = guard.next_seq.wrapping_add(1);
                let key = (deadline, seq);
                guard.entries.insert(key, cx.waker().clone());
                self.pending = Some(key);
                let is_earliest = guard.entries.first_key_value().is_some_and(|(k, _)| *k == key);
                if is_earliest {
                    wheel.cvar.notify_one();
                }
            }
        }
    }
}

impl Drop for BackoffTracker {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{RawWaker, RawWakerVTable};

    fn counting_waker(counter: Arc<AtomicUsize>, panic_on_wake: bool) -> Waker {
        struct Payload {
            counter: Arc<AtomicUsize>,
            panic_on_wake: bool,
        }
        unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
            let arc = Arc::from_raw(ptr as *const Payload);
            let cloned = Arc::clone(&arc);
            std::mem::forget(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
        }
        unsafe fn wake_fn(ptr: *const ()) {
            let arc = Arc::from_raw(ptr as *const Payload);
            arc.counter.fetch_add(1, Ordering::SeqCst);
            if arc.panic_on_wake {
                panic!("intentional wake panic");
            }
        }
        unsafe fn wake_by_ref_fn(ptr: *const ()) {
            let arc = Arc::from_raw(ptr as *const Payload);
            arc.counter.fetch_add(1, Ordering::SeqCst);
            let should_panic = arc.panic_on_wake;
            std::mem::forget(arc);
            if should_panic {
                panic!("intentional wake panic");
            }
        }
        unsafe fn drop_fn(ptr: *const ()) {
            drop(Arc::from_raw(ptr as *const Payload));
        }
        static VTABLE: RawWakerVTable =
            RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);
        let p = Arc::new(Payload {
            counter,
            panic_on_wake,
        });
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(p) as *const (), &VTABLE)) }
    }

    #[test]
    fn default_is_backoff_and_drop_cancels_without_duplicates() {
        assert!(matches!(
            PollStrategy::default(),
            PollStrategy::Backoff { .. }
        ));

        let hits = Arc::new(AtomicUsize::new(0));
        let w = counting_waker(Arc::clone(&hits), false);
        let cx = Context::from_waker(&w);

        let mut tracker = BackoffTracker::new(PollStrategy::Backoff {
            initial: Duration::from_secs(60),
            max: Duration::from_secs(60),
        });
        tracker.schedule_wake(&cx);
        let first_key = tracker.pending.expect("pending key");
        tracker.schedule_wake(&cx);
        assert_eq!(tracker.pending, Some(first_key));

        drop(tracker);
        let guard = lock_state(global_waker_wheel());
        assert!(!guard.entries.contains_key(&first_key));
    }

    #[test]
    fn panicking_wake_does_not_kill_worker_and_poison_recovers() {
        let local = TimerWheelWaker {
            lock: Mutex::new(TimerState {
                entries: BTreeMap::new(),
                next_seq: 0,
            }),
            cvar: Condvar::new(),
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _g = local.lock.lock().unwrap();
            panic!("poison local lock");
        }));
        let g = lock_state(&local);
        assert!(g.entries.is_empty());

        let panics = Arc::new(AtomicUsize::new(0));
        let panic_waker = counting_waker(Arc::clone(&panics), true);
        let panic_cx = Context::from_waker(&panic_waker);
        let mut t1 = BackoffTracker::new(PollStrategy::Backoff {
            initial: Duration::from_micros(1),
            max: Duration::from_micros(10),
        });
        t1.schedule_wake(&panic_cx);

        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_waker = counting_waker(Arc::clone(&ok_hits), false);
        let ok_cx = Context::from_waker(&ok_waker);
        let mut t2 = BackoffTracker::new(PollStrategy::Backoff {
            initial: Duration::from_millis(5),
            max: Duration::from_millis(10),
        });
        t2.schedule_wake(&ok_cx);

        let dl = Instant::now() + Duration::from_secs(2);
        while ok_hits.load(Ordering::SeqCst) == 0 && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(panics.load(Ordering::SeqCst) >= 1);
        assert!(ok_hits.load(Ordering::SeqCst) >= 1);
    }
}
