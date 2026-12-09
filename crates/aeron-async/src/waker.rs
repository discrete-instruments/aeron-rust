use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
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
        Self::YieldImmediate
    }
}

struct TimedWake {
    deadline: Instant,
    seq: u64,
    waker: Waker,
}

impl PartialEq for TimedWake {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}

impl Eq for TimedWake {}

impl PartialOrd for TimedWake {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TimedWake {
    fn cmp(&self, other: &Self) -> Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct TimerState {
    heap: BinaryHeap<Reverse<TimedWake>>,
    next_seq: u64,
}

struct TimerWheelWaker {
    lock: Mutex<TimerState>,
    cvar: Condvar,
}

fn global_waker_wheel() -> &'static Arc<TimerWheelWaker> {
    static INSTANCE: OnceLock<Arc<TimerWheelWaker>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let state = TimerState {
            heap: BinaryHeap::new(),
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
        let mut guard = wheel.lock.lock().expect("timer wheel mutex poisoned");
        let now = Instant::now();
        while let Some(Reverse(top)) = guard.heap.peek() {
            if top.deadline <= now {
                ready.push(guard.heap.pop().unwrap().0.waker);
            } else {
                break;
            }
        }
        if !ready.is_empty() {
            drop(guard);
            for w in ready.drain(..) {
                w.wake();
            }
            continue;
        }
        if let Some(Reverse(top)) = guard.heap.peek() {
            let wait = top.deadline.saturating_duration_since(now);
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
        }
    }

    pub fn schedule_wake(&mut self, cx: &Context<'_>) {
        match self.strategy {
            PollStrategy::YieldImmediate => cx.waker().wake_by_ref(),
            PollStrategy::Backoff { max, .. } => {
                let delay = self.current_delay.min(max.max(Duration::from_micros(1)));
                let next = self.current_delay.saturating_mul(2).min(max);
                self.current_delay = next.max(Duration::from_micros(1));

                let wheel = global_waker_wheel();
                let mut guard = wheel.lock.lock().expect("timer wheel mutex poisoned");
                let seq = guard.next_seq;
                guard.next_seq += 1;
                let deadline = Instant::now() + delay;
                let was_earlier = guard
                    .heap
                    .peek()
                    .is_none_or(|Reverse(top)| deadline < top.deadline);
                guard.heap.push(Reverse(TimedWake {
                    deadline,
                    seq,
                    waker: cx.waker().clone(),
                }));
                if was_earlier {
                    wheel.cvar.notify_one();
                }
            }
        }
    }
}
