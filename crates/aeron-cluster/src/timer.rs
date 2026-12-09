use std::collections::HashMap;

use agrona::collections::{Prim2ObjectHashMap, Prim2PrimHashMap};
use agrona::{DeadlineTimerWheel, TimeUnit};

pub const POLL_LIMIT: usize = 20;

#[inline]
pub const fn clamp_deadline(now: i64, ttl: i64) -> i64 {
    if ttl <= 0 {
        now
    } else {
        now.saturating_add(ttl)
    }
}

pub type PriorityHeapTimerService = IndexedHeapTimerService;

pub trait TimerService: Send {
    fn schedule_timer(&mut self, correlation_id: i64, deadline: i64);
    fn cancel_timer(&mut self, correlation_id: i64) -> bool;
    fn poll(&mut self, now: i64, max_batch: usize, on_expire: &mut dyn FnMut(i64) -> bool)
        -> usize;
    fn current_tick_time(&self) -> i64;
    fn current_time(&mut self, now: i64);
    fn snapshot(&self, on_timer: &mut dyn FnMut(i64, i64));
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn clear(&mut self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TimerEntry {
    deadline: i64,
    correlation_id: i64,
}

impl TimerEntry {
    #[inline]
    fn comes_before(&self, other: &Self) -> bool {
        (self.deadline, self.correlation_id) < (other.deadline, other.correlation_id)
    }
}

/// Indexed binary min-heap timer service backed by [`agrona::collections::Prim2ObjectHashMap`],
/// providing `O(log n)` schedule, reschedule, and cancel while preserving deterministic expiration order.
#[derive(Debug, Default)]
pub struct IndexedHeapTimerService {
    heap: Vec<TimerEntry>,
    index_by_id: Prim2ObjectHashMap<i64, usize>,
    current_tick_time: i64,
}

impl IndexedHeapTimerService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn for_each_timer(&self, mut f: impl FnMut(i64, i64)) {
        for entry in &self.heap {
            f(entry.correlation_id, entry.deadline);
        }
    }

    fn swap_nodes(&mut self, a: usize, b: usize) {
        if a == b {
            return;
        }
        self.heap.swap(a, b);
        self.index_by_id.put(self.heap[a].correlation_id, a);
        self.index_by_id.put(self.heap[b].correlation_id, b);
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            if self.heap[idx].comes_before(&self.heap[parent]) {
                self.swap_nodes(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.heap.len();
        loop {
            let left = (idx << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let smallest = if right < len && self.heap[right].comes_before(&self.heap[left]) {
                right
            } else {
                left
            };
            if self.heap[smallest].comes_before(&self.heap[idx]) {
                self.swap_nodes(idx, smallest);
                idx = smallest;
            } else {
                break;
            }
        }
    }

    fn remove_at(&mut self, idx: usize) -> TimerEntry {
        let last_idx = self.heap.len() - 1;
        let removed = self.heap[idx];
        self.index_by_id.remove(removed.correlation_id);
        if idx == last_idx {
            self.heap.pop();
            return removed;
        }
        let replacement = self.heap.pop().unwrap();
        self.heap[idx] = replacement;
        self.index_by_id.put(replacement.correlation_id, idx);
        if idx > 0 && self.heap[idx].comes_before(&self.heap[(idx - 1) >> 1]) {
            self.sift_up(idx);
        } else {
            self.sift_down(idx);
        }
        removed
    }
}

impl TimerService for IndexedHeapTimerService {
    fn schedule_timer(&mut self, correlation_id: i64, deadline: i64) {
        if let Some(&idx) = self.index_by_id.get(correlation_id) {
            let old = self.heap[idx].deadline;
            self.heap[idx].deadline = deadline;
            if deadline < old {
                self.sift_up(idx);
            } else if deadline > old {
                self.sift_down(idx);
            }
            return;
        }
        let idx = self.heap.len();
        self.heap.push(TimerEntry {
            deadline,
            correlation_id,
        });
        self.index_by_id.put(correlation_id, idx);
        self.sift_up(idx);
    }

    fn cancel_timer(&mut self, correlation_id: i64) -> bool {
        let Some(&idx) = self.index_by_id.get(correlation_id) else {
            return false;
        };
        self.remove_at(idx);
        true
    }

    fn poll(
        &mut self,
        now: i64,
        max_batch: usize,
        on_expire: &mut dyn FnMut(i64) -> bool,
    ) -> usize {
        self.current_tick_time = now;
        let mut fired = 0usize;
        while fired < max_batch {
            let Some(top) = self.heap.first().copied() else {
                break;
            };
            if top.deadline > now {
                break;
            }
            if !on_expire(top.correlation_id) {
                break;
            }
            self.remove_at(0);
            fired += 1;
        }
        fired
    }

    fn current_tick_time(&self) -> i64 {
        self.current_tick_time
    }

    fn current_time(&mut self, now: i64) {
        self.current_tick_time = now;
    }

    fn snapshot(&self, on_timer: &mut dyn FnMut(i64, i64)) {
        let mut sorted: Vec<(i64, i64)> = self
            .heap
            .iter()
            .map(|e| (e.deadline, e.correlation_id))
            .collect();
        sorted.sort_unstable();
        for (deadline, correlation_id) in sorted {
            on_timer(correlation_id, deadline);
        }
    }

    fn len(&self) -> usize {
        self.heap.len()
    }

    fn clear(&mut self) {
        self.heap.clear();
        self.index_by_id.clear();
    }
}

const NULL_TIMER_ID: i64 = -1;

/// Timing-wheel [`TimerService`] matching upstream Aeron's `WheelTimerService`,
/// backed by [`agrona::DeadlineTimerWheel`] and [`agrona::collections::Prim2PrimHashMap`].
pub struct WheelTimerService {
    wheel: DeadlineTimerWheel,
    timer_id_by_correlation: Prim2PrimHashMap<i64, i64>,
    correlation_by_timer_id: Prim2ObjectHashMap<i64, i64>,
    deadline_by_correlation: Prim2ObjectHashMap<i64, i64>,
    overflow_timers: HashMap<i64, i64>,
    current_cluster_time: i64,
}

impl WheelTimerService {
    pub fn new(
        time_unit: TimeUnit,
        start_time: i64,
        tick_resolution: i64,
        ticks_per_wheel: usize,
    ) -> Self {
        let wheel = DeadlineTimerWheel::new(time_unit, start_time, tick_resolution, ticks_per_wheel)
            .expect("valid DeadlineTimerWheel configuration");
        Self {
            wheel,
            timer_id_by_correlation: Prim2PrimHashMap::new(NULL_TIMER_ID),
            correlation_by_timer_id: Prim2ObjectHashMap::new(),
            deadline_by_correlation: Prim2ObjectHashMap::new(),
            overflow_timers: HashMap::new(),
            current_cluster_time: start_time,
        }
    }

    #[inline]
    fn wheel_bounds(&self) -> Option<(i64, i64, i64)> {
        let start = self.wheel.start_time();
        let res = self.wheel.tick_resolution();
        let span = i64::MAX.saturating_sub(start);
        if res <= 0 || span < res.saturating_mul(2) {
            return None;
        }
        let shift = res.trailing_zeros();
        let max_tick = (span >> shift) - 2;
        let poll_limit = start + ((max_tick + 1) << shift);
        Some((start, poll_limit - 1, poll_limit))
    }
}

impl Default for WheelTimerService {
    fn default() -> Self {
        Self::new(TimeUnit::Milliseconds, 0, 1, 1024)
    }
}

impl TimerService for WheelTimerService {
    fn schedule_timer(&mut self, correlation_id: i64, deadline: i64) {
        self.overflow_timers.remove(&correlation_id);
        if let Some(old_timer_id) = self.timer_id_by_correlation.remove(correlation_id) {
            self.wheel.cancel_timer(old_timer_id);
            self.correlation_by_timer_id.remove(old_timer_id);
        }
        if let Some((start, max_wheel_time, _)) = self.wheel_bounds() {
            if deadline <= max_wheel_time {
                let timer_id = self.wheel.schedule_timer(deadline.max(start));
                self.timer_id_by_correlation.put(correlation_id, timer_id);
                self.correlation_by_timer_id.put(timer_id, correlation_id);
            } else {
                self.overflow_timers.insert(correlation_id, deadline);
            }
        } else {
            self.overflow_timers.insert(correlation_id, deadline);
        }
        self.deadline_by_correlation.put(correlation_id, deadline);
    }

    fn cancel_timer(&mut self, correlation_id: i64) -> bool {
        if self.overflow_timers.remove(&correlation_id).is_some() {
            self.deadline_by_correlation.remove(correlation_id);
            return true;
        }
        let Some(timer_id) = self.timer_id_by_correlation.remove(correlation_id) else {
            return false;
        };
        self.correlation_by_timer_id.remove(timer_id);
        self.deadline_by_correlation.remove(correlation_id);
        self.wheel.cancel_timer(timer_id)
    }

    fn poll(
        &mut self,
        now: i64,
        max_batch: usize,
        on_expire: &mut dyn FnMut(i64) -> bool,
    ) -> usize {
        self.current_cluster_time = now;
        let mut total = 0usize;
        let mut stop_requested = false;

        if let Some((start, _, poll_limit)) = self.wheel_bounds() {
            let target_now = now.clamp(start, poll_limit);
            if self.wheel.timer_count() == 0 {
                if target_now > self.wheel.current_tick_time() {
                    self.wheel.advance_current_tick_time(target_now);
                }
            } else if now >= start {
                while total < max_batch && !stop_requested && self.wheel.timer_count() > 0 {
                    if target_now > self.wheel.current_tick_time() {
                        let overflow = &self.overflow_timers;
                        if let Some(min_d) = self
                            .deadline_by_correlation
                            .iter()
                            .filter(|(corr_id, _)| !overflow.contains_key(corr_id))
                            .map(|(_, &d)| d.max(start))
                            .min()
                        {
                            let jump =
                                target_now.min(min_d.saturating_sub(self.wheel.tick_resolution()));
                            if jump > self.wheel.current_tick_time() {
                                self.wheel.advance_current_tick_time(jump);
                            }
                        }
                    }
                    let corr_map = &mut self.correlation_by_timer_id;
                    let rev_map = &mut self.timer_id_by_correlation;
                    let dl_map = &mut self.deadline_by_correlation;
                    let prev_tick = self.wheel.current_tick_time();
                    let polled =
                        self.wheel
                            .poll(target_now, max_batch - total, |_, _, _, timer_id| {
                                let Some(&corr_id) = corr_map.get(timer_id) else {
                                    return true;
                                };
                                let accepted = on_expire(corr_id);
                                if accepted {
                                    corr_map.remove(timer_id);
                                    rev_map.remove(corr_id);
                                    dl_map.remove(corr_id);
                                } else {
                                    stop_requested = true;
                                }
                                accepted
                            });
                    total += polled;
                    if polled == 0 && self.wheel.current_tick_time() == prev_tick {
                        break;
                    }
                }
            }
        }

        if total < max_batch && !stop_requested && !self.overflow_timers.is_empty() {
            let mut due: Vec<(i64, i64)> = self
                .overflow_timers
                .iter()
                .filter_map(|(&corr_id, &dl)| (now >= dl).then_some((dl, corr_id)))
                .collect();
            due.sort_unstable();
            for (_, corr_id) in due {
                if total >= max_batch {
                    break;
                }
                if on_expire(corr_id) {
                    self.overflow_timers.remove(&corr_id);
                    self.deadline_by_correlation.remove(corr_id);
                    total += 1;
                } else {
                    break;
                }
            }
        }

        total
    }

    fn current_tick_time(&self) -> i64 {
        self.wheel.current_tick_time().max(self.current_cluster_time)
    }

    fn current_time(&mut self, now: i64) {
        self.current_cluster_time = now;
        if self.wheel.timer_count() == 0 {
            if let Some((start, _, poll_limit)) = self.wheel_bounds() {
                let target_now = now.clamp(start, poll_limit);
                if target_now > self.wheel.current_tick_time() {
                    self.wheel.advance_current_tick_time(target_now);
                }
            }
        }
    }

    fn snapshot(&self, on_timer: &mut dyn FnMut(i64, i64)) {
        let mut sorted: Vec<(i64, i64)> = self
            .deadline_by_correlation
            .iter()
            .map(|(corr_id, &deadline)| (deadline, corr_id))
            .collect();
        sorted.sort_unstable();
        for (deadline, corr_id) in sorted {
            on_timer(corr_id, deadline);
        }
    }

    fn len(&self) -> usize {
        self.deadline_by_correlation.len()
    }

    fn clear(&mut self) {
        self.wheel.clear();
        self.timer_id_by_correlation.clear();
        self.correlation_by_timer_id.clear();
        self.deadline_by_correlation.clear();
        self.overflow_timers.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_heap_timer_deterministic_and_cancel() {
        let mut ts = IndexedHeapTimerService::new();
        ts.schedule_timer(10, 300);
        ts.schedule_timer(5, 100);
        ts.schedule_timer(3, 100);
        ts.schedule_timer(7, 200);
        ts.schedule_timer(5, 50); // reschedule earlier
        assert!(ts.cancel_timer(7));
        assert!(!ts.cancel_timer(99));
        assert_eq!(ts.len(), 3);

        let mut fired = Vec::new();
        ts.poll(500, 10, &mut |id| {
            fired.push(id);
            true
        });
        assert_eq!(fired, vec![5, 3, 10]);
        assert!(ts.is_empty());
    }

    #[test]
    fn wheel_timer_schedule_reschedule_cancel_and_expire() {
        let mut ts = WheelTimerService::new(TimeUnit::Milliseconds, 0, 1, 16);
        ts.schedule_timer(1, 5);
        ts.schedule_timer(2, 10);
        ts.schedule_timer(3, 15);
        ts.schedule_timer(1, 12); // reschedule
        assert!(ts.cancel_timer(2));
        assert!(!ts.cancel_timer(99));
        assert_eq!(ts.len(), 2);

        let mut fired = Vec::new();
        for t in 0..=20 {
            ts.poll(t, 4, &mut |id| {
                fired.push((t, id));
                true
            });
        }
        assert_eq!(fired.iter().map(|&(_, id)| id).collect::<Vec<_>>(), vec![1, 3]);
        assert!(ts.is_empty());
    }

    #[test]
    fn wheel_timer_extremes_multi_tick_jump_and_sorted_snapshot() {
        let mut ts = WheelTimerService::new(TimeUnit::Milliseconds, 100, 1, 16);
        ts.schedule_timer(i64::MIN, i64::MIN);
        ts.schedule_timer(42, i64::MAX);
        ts.schedule_timer(7, 5_000_000_000);
        ts.schedule_timer(5, 5_000_000_000);

        let mut snap = Vec::new();
        ts.snapshot(&mut |id, dl| snap.push((id, dl)));
        assert_eq!(
            snap,
            vec![
                (i64::MIN, i64::MIN),
                (5, 5_000_000_000),
                (7, 5_000_000_000),
                (42, i64::MAX),
            ]
        );

        let mut fired = Vec::new();
        // Single poll jumps across billions of empty ticks and expires i64::MIN, 5, and 7.
        ts.poll(5_000_000_000, 10, &mut |id| {
            fired.push(id);
            true
        });
        assert_eq!(fired[0], i64::MIN);
        let mut same_tick = fired[1..].to_vec();
        same_tick.sort_unstable();
        assert_eq!(same_tick, vec![5, 7]);
        assert_eq!(ts.len(), 1);

        let mut max_fired = Vec::new();
        ts.poll(i64::MAX - 1, 10, &mut |id| {
            max_fired.push(id);
            true
        });
        assert!(max_fired.is_empty());
        assert_eq!(ts.len(), 1);

        ts.poll(i64::MAX, 10, &mut |id| {
            max_fired.push(id);
            true
        });
        assert_eq!(max_fired, vec![42]);
        assert!(ts.is_empty());

        // Non-unit resolution (16 ticks) near i64::MAX must neither wrap/spin nor fire early.
        let mut hi = WheelTimerService::new(TimeUnit::Nanoseconds, 0, 16, 16);
        hi.schedule_timer(1, i64::MAX - 1);
        hi.schedule_timer(2, i64::MAX);
        let mut out = Vec::new();
        hi.poll(i64::MAX - 10, 10, &mut |id| {
            out.push(id);
            true
        });
        assert!(out.is_empty());
        hi.poll(i64::MAX - 1, 10, &mut |id| {
            out.push(id);
            true
        });
        assert_eq!(out, vec![1]);
        out.clear();
        hi.poll(i64::MAX, 10, &mut |id| {
            out.push(id);
            true
        });
        assert_eq!(out, vec![2]);
        assert!(hi.is_empty());

        // Negative start_time and start_time == i64::MAX both operate cleanly.
        let mut neg = WheelTimerService::new(TimeUnit::Milliseconds, -100, 1, 16);
        neg.schedule_timer(1, i64::MAX - 10);
        neg.schedule_timer(2, i64::MAX);
        let mut neg_out = Vec::new();
        neg.poll(i64::MAX, 10, &mut |id| {
            neg_out.push(id);
            true
        });
        assert_eq!(neg_out, vec![1, 2]);
        assert!(neg.is_empty());

        let mut at_max = WheelTimerService::new(TimeUnit::Milliseconds, i64::MAX, 1, 16);
        at_max.schedule_timer(9, i64::MAX);
        let mut at_max_out = Vec::new();
        at_max.poll(i64::MAX - 1, 10, &mut |id| {
            at_max_out.push(id);
            true
        });
        assert!(at_max_out.is_empty());
        at_max.poll(i64::MAX, 10, &mut |id| {
            at_max_out.push(id);
            true
        });
        assert_eq!(at_max_out, vec![9]);
        assert!(at_max.is_empty());
    }
}
