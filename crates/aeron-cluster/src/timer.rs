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
        for entry in &self.heap {
            on_timer(entry.correlation_id, entry.deadline);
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
    correlation_by_timer_id: Prim2PrimHashMap<i64, i64>,
    deadline_by_correlation: Prim2ObjectHashMap<i64, i64>,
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
            correlation_by_timer_id: Prim2PrimHashMap::new(i64::MIN),
            deadline_by_correlation: Prim2ObjectHashMap::new(),
            current_cluster_time: start_time,
        }
    }
}

impl Default for WheelTimerService {
    fn default() -> Self {
        Self::new(TimeUnit::Milliseconds, 0, 1, 1024)
    }
}

impl TimerService for WheelTimerService {
    fn schedule_timer(&mut self, correlation_id: i64, deadline: i64) {
        if let Some(old_timer_id) = self.timer_id_by_correlation.remove(correlation_id) {
            self.wheel.cancel_timer(old_timer_id);
            self.correlation_by_timer_id.remove(old_timer_id);
        }
        let timer_id = self.wheel.schedule_timer(deadline);
        self.timer_id_by_correlation.put(correlation_id, timer_id);
        self.correlation_by_timer_id.put(timer_id, correlation_id);
        self.deadline_by_correlation.put(correlation_id, deadline);
    }

    fn cancel_timer(&mut self, correlation_id: i64) -> bool {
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
        let corr_map = &mut self.correlation_by_timer_id;
        let rev_map = &mut self.timer_id_by_correlation;
        let dl_map = &mut self.deadline_by_correlation;
        self.wheel.poll(now, max_batch, |_, _, _, timer_id| {
            let Some(corr_id) = corr_map.get(timer_id) else {
                return true;
            };
            let accepted = on_expire(corr_id);
            if accepted {
                corr_map.remove(timer_id);
                rev_map.remove(corr_id);
                dl_map.remove(corr_id);
            }
            accepted
        })
    }

    fn current_tick_time(&self) -> i64 {
        self.wheel.current_tick_time().max(self.current_cluster_time)
    }

    fn current_time(&mut self, now: i64) {
        self.current_cluster_time = now;
    }

    fn snapshot(&self, on_timer: &mut dyn FnMut(i64, i64)) {
        for (corr_id, &deadline) in self.deadline_by_correlation.iter() {
            on_timer(corr_id, deadline);
        }
    }

    fn len(&self) -> usize {
        self.wheel.timer_count().max(0) as usize
    }

    fn clear(&mut self) {
        self.wheel.clear();
        self.timer_id_by_correlation.clear();
        self.correlation_by_timer_id.clear();
        self.deadline_by_correlation.clear();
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
}
