use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use aeron_common::concurrent::AtomicCounter;

/// Lock-free fixed-capacity DPDK mbuf tracker (`91` available / `77` alloc fail).
pub struct DpdkMempool {
    capacity: usize,
    available: AtomicUsize,
    next_handle: AtomicUsize,
    forced_empty: AtomicBool,
    available_counter: Option<AtomicCounter>,
    alloc_fail_counter: Option<AtomicCounter>,
}

impl DpdkMempool {
    pub fn new(
        capacity: usize,
        available_counter: Option<AtomicCounter>,
        alloc_fail_counter: Option<AtomicCounter>,
    ) -> Self {
        let cap = capacity.max(1);
        if let Some(ref c) = available_counter {
            c.set(cap as i64);
        }
        Self {
            capacity: cap,
            available: AtomicUsize::new(cap),
            next_handle: AtomicUsize::new(0),
            forced_empty: AtomicBool::new(false),
            available_counter,
            alloc_fail_counter,
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn available(&self) -> usize {
        if self.forced_empty.load(Ordering::Acquire) {
            0
        } else {
            self.available.load(Ordering::Acquire)
        }
    }

    pub fn set_forced_empty(&self, empty: bool) {
        self.forced_empty.store(empty, Ordering::Release);
        if let Some(ref c) = self.available_counter {
            c.set(if empty {
                0
            } else {
                self.available.load(Ordering::Acquire) as i64
            });
        }
    }

    /// Acquires one mbuf handle without heap allocation or blocking locks.
    #[inline]
    pub fn try_alloc(&self) -> Option<u32> {
        if self.forced_empty.load(Ordering::Acquire) {
            if let Some(ref c) = self.alloc_fail_counter {
                c.increment();
            }
            if let Some(ref c) = self.available_counter {
                c.set(0);
            }
            return None;
        }
        let mut cur = self.available.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                if let Some(ref c) = self.alloc_fail_counter {
                    c.increment();
                }
                return None;
            }
            let next = cur - 1;
            match self.available.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if let Some(ref c) = self.available_counter {
                        c.set(next as i64);
                    }
                    let id = (self.next_handle.fetch_add(1, Ordering::Relaxed) % self.capacity) as u32;
                    return Some(id);
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases an mbuf handle back into the pool without heap allocation or blocking locks.
    #[inline]
    pub fn free(&self, _handle: u32) {
        let mut cur = self.available.load(Ordering::Acquire);
        while cur < self.capacity {
            let next = cur + 1;
            match self.available.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if let Some(ref c) = self.available_counter {
                        let shown = if self.forced_empty.load(Ordering::Acquire) {
                            0
                        } else {
                            next as i64
                        };
                        c.set(shown);
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}
