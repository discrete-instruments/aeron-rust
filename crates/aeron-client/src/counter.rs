use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aeron_common::concurrent::{AtomicCounter, CountersReader};
use aeron_common::error::Result;

use crate::client_conductor::ClientConductorInner;

/// Client-side handle to a driver-allocated shared-memory counter (dynamic or static).
pub struct Counter {
    conductor: Arc<ClientConductorInner>,
    atomic: AtomicCounter,
    counters_reader: CountersReader,
    registration_id: i64,
    correlation_id: i64,
    is_static: bool,
    is_closed: AtomicBool,
}

impl Counter {
    pub(crate) fn new(
        conductor: Arc<ClientConductorInner>,
        atomic: AtomicCounter,
        counters_reader: CountersReader,
        registration_id: i64,
        correlation_id: i64,
        is_static: bool,
    ) -> Self {
        Self {
            conductor,
            atomic,
            counters_reader,
            registration_id,
            correlation_id,
            is_static,
            is_closed: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn id(&self) -> i32 {
        self.atomic.id()
    }

    #[inline]
    pub fn registration_id(&self) -> i64 {
        self.registration_id
    }

    #[inline]
    pub fn correlation_id(&self) -> i64 {
        self.correlation_id
    }

    #[inline]
    pub fn is_static(&self) -> bool {
        self.is_static
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire) || self.conductor.is_closed()
    }

    #[inline]
    pub fn atomic(&self) -> AtomicCounter {
        self.atomic
    }

    #[inline]
    pub fn get(&self) -> i64 {
        self.atomic.get()
    }

    #[inline]
    pub fn set(&self, value: i64) {
        if self.is_closed() {
            return;
        }
        self.atomic.set(value);
    }

    #[inline]
    pub fn increment(&self) -> i64 {
        if self.is_closed() {
            return 0;
        }
        self.atomic.increment()
    }

    #[inline]
    pub fn increment_ordered(&self) -> i64 {
        if self.is_closed() {
            return 0;
        }
        self.atomic.increment_ordered()
    }

    #[inline]
    pub fn decrement(&self) -> i64 {
        if self.is_closed() {
            return 0;
        }
        self.atomic.decrement()
    }

    #[inline]
    pub fn get_and_add(&self, value: i64) -> i64 {
        if self.is_closed() {
            return 0;
        }
        self.atomic.get_and_add(value)
    }

    #[inline]
    pub fn cas(&self, expected: i64, updated: i64) -> bool {
        if self.is_closed() {
            return false;
        }
        self.atomic.cas(expected, updated)
    }

    pub fn label(&self) -> Result<String> {
        self.counters_reader.get_counter_label(self.atomic.id())
    }

    pub fn close(&self) -> Result<()> {
        if !self.is_closed.swap(true, Ordering::AcqRel) && !self.is_static {
            self.conductor.remove_counter(self.registration_id)?;
        }
        Ok(())
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
