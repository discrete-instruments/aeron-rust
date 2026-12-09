use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use aeron_client::{ConcurrentPublication, ExclusivePublication, Image, Subscription};
use aeron_common::concurrent::counters::COUNTER_VALUE_LENGTH;
use aeron_common::concurrent::{AlignedBuffer, AtomicCounter};
use aeron_common::logbuffer::descriptor::{
    initialise_tail_counters, metadata_init, LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
    LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION, LOG_BUFFER_TYPE_PUBLICATION_IMAGE, TERM_MIN_LENGTH,
};
use aeron_common::logbuffer::LogBuffers;

struct CountingAlloc;

thread_local! {
    static COUNT_ALLOCS: Cell<bool> = const { Cell::new(false) };
}

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNT_ALLOCS.with(Cell::get) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNT_ALLOCS.with(Cell::get) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

struct AllocGuard;

impl AllocGuard {
    fn enter() -> Self {
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        COUNT_ALLOCS.with(|c| c.set(true));
        Self
    }

    fn count(&self) -> usize {
        ALLOC_COUNT.load(Ordering::SeqCst)
    }
}

impl Drop for AllocGuard {
    fn drop(&mut self) {
        COUNT_ALLOCS.with(|c| c.set(false));
    }
}

fn setup_log_buffers(log_type: u8) -> LogBuffers {
    let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
    let meta = logs.meta_data();
    initialise_tail_counters(meta, 1, 1, 0);
    metadata_init(
        meta,
        i64::MAX,
        1,
        1,
        42,
        1,
        1408,
        TERM_MIN_LENGTH as i32,
        4096,
        32768,
        32768,
        0,
        0,
        0,
        0,
        0,
        0,
        16,
        1,
        1001,
        -1,
        -1,
        0,
        0,
        0,
        0,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
        log_type,
    );
    logs
}

fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}

#[test]
fn compile_time_send_sync_guarantees_and_zero_alloc_hot_paths() {
    assert_send::<ExclusivePublication>();
    assert_send::<ConcurrentPublication>();
    assert_sync::<ConcurrentPublication>();
    assert_send::<Subscription>();
    assert_sync::<Subscription>();

    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 4);
    let (lim_ex, lim_cc, sub_pos_img, sub_pos_sub) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 2).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 3).unwrap(),
        )
    };
    lim_ex.set(i64::MAX);
    lim_cc.set(i64::MAX);
    sub_pos_img.set(0);
    sub_pos_sub.set(0);

    let logs_ex = setup_log_buffers(LOG_BUFFER_TYPE_EXCLUSIVE_PUBLICATION);
    let mut pub_ex = ExclusivePublication::new_standalone(
        "aeron:ipc",
        1001,
        11,
        lim_ex,
        logs_ex.clone(),
        1,
    );

    let logs_cc = setup_log_buffers(LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION);
    let pub_cc = ConcurrentPublication::new_standalone(
        "aeron:ipc",
        1002,
        12,
        lim_cc,
        logs_cc.clone(),
        2,
    );

    let img_only = Image::new_standalone(10, 20, 11, 1001, sub_pos_img, logs_ex.clone(), "aeron:ipc");
    // Ensure Publication image flag set properly
    logs_ex
        .meta_data()
        .put_byte(aeron_common::logbuffer::descriptor::LOG_TYPE_OFFSET, LOG_BUFFER_TYPE_PUBLICATION_IMAGE);

    let img_for_sub = Arc::new(Image::new_standalone(
        11,
        21,
        12,
        1002,
        sub_pos_sub,
        logs_cc,
        "aeron:ipc",
    ));
    let sub = Subscription::new_standalone("aeron:ipc", 1002, 21, vec![img_for_sub]);

    let payload = [0xABu8; 64];

    // Warm up each hot path before enabling allocation counting
    for _ in 0..4 {
        pub_ex.offer(&payload).unwrap();
        let (_pos, mut claim) = pub_ex.try_claim(16).unwrap();
        claim.put_bytes_at(0, b"12345678");
        claim.put_i64(8, 99);
        claim.commit();
        pub_cc.offer(&payload).unwrap();
        assert!(img_only.poll(|_, _| {}, 8) >= 1);
        assert!(sub.poll(|_, _| {}, 8) >= 1);
    }

    // 1. ExclusivePublication::offer
    {
        let guard = AllocGuard::enter();
        for _ in 0..64 {
            std::hint::black_box(pub_ex.offer(&payload).unwrap());
        }
        assert_eq!(guard.count(), 0, "ExclusivePublication::offer allocated");
    }

    // 2. ExclusivePublication::try_claim + put_bytes_at + put_i64 + commit
    {
        let guard = AllocGuard::enter();
        for i in 0..64i64 {
            let (_pos, mut claim) = pub_ex.try_claim(16).unwrap();
            claim.put_bytes_at(0, b"hot-path");
            claim.put_i64(8, i);
            claim.commit();
        }
        assert_eq!(guard.count(), 0, "ExclusivePublication::try_claim allocated");
    }

    // 3. ConcurrentPublication::offer
    {
        let guard = AllocGuard::enter();
        for _ in 0..64 {
            std::hint::black_box(pub_cc.offer(&payload).unwrap());
        }
        assert_eq!(guard.count(), 0, "ConcurrentPublication::offer allocated");
    }

    // 4. Image::poll
    {
        let guard = AllocGuard::enter();
        let mut delivered = 0usize;
        while img_only.poll(|d, _| delivered += d.len(), 32) > 0 {}
        assert!(delivered > 0);
        assert_eq!(guard.count(), 0, "Image::poll allocated");
    }

    // 5. Subscription::poll
    {
        let guard = AllocGuard::enter();
        let mut delivered = 0usize;
        while sub.poll(|d, _| delivered += d.len(), 32) > 0 {}
        assert!(delivered > 0);
        assert_eq!(guard.count(), 0, "Subscription::poll allocated");
    }
}
