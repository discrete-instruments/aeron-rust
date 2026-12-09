use std::future::Future;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::Duration;

use aeron_async::{AsyncExclusivePublication, AsyncPublication, AsyncSubscription, PollStrategy};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("aeron_async_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ParkFlag {
    notified: Mutex<bool>,
    cvar: Condvar,
}

fn park_waker(flag: &Arc<ParkFlag>) -> Waker {
    unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
        let arc = Arc::from_raw(ptr as *const ParkFlag);
        let cloned = Arc::clone(&arc);
        std::mem::forget(arc);
        RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
    }
    unsafe fn wake_fn(ptr: *const ()) {
        let arc = Arc::from_raw(ptr as *const ParkFlag);
        *arc.notified.lock().unwrap() = true;
        arc.cvar.notify_one();
    }
    unsafe fn wake_by_ref_fn(ptr: *const ()) {
        let arc = Arc::from_raw(ptr as *const ParkFlag);
        *arc.notified.lock().unwrap() = true;
        arc.cvar.notify_one();
        std::mem::forget(arc);
    }
    unsafe fn drop_fn(ptr: *const ()) {
        drop(Arc::from_raw(ptr as *const ParkFlag));
    }
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);

    let cloned = Arc::clone(flag);
    unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)) }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let flag = Arc::new(ParkFlag {
        notified: Mutex::new(false),
        cvar: Condvar::new(),
    });
    let waker = park_waker(&flag);
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(fut);
    loop {
        *flag.notified.lock().unwrap() = false;
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => {
                let mut guard = flag.notified.lock().unwrap();
                while !*guard {
                    guard = flag.cvar.wait(guard).unwrap();
                }
            }
        }
    }
}

#[test]
fn async_pub_sub_exclusive_and_fragmented_backoff() {
    let dir = TempDir::new("ipc");
    let aeron_dir = dir.0.join("aeron");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_ipc_term_buffer_length(64 * 1024);
    let _driver = MediaDriver::launch(d_ctx).unwrap();
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir)).unwrap();

    let strategy = PollStrategy::Backoff {
        initial: Duration::from_micros(50),
        max: Duration::from_millis(2),
    };
    let apub = AsyncPublication::with_strategy(
        aeron.add_publication("aeron:ipc", 1100).unwrap(),
        strategy,
    );
    let mut epub = AsyncExclusivePublication::with_strategy(
        aeron.add_exclusive_publication("aeron:ipc", 1101).unwrap(),
        PollStrategy::YieldImmediate,
    );
    let mut sub1 = AsyncSubscription::with_strategy(
        aeron.add_subscription("aeron:ipc", 1100).unwrap(),
        strategy,
    );
    let sub2 = AsyncSubscription::new(aeron.add_subscription("aeron:ipc", 1101).unwrap());

    block_on(async {
        apub.wait_connected().await.unwrap();
        sub1.wait_connected().await.unwrap();
        epub.wait_connected().await.unwrap();
        sub2.wait_connected().await.unwrap();

        // ConcurrentPublication multi-fragment offer + AsyncSubscription reassembly
        let big_payload = vec![0x7Eu8; 4096];
        apub.offer(&big_payload).await.unwrap();
        let rx1 = sub1.next_message().await.unwrap();
        assert_eq!(rx1, big_payload);

        // ConcurrentPublication try_claim_and_commit
        apub.try_claim_and_commit(16, |dst| dst.copy_from_slice(b"claimed-async-16"))
            .await
            .unwrap();
        let rx_claim = sub1.next_message().await.unwrap();
        assert_eq!(rx_claim, b"claimed-async-16");

        // ExclusivePublication offer + next_fragment
        epub.offer(b"excl-async").await.unwrap();
        let rx2 = sub2.next_fragment().await.unwrap();
        assert_eq!(rx2, b"excl-async");

        // Background receiver thread wakes Pending next_message after delay via Backoff timer wheel
        let flag = Arc::new(AtomicBool::new(false));
        let flag_tx = Arc::clone(&flag);
        let pub_move = apub.into_inner();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            while pub_move.offer(b"delayed-wake").is_err() {
                std::thread::yield_now();
            }
            flag_tx.store(true, Ordering::Release);
        });
        let delayed = sub1.next_message().await.unwrap();
        assert_eq!(delayed, b"delayed-wake");
        assert!(flag.load(Ordering::Acquire));
        handle.join().unwrap();
    });
}
