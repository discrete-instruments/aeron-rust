use std::cell::Cell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_benchmarks::{
    find_flag, has_flag, is_retryable_offer_error, now_ns, parse_bytes_arg, wait_for, BenchDriver,
    HdrHistogram, LatencySummary, ResourceUsage,
};
use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::clock::SystemNanoClock;

fn print_help() {
    println!(
        "Usage: bench-ipc-throughput [--quick] [--messages N] [--size B] [--term-length LEN] [--external-driver DIR]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("bench-ipc-throughput {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let quick = has_flag(&args, "--quick");
    let messages: usize = find_flag(&args, "--messages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 10_000 } else { 500_000 });
    let size: usize = find_flag(&args, "--size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let term_length = parse_bytes_arg(&args, "--term-length", 4 * 1024 * 1024);
    let ext_dir = find_flag(&args, "--external-driver").map(PathBuf::from);

    let bench_driver = match BenchDriver::open_or_launch(ext_dir.as_deref(), "ipctput", term_length) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bench-ipc-throughput driver failed: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&bench_driver.aeron_dir)).unwrap();
    let sub = aeron.add_subscription(IPC_CHANNEL, 1200).unwrap();
    let mut pub_ = aeron.add_exclusive_publication(IPC_CHANNEL, 1200).unwrap();
    if !wait_for(Duration::from_secs(10), || pub_.is_connected() && sub.is_connected()) {
        eprintln!("bench-ipc-throughput timed out waiting for IPC connection");
        return ExitCode::from(1);
    }

    let rx_count = Arc::new(AtomicUsize::new(0));
    let rx_done = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let rx_count_c = Arc::clone(&rx_count);
    let rx_done_c = Arc::clone(&rx_done);
    let stop_c = Arc::clone(&stop);
    let sub_thread = std::thread::Builder::new()
        .name("bench-ipc-sub".into())
        .spawn(move || {
            let local = Cell::new(0usize);
            let mut assembler = FragmentAssembler::new(|_, _| local.set(local.get() + 1));
            while local.get() < messages && !stop_c.load(Ordering::Acquire) && !sub.is_closed() {
                let n = sub.poll(|data, hdr| assembler.on_fragment(data, hdr), 64);
                if n == 0 {
                    std::hint::spin_loop();
                }
            }
            rx_count_c.store(local.get(), Ordering::Release);
            rx_done_c.store(true, Ordering::Release);
        })
        .unwrap();

    let clock = SystemNanoClock;
    let ru_before = ResourceUsage::capture();
    let start_ns = now_ns(&clock);
    let payload = vec![0x55u8; size];
    let mut hist = HdrHistogram::new();

    for i in 0..messages {
        let sample = (i & 63) == 0;
        let t0 = if sample { now_ns(&clock) as u64 } else { 0 };
        while let Err(e) = pub_.offer(&payload) {
            if !is_retryable_offer_error(&e) {
                eprintln!("bench-ipc-throughput offer failed: {e:?}");
                stop.store(true, Ordering::Release);
                let _ = sub_thread.join();
                return ExitCode::from(1);
            }
            std::hint::spin_loop();
        }
        if sample {
            hist.record_value((now_ns(&clock) as u64).saturating_sub(t0));
        }
    }
    while !rx_done.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    let elapsed_ns = (now_ns(&clock) - start_ns).max(1) as u64;
    let ru_after = ResourceUsage::capture().delta_since(ru_before);
    let _ = sub_thread.join();
    let received = rx_count.load(Ordering::Acquire);
    if received < messages {
        eprintln!("bench-ipc-throughput subscriber stopped early: {received}/{messages}");
        return ExitCode::from(1);
    }

    let summary = LatencySummary::from_histogram(
        "bench-ipc-throughput",
        messages as u64,
        size,
        elapsed_ns,
        &hist,
        ru_after,
    );
    println!("{summary}");
    ExitCode::SUCCESS
}
