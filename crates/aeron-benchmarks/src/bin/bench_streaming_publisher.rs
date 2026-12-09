use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_benchmarks::{find_flag, has_flag, now_ns, wait_for, BenchDriver, HdrHistogram, LatencySummary, ResourceUsage};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::clock::SystemNanoClock;

fn print_help() {
    println!(
        "Usage: bench-streaming-publisher [--quick] [--messages N] [--size B] [--channel URI] [--external-driver DIR]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("bench-streaming-publisher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let quick = has_flag(&args, "--quick");
    let messages: usize = find_flag(&args, "--messages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 5_000 } else { 200_000 });
    let size: usize = find_flag(&args, "--size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let channel = find_flag(&args, "--channel").unwrap_or_else(|| IPC_CHANNEL.to_string());
    let ext_dir = find_flag(&args, "--external-driver").map(PathBuf::from);

    let bench_driver = match BenchDriver::open_or_launch(ext_dir.as_deref(), "stream", 1024 * 1024) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bench-streaming-publisher driver failed: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&bench_driver.aeron_dir)).unwrap();
    let sub = aeron.add_subscription(&channel, 1300).unwrap();
    let mut pub_ = aeron.add_exclusive_publication(&channel, 1300).unwrap();
    if !wait_for(Duration::from_secs(10), || pub_.is_connected() && sub.is_connected()) {
        eprintln!("bench-streaming-publisher timed out waiting for connection");
        return ExitCode::from(1);
    }

    let rx_done = Arc::new(AtomicBool::new(false));
    let rx_done_c = Arc::clone(&rx_done);
    let sub_thread = std::thread::Builder::new()
        .name("bench-stream-sub".into())
        .spawn(move || {
            let mut local = 0usize;
            while local < messages {
                if sub.poll(|_, _| local += 1, 64) == 0 {
                    std::hint::spin_loop();
                }
            }
            rx_done_c.store(true, Ordering::Release);
        })
        .unwrap();

    let clock = SystemNanoClock;
    let ru_before = ResourceUsage::capture();
    let start_ns = now_ns(&clock);
    let mut hist = HdrHistogram::new();

    for i in 0..messages {
        let t0 = now_ns(&clock) as u64;
        loop {
            match pub_.try_claim(size) {
                Ok((_pos, mut claim)) => {
                    claim.data_mut().fill((i & 0xFF) as u8);
                    claim.commit();
                    break;
                }
                Err(_) => std::hint::spin_loop(),
            }
        }
        if (i & 31) == 0 {
            hist.record_value((now_ns(&clock) as u64).saturating_sub(t0));
        }
    }
    while !rx_done.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    let elapsed_ns = (now_ns(&clock) - start_ns).max(1) as u64;
    let ru_after = ResourceUsage::capture().delta_since(ru_before);
    let _ = sub_thread.join();

    let summary = LatencySummary::from_histogram(
        "bench-streaming-publisher",
        messages as u64,
        size,
        elapsed_ns,
        &hist,
        ru_after,
    );
    println!("{summary}");
    ExitCode::SUCCESS
}
