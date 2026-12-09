use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use aeron_benchmarks::{
    find_flag, has_flag, is_retryable_offer_error, now_ns, wait_for, BenchDriver, HdrHistogram,
    LatencySummary, ResourceUsage,
};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::clock::SystemNanoClock;

fn print_help() {
    println!(
        "Usage: bench-basic-publisher [--dir DIR] [--channel URI] [--stream ID] [--messages N] [--size B] [--quick]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("bench-basic-publisher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let quick = has_flag(&args, "--quick");
    let ext_dir = find_flag(&args, "--dir").map(PathBuf::from);
    let channel = find_flag(&args, "--channel").unwrap_or_else(|| IPC_CHANNEL.to_string());
    let stream_id: i32 = find_flag(&args, "--stream")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1001);
    let messages: usize = find_flag(&args, "--messages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 1_000 } else { 50_000 });
    let size: usize = find_flag(&args, "--size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);

    let bench_driver = match BenchDriver::open_or_launch(ext_dir.as_deref(), "basicpub", 1024 * 1024) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bench-basic-publisher driver failed: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&bench_driver.aeron_dir)).unwrap();
    let mut pub_ = aeron.add_exclusive_publication(&channel, stream_id).unwrap();
    if !wait_for(Duration::from_secs(15), || pub_.is_connected()) {
        eprintln!("bench-basic-publisher timed out waiting for subscriber");
        return ExitCode::from(1);
    }

    let clock = SystemNanoClock;
    let ru_before = ResourceUsage::capture();
    let start_ns = now_ns(&clock);
    let mut hist = HdrHistogram::new();
    let payload = vec![0x33u8; size];

    for i in 0..messages {
        let t0 = now_ns(&clock) as u64;
        while let Err(e) = pub_.offer(&payload) {
            if !is_retryable_offer_error(&e) {
                eprintln!("bench-basic-publisher offer failed: {e:?}");
                return ExitCode::from(1);
            }
            std::thread::yield_now();
        }
        if (i & 15) == 0 {
            hist.record_value((now_ns(&clock) as u64).saturating_sub(t0));
        }
    }
    let elapsed_ns = (now_ns(&clock) - start_ns).max(1) as u64;
    let ru_after = ResourceUsage::capture().delta_since(ru_before);
    let summary = LatencySummary::from_histogram(
        "bench-basic-publisher",
        messages as u64,
        size,
        elapsed_ns,
        &hist,
        ru_after,
    );
    println!("{summary}");
    ExitCode::SUCCESS
}
