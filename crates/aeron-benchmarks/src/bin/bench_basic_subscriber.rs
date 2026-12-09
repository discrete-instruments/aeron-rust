use std::cell::Cell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use aeron_benchmarks::{find_flag, has_flag, now_ns, wait_for, BenchDriver, ResourceUsage};
use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::clock::SystemNanoClock;

fn print_help() {
    println!(
        "Usage: bench-basic-subscriber [--dir DIR] [--channel URI] [--stream ID] [--messages N] [--quick] [--ready-file PATH]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("bench-basic-subscriber {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let quick = has_flag(&args, "--quick");
    let ext_dir = find_flag(&args, "--dir").map(PathBuf::from);
    let ready_file = find_flag(&args, "--ready-file").map(PathBuf::from);
    let channel = find_flag(&args, "--channel").unwrap_or_else(|| IPC_CHANNEL.to_string());
    let stream_id: i32 = find_flag(&args, "--stream")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1001);
    let messages: usize = find_flag(&args, "--messages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 1_000 } else { 50_000 });

    let bench_driver = match BenchDriver::open_or_launch(ext_dir.as_deref(), "basicsub", 1024 * 1024) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bench-basic-subscriber driver failed: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&bench_driver.aeron_dir)).unwrap();
    let sub = aeron.add_subscription(&channel, stream_id).unwrap();
    if let Some(rf) = ready_file {
        let _ = std::fs::write(rf, b"ready\n");
    }

    if !wait_for(Duration::from_secs(15), || sub.is_connected()) {
        eprintln!("bench-basic-subscriber timed out waiting for publisher");
        return ExitCode::from(1);
    }

    let clock = SystemNanoClock;
    let ru_before = ResourceUsage::capture();
    let start_ns = now_ns(&clock);
    let received = Cell::new(0usize);
    let last_size = Cell::new(0usize);
    let mut assembler = FragmentAssembler::new(|data, _| {
        received.set(received.get() + 1);
        last_size.set(data.len());
    });

    while received.get() < messages && !sub.is_closed() {
        let n = sub.poll(|data, hdr| assembler.on_fragment(data, hdr), 64);
        if n == 0 {
            std::thread::yield_now();
        }
    }
    let rx = received.get();
    let sz = last_size.get();
    let elapsed_ns = (now_ns(&clock) - start_ns).max(1) as u64;
    let secs = (elapsed_ns as f64) / 1_000_000_000.0;
    let total_bytes = (rx as f64) * (sz as f64);
    let ru_after = ResourceUsage::capture().delta_since(ru_before);
    println!(
        "bench-basic-subscriber: msgs={} size={}B rate={:.0} msgs/s ({:.2} MB/s) | latency=n/a | rss={}KiB minflt={} majflt={}",
        rx,
        sz,
        (rx as f64) / secs,
        (total_bytes / (1024.0 * 1024.0)) / secs,
        ru_after.max_rss_kib,
        ru_after.minor_page_faults,
        ru_after.major_page_faults,
    );
    ExitCode::SUCCESS
}
