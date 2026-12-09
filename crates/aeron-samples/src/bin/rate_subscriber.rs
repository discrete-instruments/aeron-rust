use std::cell::RefCell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, parse_flag, write_ready_file, RateReporter,
    SampleDriver,
};

const DEFAULT_CHANNEL: &str = "aeron:udp?endpoint=localhost:20121";

fn print_help() {
    println!(
        "Usage: rate-subscriber [--dir DIR] [--embedded] [--channel URI] [--stream ID] \
[--messages N] [--fragment-limit N] [--report-interval-ms MS] [--ready-file PATH] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("rate-subscriber {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let ready_file = flag_value(&args, "--ready-file").map(PathBuf::from);
    let channel = flag_value(&args, "--channel").unwrap_or_else(|| DEFAULT_CHANNEL.to_string());
    let stream_id = match parse_flag::<i32>(&args, "--stream") {
        Ok(v) => v.unwrap_or(1001),
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let target_messages = match parse_flag::<u64>(&args, "--messages") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let fragment_limit = match parse_flag::<usize>(&args, "--fragment-limit") {
        Ok(v) => v.unwrap_or(256).max(1),
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let report_interval_ms = match parse_flag::<u64>(&args, "--report-interval-ms") {
        Ok(v) => v.unwrap_or(1_000),
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(1_048_576),
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rate-subscriber: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "ratesub", term_length)
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rate-subscriber: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rate-subscriber: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let subscription = match aeron.add_subscription(&channel, stream_id) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rate-subscriber: add_subscription failed: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(ref rf) = ready_file {
        if let Err(e) = write_ready_file(rf) {
            eprintln!("rate-subscriber: write_ready_file failed: {e}");
            return ExitCode::from(1);
        }
    }

    let clock = SystemNanoClock;
    let reporter = RefCell::new(RateReporter::new("rate-subscriber", report_interval_ms));
    let mut asm = FragmentAssembler::new(|data, _| {
        reporter.borrow_mut().on_message(data.len());
    });
    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs(s));

    while !shutdown.load(Ordering::Acquire) {
        if let Some(target) = target_messages {
            if reporter.borrow().total_messages() >= target {
                break;
            }
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                eprintln!(
                    "rate-subscriber: timed out (received={}, expected={:?})",
                    reporter.borrow().total_messages(),
                    target_messages
                );
                return ExitCode::from(1);
            }
        }
        let n = subscription.poll(|d, h| asm.on_fragment(d, h), fragment_limit);
        reporter.borrow_mut().maybe_report(clock.nano_time());
        if n == 0 {
            std::thread::yield_now();
        }
    }

    reporter.borrow().report_final(clock.nano_time());
    ExitCode::SUCCESS
}
