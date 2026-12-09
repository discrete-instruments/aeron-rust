use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag, wait_until,
    RateReporter, SampleDriver,
};

const DEFAULT_CHANNEL: &str = "aeron:udp?endpoint=localhost:20121";

fn print_help() {
    println!(
        "Usage: streaming-publisher [--dir DIR] [--embedded] [--channel URI] [--stream ID] \
[--messages N] [--size BYTES] [--report-interval-ms MS] [--linger-ms MS] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("streaming-publisher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let channel = flag_value(&args, "--channel").unwrap_or_else(|| DEFAULT_CHANNEL.to_string());
    let stream_id = match parse_flag::<i32>(&args, "--stream") {
        Ok(v) => v.unwrap_or(1001),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(100_000),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let size = match parse_flag::<usize>(&args, "--size") {
        Ok(v) => v.unwrap_or(64).max(8),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let report_interval_ms = match parse_flag::<u64>(&args, "--report-interval-ms") {
        Ok(v) => v.unwrap_or(1_000),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let linger_ms = match parse_flag::<u64>(&args, "--linger-ms") {
        Ok(v) => v.unwrap_or(200),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(1_048_576),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("streaming-publisher: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "streampub", term_length)
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("streaming-publisher: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("streaming-publisher: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let mut publication = match aeron.add_exclusive_publication(&channel, stream_id) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("streaming-publisher: add_exclusive_publication failed: {e}");
            return ExitCode::from(1);
        }
    };

    let timeout = Duration::from_secs(timeout_secs);
    if !wait_until(timeout, shutdown, || publication.is_connected()) {
        eprintln!("streaming-publisher: timed out waiting for subscriber");
        return ExitCode::from(1);
    }

    let use_claim = size <= publication.max_payload_length();
    let mut fallback = vec![0x5Au8; size];
    let clock = SystemNanoClock;
    let mut reporter = RateReporter::new("streaming-publisher", report_interval_ms);

    for seq in 0..messages {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let res = if use_claim {
                match publication.try_claim(size) {
                    Ok((pos, mut claim)) => {
                        let off = claim.offset();
                        claim.put_bytes(&fallback);
                        claim.buffer().put_long(off, seq as i64);
                        claim.commit();
                        Ok(pos)
                    }
                    Err(e) => Err(e),
                }
            } else {
                fallback[..8].copy_from_slice(&(seq as u64).to_le_bytes());
                publication.offer(&fallback)
            };
            match res {
                Ok(_) => break,
                Err(e) if is_retryable_offer(&e) => {
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                        eprintln!("streaming-publisher: timed out offering seq {seq}: {e}");
                        return ExitCode::from(1);
                    }
                    std::thread::yield_now();
                }
                Err(e) => {
                    eprintln!("streaming-publisher: offer failed: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        reporter.on_message(size);
        if (seq & 255) == 0 {
            reporter.maybe_report(clock.nano_time());
        }
    }

    reporter.report_final(clock.nano_time());
    if linger_ms > 0 && !shutdown.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(linger_ms));
    }
    ExitCode::SUCCESS
}
