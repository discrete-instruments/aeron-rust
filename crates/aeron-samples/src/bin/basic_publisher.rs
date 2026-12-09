use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag, wait_until,
    SampleDriver,
};

const DEFAULT_CHANNEL: &str = "aeron:udp?endpoint=localhost:20121";

fn print_help() {
    println!(
        "Usage: basic-publisher [--dir DIR] [--embedded] [--channel URI] [--stream ID] \
[--messages N] [--size BYTES] [--interval-ms MS] [--linger-ms MS] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("basic-publisher {}", env!("CARGO_PKG_VERSION"));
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
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(10),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let size = match parse_flag::<usize>(&args, "--size") {
        Ok(v) => v.unwrap_or(64).max(1),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let interval_ms = match parse_flag::<u64>(&args, "--interval-ms") {
        Ok(v) => v.unwrap_or(1_000),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let linger_ms = match parse_flag::<u64>(&args, "--linger-ms") {
        Ok(v) => v.unwrap_or(200),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(65_536),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("basic-publisher: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "basicpub", term_length)
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("basic-publisher: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("basic-publisher: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let publication = match aeron.add_publication(&channel, stream_id) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("basic-publisher: add_publication failed: {e}");
            return ExitCode::from(1);
        }
    };

    println!(
        "Publishing to {channel} streamId={stream_id} (messages={messages}, size={size}B)"
    );
    let timeout = Duration::from_secs(timeout_secs);
    if !wait_until(timeout, shutdown, || publication.is_connected()) {
        eprintln!("basic-publisher: timed out waiting for subscriber connection");
        return ExitCode::from(1);
    }

    let mut buf = vec![b' '; size];
    for i in 0..messages {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        buf.fill(b' ');
        let text = format!("Hello World! {i}");
        let copy_len = text.len().min(size);
        buf[..copy_len].copy_from_slice(&text.as_bytes()[..copy_len]);

        let deadline = Instant::now() + timeout;
        loop {
            match publication.offer(&buf) {
                Ok(pos) => {
                    println!("offered message {i} -> position={pos}");
                    break;
                }
                Err(e) if is_retryable_offer(&e) => {
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                        eprintln!("basic-publisher: timed out offering message {i}: {e}");
                        return ExitCode::from(1);
                    }
                    std::thread::yield_now();
                }
                Err(e) => {
                    eprintln!("basic-publisher: offer failed: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        if interval_ms > 0 && i + 1 < messages && !shutdown.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }

    if linger_ms > 0 && !shutdown.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(linger_ms));
    }
    ExitCode::SUCCESS
}
