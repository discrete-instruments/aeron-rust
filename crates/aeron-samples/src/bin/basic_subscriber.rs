use std::cell::Cell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, parse_flag, write_ready_file, SampleDriver,
};

const DEFAULT_CHANNEL: &str = "aeron:udp?endpoint=localhost:20121";

fn print_help() {
    println!(
        "Usage: basic-subscriber [--dir DIR] [--embedded] [--channel URI] [--stream ID] \
[--messages N] [--fragment-limit N] [--ready-file PATH] [--quiet] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("basic-subscriber {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let quiet = has_flag(&args, "--quiet");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let ready_file = flag_value(&args, "--ready-file").map(PathBuf::from);
    let channel = flag_value(&args, "--channel").unwrap_or_else(|| DEFAULT_CHANNEL.to_string());
    let stream_id = match parse_flag::<i32>(&args, "--stream") {
        Ok(v) => v.unwrap_or(1001),
        Err(e) => {
            eprintln!("basic-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let target_messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("basic-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let fragment_limit = match parse_flag::<usize>(&args, "--fragment-limit") {
        Ok(v) => v.unwrap_or(10).max(1),
        Err(e) => {
            eprintln!("basic-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(65_536),
        Err(e) => {
            eprintln!("basic-subscriber: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("basic-subscriber: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "basicsub", term_length)
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("basic-subscriber: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let mut c_ctx = ClientContext::new().set_aeron_dir(&driver.aeron_dir);
    if !quiet {
        c_ctx = c_ctx
            .set_available_image_handler(std::sync::Arc::new(|img| {
                println!(
                    "Available image: sessionId={} streamId={} source={}",
                    img.session_id(),
                    img.stream_id(),
                    img.source_identity()
                );
            }))
            .set_unavailable_image_handler(std::sync::Arc::new(|img| {
                println!(
                    "Unavailable image: sessionId={} streamId={} position={}",
                    img.session_id(),
                    img.stream_id(),
                    img.position()
                );
            }));
    }

    let aeron = match Aeron::connect(c_ctx) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("basic-subscriber: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let subscription = match aeron.add_subscription(&channel, stream_id) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("basic-subscriber: add_subscription failed: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(ref rf) = ready_file {
        if let Err(e) = write_ready_file(rf) {
            eprintln!("basic-subscriber: write_ready_file failed: {e}");
            return ExitCode::from(1);
        }
    }

    println!("Subscribing to {channel} streamId={stream_id}");
    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let count = Cell::new(0usize);
    let mut asm = FragmentAssembler::new(|data, header| {
        let cur = count.get();
        if !quiet {
            let preview = std::str::from_utf8(data)
                .map(|s| s.trim_end().to_string())
                .unwrap_or_else(|_| format!("<{} bytes>", data.len()));
            println!(
                "Message #{cur} sessionId={} len={}: {preview}",
                header.session_id(),
                data.len()
            );
        }
        count.set(cur + 1);
    });

    while !shutdown.load(Ordering::Acquire) {
        if let Some(target) = target_messages {
            if count.get() >= target {
                break;
            }
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                eprintln!(
                    "basic-subscriber: timed out (received {}, expected {:?})",
                    count.get(),
                    target_messages
                );
                return ExitCode::from(1);
            }
        }
        let n = subscription.poll(|d, h| asm.on_fragment(d, h), fragment_limit);
        if n == 0 {
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    ExitCode::SUCCESS
}
