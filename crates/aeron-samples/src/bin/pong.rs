use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag,
    write_ready_file, SampleDriver,
};

const DEFAULT_PING_CHANNEL: &str = "aeron:udp?endpoint=localhost:20123";
const DEFAULT_PONG_CHANNEL: &str = "aeron:udp?endpoint=localhost:20124";

fn print_help() {
    println!(
        "Usage: pong [--dir DIR] [--embedded] [--ping-channel URI] [--pong-channel URI] \
[--ping-stream ID] [--pong-stream ID] [--messages N] [--fragment-limit N] [--ready-file PATH] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("pong {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let ready_file = flag_value(&args, "--ready-file").map(PathBuf::from);
    let ping_channel =
        flag_value(&args, "--ping-channel").unwrap_or_else(|| DEFAULT_PING_CHANNEL.to_string());
    let pong_channel =
        flag_value(&args, "--pong-channel").unwrap_or_else(|| DEFAULT_PONG_CHANNEL.to_string());
    let ping_stream = match parse_flag::<i32>(&args, "--ping-stream") {
        Ok(v) => v.unwrap_or(1002),
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };
    let pong_stream = match parse_flag::<i32>(&args, "--pong-stream") {
        Ok(v) => v.unwrap_or(1003),
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };
    let target_messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };
    let fragment_limit = match parse_flag::<usize>(&args, "--fragment-limit") {
        Ok(v) => v.unwrap_or(10).max(1),
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(65_536),
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pong: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "pong", term_length) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("pong: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pong: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let ping_sub = match aeron.add_subscription(&ping_channel, ping_stream) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pong: add_subscription failed: {e}");
            return ExitCode::from(1);
        }
    };
    let mut pong_pub = match aeron.add_exclusive_publication(&pong_channel, pong_stream) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pong: add_exclusive_publication failed: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(ref rf) = ready_file {
        if let Err(e) = write_ready_file(rf) {
            eprintln!("pong: write_ready_file failed: {e}");
            return ExitCode::from(1);
        }
    }

    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let max_payload = pong_pub.max_payload_length();
    let echoed = Cell::new(0usize);
    let echo_err: RefCell<Option<String>> = RefCell::new(None);

    let mut asm = FragmentAssembler::new(|data, _| {
        if echo_err.borrow().is_some() {
            return;
        }
        let cur = echoed.get();
        let op_deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(15));
        loop {
            let res = if data.len() <= max_payload {
                match pong_pub.try_claim(data.len()) {
                    Ok((pos, mut claim)) => {
                        claim.put_bytes(data);
                        claim.commit();
                        Ok(pos)
                    }
                    Err(e) => Err(e),
                }
            } else {
                pong_pub.offer(data)
            };
            match res {
                Ok(_) => {
                    echoed.set(cur + 1);
                    break;
                }
                Err(e) if is_retryable_offer(&e) => {
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= op_deadline {
                        *echo_err.borrow_mut() =
                            Some(format!("timed out echoing frame #{cur}: {e}"));
                        break;
                    }
                    std::thread::yield_now();
                }
                Err(e) => {
                    *echo_err.borrow_mut() = Some(format!("offer failed: {e}"));
                    break;
                }
            }
        }
    });

    while !shutdown.load(Ordering::Acquire) {
        if let Some(ref err) = *echo_err.borrow() {
            eprintln!("pong: {err}");
            return ExitCode::from(1);
        }
        if let Some(target) = target_messages {
            if echoed.get() >= target {
                break;
            }
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                eprintln!(
                    "pong: timed out (echoed={}, expected={target_messages:?})",
                    echoed.get()
                );
                return ExitCode::from(1);
            }
        }
        if ping_sub.poll(|d, h| asm.on_fragment(d, h), fragment_limit) == 0 {
            std::hint::spin_loop();
        }
    }
    if let Some(ref err) = *echo_err.borrow() {
        eprintln!("pong: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
