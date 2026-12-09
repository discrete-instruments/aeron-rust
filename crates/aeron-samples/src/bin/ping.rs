use std::cell::Cell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag,
    percentile_sorted, wait_until, SampleDriver,
};

const DEFAULT_PING_CHANNEL: &str = "aeron:udp?endpoint=localhost:20123";
const DEFAULT_PONG_CHANNEL: &str = "aeron:udp?endpoint=localhost:20124";

fn print_help() {
    println!(
        "Usage: ping [--dir DIR] [--embedded] [--ping-channel URI] [--pong-channel URI] \
[--ping-stream ID] [--pong-stream ID] [--messages N] [--warmup N] [--size BYTES] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("ping {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let ping_channel =
        flag_value(&args, "--ping-channel").unwrap_or_else(|| DEFAULT_PING_CHANNEL.to_string());
    let pong_channel =
        flag_value(&args, "--pong-channel").unwrap_or_else(|| DEFAULT_PONG_CHANNEL.to_string());
    let ping_stream = match parse_flag::<i32>(&args, "--ping-stream") {
        Ok(v) => v.unwrap_or(1002),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let pong_stream = match parse_flag::<i32>(&args, "--pong-stream") {
        Ok(v) => v.unwrap_or(1003),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(10_000),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let warmup = match parse_flag::<usize>(&args, "--warmup") {
        Ok(v) => v.unwrap_or(1_000),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let size = match parse_flag::<usize>(&args, "--size") {
        Ok(v) => v.unwrap_or(32).max(8),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(65_536),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("ping: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "ping", term_length) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ping: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ping: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let mut ping_pub = match aeron.add_exclusive_publication(&ping_channel, ping_stream) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ping: add_exclusive_publication failed: {e}");
            return ExitCode::from(1);
        }
    };
    let pong_sub = match aeron.add_subscription(&pong_channel, pong_stream) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ping: add_subscription failed: {e}");
            return ExitCode::from(1);
        }
    };

    let timeout = Duration::from_secs(timeout_secs);
    if !wait_until(timeout, shutdown, || {
        ping_pub.is_connected() && pong_sub.is_connected()
    }) {
        eprintln!("ping: timed out waiting for pong peer connection");
        return ExitCode::from(1);
    }

    let clock = SystemNanoClock;
    let total = warmup + messages;
    let mut rtts = Vec::with_capacity(messages);
    let mut payload = vec![0u8; size];
    let got_pong = Cell::new(false);
    let rtt_ns = Cell::new(0u64);
    let mut asm = FragmentAssembler::new(|data, _| {
        if data.len() >= 8 {
            let sent_ts = i64::from_le_bytes(data[..8].try_into().unwrap());
            rtt_ns.set(clock.nano_time().saturating_sub(sent_ts).max(0) as u64);
            got_pong.set(true);
        }
    });

    for iter in 0..total {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let deadline = Instant::now() + timeout;
        got_pong.set(false);
        let t0 = clock.nano_time();
        payload[..8].copy_from_slice(&t0.to_le_bytes());

        loop {
            match ping_pub.offer(&payload) {
                Ok(_) => break,
                Err(e) if is_retryable_offer(&e) => {
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                        eprintln!("ping: timed out offering iteration {iter}: {e}");
                        return ExitCode::from(1);
                    }
                    std::thread::yield_now();
                }
                Err(e) => {
                    eprintln!("ping: offer failed: {e}");
                    return ExitCode::from(1);
                }
            }
        }

        while !got_pong.get() {
            if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                eprintln!("ping: timed out waiting for pong on iteration {iter}");
                return ExitCode::from(1);
            }
            if pong_sub.poll(|d, h| asm.on_fragment(d, h), 1) == 0 {
                std::hint::spin_loop();
            }
        }
        if iter >= warmup {
            rtts.push(rtt_ns.get());
        }
    }

    if !rtts.is_empty() {
        rtts.sort_unstable();
        let min = rtts[0] as f64 / 1_000.0;
        let p50 = percentile_sorted(&rtts, 0.50) as f64 / 1_000.0;
        let p99 = percentile_sorted(&rtts, 0.99) as f64 / 1_000.0;
        let max = rtts[rtts.len() - 1] as f64 / 1_000.0;
        println!(
            "[ping] samples={} size={}B RTT(us): min={min:.2} p50={p50:.2} p99={p99:.2} max={max:.2}",
            rtts.len(),
            size
        );
    }
    ExitCode::SUCCESS
}
