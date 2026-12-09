use std::cell::Cell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_benchmarks::{
    find_flag, has_flag, is_retryable_offer_error, now_ns, pin_thread_if_requested, wait_for,
    BenchDriver, HdrHistogram, LatencySummary, ResourceUsage,
};
use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::clock::SystemNanoClock;

fn print_help() {
    println!(
        "Usage: bench-ping-pong [--quick] [--messages N] [--warmup N] [--size B] [--rate MSGS_PER_S] [--channel URI] [--external-driver DIR] [--pin C1,C2]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("bench-ping-pong {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let quick = has_flag(&args, "--quick");
    let warmup: usize = find_flag(&args, "--warmup")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 200 } else { 10_000 });
    let messages: usize = find_flag(&args, "--messages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if quick { 1_000 } else { 100_000 });
    let size: usize = find_flag(&args, "--size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(32)
        .max(8);
    let target_rate: u64 = find_flag(&args, "--rate")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let channel = find_flag(&args, "--channel").unwrap_or_else(|| IPC_CHANNEL.to_string());
    let ext_dir = find_flag(&args, "--external-driver").map(PathBuf::from);
    let pins = find_flag(&args, "--pin").and_then(|s| {
        let mut it = s.split(',');
        let a = it.next()?.parse::<usize>().ok()?;
        let b = it.next()?.parse::<usize>().ok()?;
        Some((a, b))
    });

    let bench_driver = match BenchDriver::open_or_launch(ext_dir.as_deref(), "pingpong", 1024 * 1024) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bench-ping-pong driver failed: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&bench_driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("bench-ping-pong connect failed: {e}");
            return ExitCode::from(1);
        }
    };

    let ping_pub = aeron.add_exclusive_publication(&channel, 1001).unwrap();
    let ping_sub = aeron.add_subscription(&channel, 1001).unwrap();
    let pong_pub = aeron.add_exclusive_publication(&channel, 1002).unwrap();
    let pong_sub = aeron.add_subscription(&channel, 1002).unwrap();

    if !wait_for(Duration::from_secs(10), || {
        ping_pub.is_connected() && ping_sub.is_connected() && pong_pub.is_connected() && pong_sub.is_connected()
    }) {
        eprintln!("bench-ping-pong timed out waiting for connection");
        return ExitCode::from(1);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_pong = Arc::clone(&stop);
    let pong_core = pins.map(|p| p.1);
    let pong_thread = std::thread::Builder::new()
        .name("bench-pong".into())
        .spawn(move || {
            pin_thread_if_requested(pong_core);
            let mut pong_pub = pong_pub;
            let mut pong_assembler = FragmentAssembler::new(|data, _| {
                while let Err(e) = pong_pub.offer(data) {
                    if !is_retryable_offer_error(&e) {
                        eprintln!("bench-ping-pong pong offer failed: {e:?}");
                        stop_pong.store(true, Ordering::Release);
                        return;
                    }
                    if stop_pong.load(Ordering::Acquire) {
                        return;
                    }
                    std::hint::spin_loop();
                }
            });
            while !stop_pong.load(Ordering::Acquire) && !ping_sub.is_closed() {
                let n = ping_sub.poll(|data, hdr| pong_assembler.on_fragment(data, hdr), 1);
                if n == 0 {
                    std::hint::spin_loop();
                }
            }
            stop_pong.store(true, Ordering::Release);
        })
        .unwrap();

    pin_thread_if_requested(pins.map(|p| p.0));
    let mut ping_pub = ping_pub;
    let clock = SystemNanoClock;
    let mut payload = vec![0xAAu8; size];
    let mut hist = HdrHistogram::new();
    let expected_interval_ns = 1_000_000_000u64
        .checked_div(target_rate)
        .map_or(0, |ns| ns.max(1));

    let got_pong = Cell::new(false);
    let mut ping_assembler = FragmentAssembler::new(|_, _| got_pong.set(true));

    let total = warmup + messages;
    let mut bench_start_ns = 0i64;
    let mut ru_before = ResourceUsage::capture();
    let mut next_intended_ns = now_ns(&clock).max(0) as u64;

    for i in 0..total {
        if i == warmup {
            hist.reset();
            ru_before = ResourceUsage::capture();
            bench_start_ns = now_ns(&clock);
            next_intended_ns = bench_start_ns.max(0) as u64;
        }
        let t0 = if expected_interval_ns > 0 {
            next_intended_ns = next_intended_ns.saturating_add(expected_interval_ns);
            while (now_ns(&clock).max(0) as u64) < next_intended_ns {
                std::hint::spin_loop();
            }
            next_intended_ns
        } else {
            now_ns(&clock).max(0) as u64
        };

        payload[..8].copy_from_slice(&t0.to_le_bytes());
        while let Err(e) = ping_pub.offer(&payload) {
            if !is_retryable_offer_error(&e) {
                eprintln!("bench-ping-pong ping offer failed: {e:?}");
                stop.store(true, Ordering::Release);
                let _ = pong_thread.join();
                return ExitCode::from(1);
            }
            if stop.load(Ordering::Acquire) {
                let _ = pong_thread.join();
                return ExitCode::from(1);
            }
            std::hint::spin_loop();
        }
        got_pong.set(false);
        while !got_pong.get() {
            if stop.load(Ordering::Acquire) || pong_sub.is_closed() {
                stop.store(true, Ordering::Release);
                let _ = pong_thread.join();
                return ExitCode::from(1);
            }
            let n = pong_sub.poll(|data, hdr| ping_assembler.on_fragment(data, hdr), 1);
            if n == 0 {
                std::hint::spin_loop();
            }
        }
        let end_ns = now_ns(&clock).max(0) as u64;
        let rtt_ns = end_ns.saturating_sub(t0);
        if let Some(intervals) = rtt_ns.checked_div(expected_interval_ns) {
            let skipped = intervals.saturating_sub(1);
            next_intended_ns =
                next_intended_ns.saturating_add(skipped.saturating_mul(expected_interval_ns));
        }
        if i >= warmup {
            hist.record_corrected_value(rtt_ns, expected_interval_ns);
        }
    }

    let elapsed_ns = (now_ns(&clock) - bench_start_ns).max(1) as u64;
    let ru_after = ResourceUsage::capture().delta_since(ru_before);
    stop.store(true, Ordering::Release);
    let _ = pong_thread.join();

    let summary = LatencySummary::from_histogram(
        "bench-ping-pong",
        messages as u64,
        size,
        elapsed_ns,
        &hist,
        ru_after,
    );
    println!("{summary}");
    ExitCode::SUCCESS
}
