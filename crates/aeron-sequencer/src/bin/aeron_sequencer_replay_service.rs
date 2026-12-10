use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::concurrent::{IdleStrategy, SleepingIdleStrategy};
use aeron_sequencer::counters::ReplayServiceCounters;
use aeron_sequencer::replay::ReplayService;
use agrona::concurrent::ShutdownSignalBarrier;

fn print_usage() {
    eprintln!(
        "Usage: aeron-sequencer-replay-service --aeron-dir <dir> --log-channel <ch> --log-stream-id <id> [--cluster-id <id>] [--initial-seq <n>] [--max-entries <n>]"
    );
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    if *idx >= args.len() {
        return Err(format!("missing value for {flag}"));
    }
    Ok(args[*idx].clone())
}

fn run(args: &[String]) -> Result<(), String> {
    let mut aeron_dir: Option<PathBuf> = None;
    let mut log_channel: Option<String> = None;
    let mut log_stream_id: Option<i32> = None;
    let mut cluster_id: i32 = 0;
    let mut initial_seq: Option<i64> = None;
    let mut max_entries: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--aeron-dir" => {
                aeron_dir = Some(PathBuf::from(next_flag_value(args, &mut i, "--aeron-dir")?))
            }
            "--log-channel" => {
                log_channel = Some(next_flag_value(args, &mut i, "--log-channel")?)
            }
            "--log-stream-id" => {
                let raw = next_flag_value(args, &mut i, "--log-stream-id")?;
                log_stream_id = Some(
                    raw.parse::<i32>()
                        .map_err(|_| format!("invalid --log-stream-id '{raw}'"))?,
                );
            }
            "--cluster-id" => {
                let raw = next_flag_value(args, &mut i, "--cluster-id")?;
                cluster_id = raw
                    .parse::<i32>()
                    .map_err(|_| format!("invalid --cluster-id '{raw}'"))?;
            }
            "--initial-seq" => {
                let raw = next_flag_value(args, &mut i, "--initial-seq")?;
                initial_seq = Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid --initial-seq '{raw}'"))?,
                );
            }
            "--max-entries" => {
                let raw = next_flag_value(args, &mut i, "--max-entries")?;
                max_entries = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-entries '{raw}'"))?,
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let aeron_dir = aeron_dir.ok_or_else(|| "missing required --aeron-dir <dir>".to_string())?;
    let log_channel =
        log_channel.ok_or_else(|| "missing required --log-channel <ch>".to_string())?;
    let log_stream_id =
        log_stream_id.ok_or_else(|| "missing required --log-stream-id <id>".to_string())?;

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir))
        .map_err(|e| format!("failed to connect Aeron at {}: {e}", aeron_dir.display()))?;
    let counters = Arc::new(
        ReplayServiceCounters::allocate(&aeron, cluster_id)
            .map_err(|e| format!("failed to allocate replay counters: {e}"))?,
    );
    let mut svc = ReplayService::with_counters(counters);
    if let Some(cap) = max_entries {
        svc = svc.with_max_entries(cap).map_err(|e| e.to_string())?;
    }
    if let Some(seq) = initial_seq {
        svc.set_initial_point(seq, 0).map_err(|e| e.to_string())?;
    }

    let sub = aeron
        .add_subscription(&log_channel, log_stream_id)
        .map_err(|e| format!("failed to add subscription '{log_channel}': {e}"))?;

    let running = Arc::new(AtomicBool::new(true));
    let running_cb = Arc::clone(&running);
    let _ = ShutdownSignalBarrier::install_os_signal_hooks();
    let _barrier = ShutdownSignalBarrier::with_handler(move || {
        running_cb.store(false, Ordering::Release);
    });

    let mut idle = SleepingIdleStrategy::new(Duration::from_millis(1));
    while running.load(Ordering::Acquire) {
        let work = svc.poll_subscription(&sub, 32);
        idle.idle(work);
    }

    svc.close();
    let _ = sub.close();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
